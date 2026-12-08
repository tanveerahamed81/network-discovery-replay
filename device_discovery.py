"""Read one recorded Cisco 'show version' reply offline.

identify_version(text) reads reply text and returns vendor, os, platform, release
and model, or None. A recognized identity may have an empty platform or model.
Scope: classic IOS image banners and ASA software banners with optional ASAv
hardware and Model Id records. Only an ASAv hardware record and a complete ASAv
Model Id together establish a model. A reply must belong to one command on one
device.

explain_version(text) adds a decision and source for each field (one-based
line, exact token, and its role). replay_job(job) accepts the JSON shape in
the included fixtures. On a successful logged-in job it reads the separate
command, the archived command echo, or both. It accepts the exact command
"show version", ignoring letter case, whitespace and the recorder's BEL
separator. Reply line numbers refer to the supplied transcript. It stops at
the next shell prompt. On other jobs it returns the recorded disposition.

Run python device_discovery.py FIXTURE.json to print the replay as JSON.
Add --transcript FILE to read a complete saved UTF-8 terminal stream (plain
or gzip). replay_transcript(job, lines) accepts text or an iterable of text
lines. It selects the first matching prompted show version command and stops
at the next prompt. If supplied, the job prompt and an observed connection
target must agree with the job. Fixture excerpt numbers are ignored.
Only job facts and observed command/reply lines are inputs; expected inventory
may be removed. No device connection or third-party packages are required.
"""

import argparse
import gzip
import io
from ipaddress import ip_address
import json
import re
import zlib
from pathlib import Path


FIELD_NAMES = ("vendor", "os", "platform", "release", "model")
IOS = re.compile(
    r"^\s*(?P<vendor>Cisco)\s+(?P<os>IOS)\s+Software,\s+"
    r"[^,()]+?\s+Software\s+\((?P<platform>[A-Za-z0-9_]+)-[\w.-]+\),\s+"
    r"Version\s+(?P<release>\d+\.\d+\([\w.]+\)[A-Za-z0-9.()]*)(?=[\s,]|$)", re.I
)
ASA = re.compile(
    r"^\s*(?P<vendor>Cisco)\s+(?P<os>Adaptive Security Appliance)\s+Software\s+"
    r"Version\s+(?P<release>\d+\.\d+\(\d+\)\d*)(?=[\s,]|$)", re.I
)
OTHER_OS = re.compile(
    r"(?:Cisco\s+IOS[\s_-]*(?:XE|XR)\b|\bIOS[\s_-]*(?:XE|XR)\s+Software|_IOSXE(?:[-_]|\b)|"
    r"Cisco\s+(?:Nexus Operating System|NX[ -]?OS)\b|^\s*(?:NX[ -]?OS|FTD|IOS[ -]?(?:XE|XR))\b|"
    r"\b(?:Firepower|Secure Firewall) Threat Defense\b)", re.I
)
HARDWARE = re.compile(r"^\s*Hardware\s*:\s*([^,\s]+)", re.I)
MODEL = re.compile(r"^\s*Model\s+Id\s*:\s*(\S+)\s*$", re.I)


def _field(value, line, token, origin):
    return {"value": value, "line": line, "origin": origin, "input": token}


def _empty(status, reason):
    return {"status": status, "identity": None, "fields": {}, "reason": reason}


def _assess(rows):
    if not any(text.strip() for _, text in rows):
        return _empty("missing_reply", "No reply text was supplied.")
    fields = {}
    hardware = {}
    models = {}
    for number, text in rows:
        if OTHER_OS.search(text):
            return _empty("unsupported_family", f"Line {number} names an unsupported OS.")
        match = IOS.match(text) or ASA.match(text)
        if match:
            family = "ios" if match.re is IOS else "asa"
            for name, token in match.groupdict().items():
                value = family if name == "os" else token
                if name in ("vendor", "platform"):
                    value = value.lower()
                if name in fields and fields[name]["value"] != value:
                    return _empty("conflicting_evidence", f"Line {number} conflicts with the earlier {name}.")
                fields.setdefault(name, _field(value, number, token, "software banner"))
        match = HARDWARE.match(text)
        if match:
            token = match.group(1)
            hardware.setdefault(token.lower(), _field(token.lower(), number, token, "Hardware"))
        match = MODEL.match(text)
        if match:
            token = match.group(1)
            models.setdefault(token, _field(token, number, token, "Model Id"))
    if not fields:
        return _empty("unrecognized", "No supported software banner supplied a release.")
    if fields["os"]["value"] == "ios" and "asav" in hardware:
        return _empty("conflicting_evidence", "The ASAv hardware disagrees with the IOS banner.")
    if fields["os"]["value"] == "asa":
        if len(hardware) > 1 or len(models) > 1:
            return _empty("conflicting_evidence", "The reply contains different hardware or model values.")
        if hardware and "asav" not in hardware:
            return _empty("unsupported_family", "The recorded ASA hardware is outside the ASAv scope.")
        if "asav" in hardware:
            fields["platform"] = hardware["asav"]
            for token, model in models.items():
                if re.fullmatch(r"ASAv\d+", token, re.I):
                    fields["model"] = model
                elif re.fullmatch(r"ASA\d+[\w-]*", token, re.I):
                    return _empty("conflicting_evidence", "The Model Id conflicts with the ASAv hardware.")
    for name in FIELD_NAMES:
        fields.setdefault(name, _field("", None, None, "unobserved"))
    identity = {name: fields[name]["value"] for name in FIELD_NAMES}
    return {"status": "identified", "identity": identity, "fields": fields, "reason": "Recognized software banner."}


def explain_version(text):
    """Explain fields using one-based line numbers in the given reply text."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    return _assess(list(enumerate(text.splitlines(), 1)))


def identify_version(text):
    """Return an inventory identity or None for the supplied single reply."""
    return explain_version(text)["identity"]


# Host prompts in the captured sessions have a single token followed by > or #.
PROMPT = re.compile(r"^\s*([\w.()/:@-]+[>#])\s*(.*?)\s*$")


def _split_echo(text):
    text = text.replace("\a", " ").strip()
    match = PROMPT.fullmatch(text)
    prompt, command = match.groups() if match else (None, text)
    return prompt, " ".join(command.lower().split())


def _command(job, session):
    declared = job.get("command")
    raw = session.get("command_line_text")
    prompt = job.get("prompt")
    number = session.get("command_line")
    info = {"prompt": prompt, "value": None, "line": number}
    if number is not None and (type(number) is not int or number < 1):
        return info, _empty("invalid_input", "Command line numbers must be positive integers.")
    if any(value is not None and not isinstance(value, str) for value in (prompt, declared, raw)):
        return info, _empty("invalid_input", "Command and prompt fields must be strings.")
    prompts = {prompt.strip()} if prompt and prompt.strip() else set()
    commands = set()
    for text in (declared, raw):
        if text is not None and text.strip():
            observed_prompt, command = _split_echo(text)
            if observed_prompt:
                prompts.add(observed_prompt)
            if command:
                commands.add(command)
    if len(prompts) > 1 or len(commands) > 1:
        return info, _empty("conflicting_evidence", "Declared command or prompt and recorded echo disagree.")
    info.update(prompt=next(iter(prompts), None), value=next(iter(commands), None))
    if not commands:
        return info, _empty("missing_command", "No recorded command was supplied.")
    if info["value"] != "show version":
        return info, _empty("unsupported_command", "Only the show version command is supported.")
    return info, None


def _reply(job, command):
    rows = job.get("reply_lines", [])
    if not isinstance(rows, list):
        return _empty("invalid_input", "reply_lines must be an array.")
    previous = 0
    body = []
    for row in rows:
        if not isinstance(row, dict):
            return _empty("invalid_input", "Each reply row must supply line and text.")
        number, text = row.get("line"), row.get("text")
        if type(number) is not int or number <= previous or not isinstance(text, str):
            return _empty("invalid_input", "Reply lines require increasing positive integers and string text.")
        if "\n" in text or "\r" in text:
            return _empty("invalid_input", "Each reply row must carry a single line.")
        previous = number
        if command["line"] is not None and number < command["line"]:
            continue
        prompt, echoed = _split_echo(text)
        if command["line"] == number:
            if echoed != command["value"] or (prompt and command["prompt"] and prompt != command["prompt"]):
                return _empty("conflicting_evidence", "The command row disagrees with the supplied command.")
            continue
        if prompt:
            if not body and echoed == command["value"] and command["prompt"] in (None, prompt):
                continue
            break
        body.append((number, text))
    return _assess(body)


def _job_gate(job):
    facts = {key: job.get(key) for key in ("id", "target", "origin", "job_status", "logged_in")}
    if facts["logged_in"] is False:
        return facts, _empty("not_logged_in", "The job recorded no successful login.")
    if facts["logged_in"] is not True:
        return facts, _empty("invalid_input", "A boolean logged_in value is required.")
    if not isinstance(facts["job_status"], str) or not facts["job_status"]:
        return facts, _empty("invalid_input", "A recorded job status is required.")
    if facts["job_status"] != "ok":
        return facts, _empty("job_not_ok", "The saved job status does not establish a completed discovery.")
    return facts, None


def replay_job(job):
    """Replay a single saved job; preserve original line numbers and decision status."""
    if not isinstance(job, dict):
        return _empty("invalid_input", "The job must be a JSON object.")
    facts, result = _job_gate(job)
    command = {"prompt": None, "value": None, "line": None}
    if result is None:
        provenance = job.get("provenance", {})
        session = provenance.get("session", {}) if isinstance(provenance, dict) else None
        if not isinstance(session, dict):
            result = _empty("invalid_input", "provenance and its session must be JSON objects.")
        else:
            command, result = _command(job, session)
            if result is None:
                result = _reply(job, command)
    return {**result, "job": facts, "command": command}


CONNECTION = re.compile(r"^\s*Trying\s+(?:SSH|Telnet)\s+connect\s+to\s+(\[[^\]]+\]|[\w.-]+):\d+", re.I)


def _endpoint(value):
    host = value.strip().strip("[]").lower()
    try:
        return str(ip_address(host))
    except ValueError:
        return host


def _scan_transcript(job, lines):
    """Return command metadata and a result using only the supplied recording."""
    command = {"prompt": None, "value": None, "line": None}
    prompt = job.get("prompt")
    target = job.get("target")
    if any(value is not None and not isinstance(value, str) for value in (prompt, target)):
        return command, _empty("invalid_input", "Target and prompt must be strings when supplied.")
    prompt = prompt.strip() if prompt else None
    if isinstance(lines, str):
        lines = lines.splitlines()
    if not hasattr(lines, "__iter__") or isinstance(lines, (bytes, dict)):
        return command, _empty("unsupported_format", "Supply decoded terminal text or an iterable of text lines.")
    body = []
    other_prompt = False
    for number, line in enumerate(lines, 1):
        if not isinstance(line, str):
            return command, _empty("unsupported_format", "Each terminal line must be decoded UTF-8 text.")
        text = line.rstrip("\r\n")
        if any(char in text for char in ("\x00", "\n", "\r")):
            return command, _empty("unsupported_format", "The recording must contain one terminal line per row.")
        connection = CONNECTION.match(text)
        if connection:
            if command["line"] is not None:
                break
            if target and _endpoint(connection.group(1)) != _endpoint(target):
                return command, _empty("conflicting_evidence", f"The connection target on line {number} differs from the job.")
        observed_prompt, observed_command = _split_echo(text)
        if command["line"] is not None:
            if observed_prompt:
                break
            body.append((number, text))
        elif observed_prompt and observed_command == "show version":
            if prompt and prompt != observed_prompt:
                other_prompt = True
                continue
            command, error = _command(job, {"command_line": number, "command_line_text": text})
            if error:
                return command, error
    if command["line"] is not None:
        return command, _assess(body)
    if other_prompt:
        return command, _empty("conflicting_evidence", "The show version prompt differs from the supplied job prompt.")
    return command, _empty("missing_command", "No prompted show version command was found in the recording.")


def replay_transcript(job, lines):
    """Resolve one job using the first matching command in a full saved session."""
    if not isinstance(job, dict):
        return _empty("invalid_input", "The job must be a JSON object.")
    facts, result = _job_gate(job)
    command = {"prompt": None, "value": None, "line": None}
    if result is None:
        try:
            command, result = _scan_transcript(job, lines)
        except (UnicodeError, gzip.BadGzipFile, EOFError, zlib.error):
            result = _empty("unsupported_format", "The terminal file must be intact UTF-8 text or gzip-compressed UTF-8.")
    return {**result, "job": facts, "command": command}


def _read_transcript(path):
    with path.open("rb") as handle:
        compressed = handle.peek(2)[:2] == b"\x1f\x8b" or path.suffix.lower() == ".gz"
        stream = gzip.GzipFile(fileobj=handle) if compressed else handle
        with io.TextIOWrapper(stream, encoding="utf-8-sig") as text:
            yield from text


def main():
    parser = argparse.ArgumentParser(description="Explain discovery from a single offline job fixture.")
    parser.add_argument("fixture", type=Path, help="Path to a recorded job JSON file")
    parser.add_argument("--transcript", type=Path, help="Full saved terminal text, plain UTF-8 or gzip")
    args = parser.parse_args()
    try:
        job = json.loads(args.fixture.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        parser.exit(2, f"Cannot read fixture: {error}\n")
    try:
        result = replay_job(job) if args.transcript is None else replay_transcript(job, _read_transcript(args.transcript))
    except OSError as error:
        parser.exit(2, f"Cannot read transcript: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
