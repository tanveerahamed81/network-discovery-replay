"""Synthetic full-session checks that can run on a standalone checkout."""

import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import device_discovery
from device_discovery import replay_transcript


class TranscriptReplay(unittest.TestCase):
    def setUp(self):
        self.job = {"target": "192.0.2.7", "prompt": "demo>", "job_status": "ok", "logged_in": True}
        self.lines = [
            "Trying SSH connect to 192.0.2.7:22",
            "demo> show clock",
            "Device Manager Version 1.0",
            "demo> \aShOw  VeRsIoN",
            "Cisco Adaptive Security Appliance Software Version 9.18(4)12",
            "Hardware: ASAv, 4096 MB",
            "Model Id: ASAv30",
            "demo> show another-command",
            "Cisco Adaptive Security Appliance Software Version 9.1(1)2",
        ]

    def test_full_session_uses_wire_command_and_input_positions(self):
        self.job.update(expected={"model": "incorrect"}, reply_lines=[{"line": 1, "text": "unused"}],
                        provenance={"session": {"command_line": 97, "command_line_text": "wrong# show clock"}})
        result = replay_transcript(self.job, self.lines)
        self.assertEqual(result["command"], {"prompt": "demo>", "value": "show version", "line": 4})
        self.assertEqual(result["identity"]["release"], "9.18(4)12")
        self.assertEqual(result["identity"]["model"], "ASAv30")
        self.assertEqual([result["fields"][key]["line"] for key in ("release", "platform", "model")], [5, 6, 7])

    def test_trailing_next_prompt_bounds_reply(self):
        result = replay_transcript(self.job, self.lines[:4] + ["demo>"] + self.lines[4:7])
        self.assertEqual(result["status"], "missing_reply")
        self.assertIsNone(result["identity"])

    def test_command_must_be_echoed_at_a_prompt(self):
        text = "log mentions show version\nshow version\n" + self.lines[4]
        result = replay_transcript(self.job, text)
        self.assertEqual(result["status"], "missing_command")

    def test_prompt_or_transport_conflict_prevents_attribution(self):
        for changes in ({"target": "192.0.2.8"}, {"prompt": "other#"}, {"command": "show clock"}):
            with self.subTest(changes=changes):
                result = replay_transcript({**self.job, **changes}, self.lines)
                self.assertEqual(result["status"], "conflicting_evidence")
                self.assertIsNone(result["identity"])

    def test_login_and_job_status_gate_without_reading_input(self):
        def unread():
            self.fail("A job stopped by its status must not read terminal data.")
            yield ""
        for changes, status in (({"logged_in": False}, "not_logged_in"), ({"job_status": "error"}, "job_not_ok")):
            self.assertEqual(replay_transcript({**self.job, **changes}, unread())["status"], status)

    def test_plain_and_gzip_cli_accept_complete_utf8_transcripts(self):
        reference = replay_transcript(self.job, self.lines)
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            jobfile = temp / "job.json"
            jobfile.write_text(json.dumps(self.job), encoding="utf-8")
            raw = ("\r\n".join(self.lines) + "\r\n").encode("utf-8")
            for name, payload in (("plain.txt", raw), ("compressed.dat", gzip.compress(raw))):
                source = temp / name
                source.write_bytes(payload)
                result = subprocess.run([sys.executable, device_discovery.__file__, jobfile, "--transcript", source],
                                        check=True, capture_output=True, text=True)
                self.assertEqual(json.loads(result.stdout), reference)
            for name, payload in (("bad.bin", b"\xff"), ("broken.gz", b"invalid gzip data")):
                source = temp / name
                source.write_bytes(payload)
                result = subprocess.run([sys.executable, device_discovery.__file__, jobfile, "--transcript", source],
                                        check=True, capture_output=True, text=True)
                self.assertEqual(json.loads(result.stdout)["status"], "unsupported_format")


if __name__ == "__main__":
    unittest.main()
