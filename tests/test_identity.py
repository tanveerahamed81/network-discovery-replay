"""Exercise the single-job CLI and its evidence rules using invented sessions."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from device_discovery import explain_version, identify_version, replay_job


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
CLI = ROOT / "device_discovery.py"
ASA_BANNER = "Cisco Adaptive Security Appliance Software Version 9.16(4)"


def example(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def run_cli(path):
    return subprocess.run(
        [sys.executable, str(CLI), str(path)],
        capture_output=True, text=True, encoding="utf-8", check=False, timeout=10,
    )


class IdentityReplayTests(unittest.TestCase):
    def test_ios_cli_reports_field_values_and_source_line(self):
        result = run_cli(EXAMPLES / "ios.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "identified")
        self.assertEqual(report["job"]["target"], "192.0.2.10")
        self.assertEqual(report["command"], {"prompt": "edge#", "value": "show version", "line": 10})
        self.assertEqual(report["identity"], {
            "vendor": "cisco", "os": "ios", "platform": "labr", "release": "15.7(3)M8", "model": "",
        })
        for name in ("vendor", "os", "platform", "release"):
            self.assertEqual(report["fields"][name]["line"], 11, name)
        self.assertEqual(report["fields"]["platform"]["input"], "LABR")
        self.assertIsNone(report["fields"]["model"]["line"])

    def test_firewall_cli_requires_separate_model_evidence(self):
        result = run_cli(EXAMPLES / "asa.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["identity"], {
            "vendor": "cisco", "os": "asa", "release": "9.16(4)", "platform": "asav", "model": "ASAv20",
        })
        self.assertEqual(report["fields"]["release"]["line"], 5)
        self.assertEqual(report["fields"]["platform"]["line"], 6)
        self.assertEqual(report["fields"]["model"]["line"], 7)
        for extra in ("", "\nModel Id: ASAv20", "\nHardware: ASAv, 2 CPUs"):
            with self.subTest(extra=extra):
                identity = identify_version(ASA_BANNER + extra)
                self.assertEqual(identity["model"], "")

    def test_cli_reports_logged_out_job_without_inventing_identity(self):
        result = run_cli(EXAMPLES / "login-failed.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)
        self.assertEqual(row["status"], "not_logged_in")
        self.assertIsNone(row["identity"])
        self.assertEqual(row["fields"], {})

    def test_malformed_json_is_a_cli_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            path.write_text("{", encoding="utf-8")
            result = run_cli(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("fixture", result.stderr.lower())

    def test_facts_come_from_reply_even_if_expected_values_are_supplied(self):
        job = example("ios.json")
        job["inventory"] = {"vendor": "other", "os": "different", "release": "99.1"}
        job["expected_inventory"] = dict(job["inventory"])
        job["target"] = "203.0.113.44"
        job["reply_lines"][1]["text"] = job["reply_lines"][1]["text"].replace("15.7(3)M8", "15.8(1)M2")
        result = replay_job(job)
        self.assertEqual(result["identity"]["release"], "15.8(1)M2")
        self.assertEqual(result["identity"]["vendor"], "cisco")

    def test_text_after_returned_prompt_cannot_change_the_identification(self):
        job = example("ios.json")
        job["reply_lines"].append({"line": 13, "text": ASA_BANNER})
        self.assertEqual(replay_job(job)["identity"]["os"], "ios")
        job["reply_lines"] = job["reply_lines"][:1] + job["reply_lines"][2:]
        result = replay_job(job)
        self.assertEqual(result["status"], "missing_reply")
        self.assertIsNone(result["identity"])

    def test_disagreeing_command_echo_refuses_the_record(self):
        job = example("ios.json")
        job["command"] = "show interfaces"
        result = replay_job(job)
        self.assertEqual(result["status"], "conflicting_evidence")
        self.assertIsNone(result["identity"])

    def test_wrong_command_agreed_by_job_and_echo_is_unsupported(self):
        job = example("asa.json")
        job["command"] = "show inventory"
        job["provenance"]["session"]["command_line_text"] = "firewall>show inventory"
        self.assertEqual(replay_job(job)["status"], "unsupported_command")

    def test_mixed_supported_banners_are_ambiguous(self):
        ios = example("ios.json")["reply_lines"][1]["text"]
        for text in (ios + "\n" + ASA_BANNER, ASA_BANNER + "\n" + ios):
            with self.subTest(text=text):
                result = explain_version(text)
                self.assertEqual(result["status"], "conflicting_evidence")
                self.assertIsNone(result["identity"])

    def test_other_os_families_are_explicitly_unsupported(self):
        for banner in ("Cisco IOS XE Software, Version 17.9.1",
                       "Cisco Nexus Operating System (NX-OS) Software",
                       "Cisco IOS XR Software, Version 7.8.1"):
            with self.subTest(banner=banner):
                result = explain_version(banner)
                self.assertEqual(result["status"], "unsupported_family")
                self.assertIsNone(result["identity"])

    def test_unfamiliar_text_produces_no_vendor_guess(self):
        result = explain_version("Acme Training Appliance release 1.0\nHardware: ASAv")
        self.assertEqual(result["status"], "unrecognized")
        self.assertIsNone(result["identity"])

    def test_malformed_evidence_line_numbers_are_rejected(self):
        for duplicate in (True, 10, 1):
            job = example("ios.json")
            job["reply_lines"][1]["line"] = duplicate
            with self.subTest(duplicate=duplicate):
                result = replay_job(job)
                self.assertEqual(result["status"], "invalid_input")
                self.assertIsNone(result["identity"])


if __name__ == "__main__":
    unittest.main()
