"""Run the shareable branch office example the same way a CLI user would."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "examples" / "branch-office.json"


class SnapshotCommand(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Start outside the repo so the command must resolve job files beside the scenario.
        with tempfile.TemporaryDirectory() as directory:
            run = subprocess.run(
                [sys.executable, str(ROOT / "replay_snapshot.py"), str(SCENARIO)],
                cwd=directory,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
        if run.returncode:
            raise AssertionError(f"Snapshot command exited {run.returncode}: {run.stderr}")
        cls.report = json.loads(run.stdout)
        cls.by_address = {row["address"]: row for row in cls.report["candidates"]}

    def test_seed_and_earlier_inventory_can_refer_to_one_router(self):
        self.assertEqual(self.report["snapshot_id"], "synthetic-branch-office")
        self.assertEqual(len(self.report["candidates"]), 4)
        self.assertEqual(len(self.by_address), 4)
        router = self.by_address["192.0.2.1"]
        self.assertEqual(set(router["admission_sources"]), {"seed", "previous_inventory"})
        self.assertEqual(router["status"], "identified")
        self.assertEqual(router["identity"]["os"], "ios")
        self.assertEqual(router["identity"]["release"], "15.4(3)M")

    def test_neighbor_has_its_own_session_and_auditable_origin(self):
        firewall = self.by_address["192.0.2.2"]
        self.assertEqual(firewall["status"], "identified")
        self.assertEqual(firewall["identity"], {
            "vendor": "cisco", "os": "asa", "platform": "asav",
            "release": "9.12(4)7", "model": "ASAv30",
        })
        self.assertEqual(firewall["recorded_origin"], "xdp")
        self.assertEqual(firewall["admission_sources"], ["neighbor"])
        admission, = firewall["admissions"]
        self.assertEqual(admission["observer"], "192.0.2.1")
        self.assertEqual(admission["protocol"], "cdp")

        # Follow the report's source link back to the separate observer's saved evidence.
        file, pointer = admission["reference"].split("#", maxsplit=1)
        self.assertNotEqual(file, firewall["job_reference"])
        record = json.loads((SCENARIO.parent / file).read_text(encoding="utf-8"))
        for token in pointer.strip("/").split("/"):
            record = record[int(token)] if isinstance(record, list) else record[token]
        self.assertEqual((admission["line"], admission["text"]), (record["line"], record["text"]))

    def test_unobserved_target_is_distinct_from_failed_login(self):
        failed = self.by_address["192.0.2.3"]
        self.assertEqual(failed["status"], "not_logged_in")
        self.assertIsNone(failed["identity"])
        self.assertTrue((SCENARIO.parent / failed["job_reference"]).is_file())
        unobserved = self.by_address["192.0.2.4"]
        self.assertEqual(unobserved["admission_sources"], ["neighbor"])
        self.assertEqual(unobserved["status"], "unobserved")
        self.assertIsNone(unobserved["identity"])
        self.assertIsNone(unobserved["job_reference"])


if __name__ == "__main__":
    unittest.main()
