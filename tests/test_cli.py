"""Each documented subsystem fixture starts from an empty database."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class FixtureCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "state.sqlite"

    def invoke(self, command, fixture, database=None):
        result = subprocess.run(
            [sys.executable, "-m", "volume_keyring", command,
             "--db", str(database or self.db), "--fixture", str(ROOT / "fixtures" / fixture)],
            cwd=ROOT, capture_output=True, text=True, check=True)
        return json.loads(result.stdout)

    def test_key_directory_normal_and_failure(self):
        self.assertEqual(self.invoke("key", "key-normal.json")["status"], "active")
        self.assertEqual(self.invoke("key", "key-failure.json")["status"], "rejected")

    def test_envelope_normal_and_offline_failure_from_empty_database(self):
        self.assertEqual(self.invoke("envelope", "envelope-normal.json")["status"], "usable")
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.invoke("envelope", "envelope-failure.json",
                                         Path(directory) / "failed.sqlite")["status"],
                             "deferred")

    def test_revocation_normal_and_partial_failure_from_empty_database(self):
        self.assertEqual(self.invoke("revoke", "revoke-normal.json")["status"], "done")
        with tempfile.TemporaryDirectory() as directory:
            result = self.invoke("revoke", "revoke-failure.json",
                                 Path(directory) / "failed.sqlite")
            self.assertEqual(result["status"], "blocked")
            self.assertEqual(result["blocked_volumes"], ["vol-p"])

    def test_independent_loss_late_grant_and_restore_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.invoke("lose", "key-loss.json",
                                         Path(directory) / "loss.sqlite")["unrecoverable_volumes"],
                             ["incident-vol"])
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.invoke("grant", "grant-late.json",
                                         Path(directory) / "grant.sqlite")["reason"],
                             "stale_grant_revision")
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.invoke("restore", "restore-mismatch.json",
                                         Path(directory) / "restore.sqlite")["reason"],
                             "restore_generation_mismatch")

    def test_public_historical_activation_is_persisted(self):
        result = self.invoke("activate", "activate-old-after-plan.json")
        self.assertEqual(result["status"], "activated")
        import sqlite3
        connection = sqlite3.connect(self.db)
        try:
            self.assertEqual(connection.execute(
                "SELECT generation FROM envelopes WHERE volume='late-vol'").fetchone()[0], 1)
            self.assertEqual(connection.execute(
                "SELECT status FROM revocations WHERE id='late-plan'").fetchone()[0], "ready")
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
