"""Cross-system key, envelope, revocation and recovery outcomes."""

import tempfile
import unittest
from pathlib import Path

import volume_keyring
from volume_keyring.__main__ import run
from volume_keyring.envelope import availability
from volume_keyring.store import db, one


class RotationBoundaries(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "state.sqlite")
        self.call("key", event_id="key-1", tenant="team", generation=1, proof="proof-1")
        self.call("volume", event_id="volume-a", id="a", tenant="team", online=True)
        self.call("grant", event_id="grant-a-1", tenant="team", volume="a",
                  generation=1, allowed=True, revision=1)

    def call(self, action, **payload):
        return run(self.path, action, payload)

    def wrap(self, volume="a", generation=1, proof="proof-1", event_id=None, **extra):
        return self.call("wrap", event_id=event_id or f"wrap-{volume}-{generation}",
                         tenant="team", volume=volume, generation=generation,
                         proof=proof, wrapped=f"cipher-{volume}-{generation}", **extra)

    def second_key(self):
        self.call("key", event_id="key-2", tenant="team", generation=2, proof="proof-2")

    def regrant(self, volume="a"):
        return self.call("grant", event_id=f"grant-{volume}-2", tenant="team",
                         volume=volume, generation=2, allowed=True, revision=2)

    def test_module_resolves_to_this_checkout(self):
        self.assertEqual(Path(volume_keyring.__file__).resolve().parents[1], Path(__file__).resolve().parents[1])
        print("imported_module_file=", Path(volume_keyring.__file__).resolve())

    def test_grant_revision_prevents_late_authorization_revival(self):
        self.call("grant", event_id="deny-a", tenant="team", volume="a",
                  generation=1, allowed=False, revision=2)
        stale = self.call("grant", event_id="late-allow", tenant="team", volume="a",
                          generation=1, allowed=True, revision=1)
        self.assertEqual(stale["reason"], "stale_grant_revision")
        self.assertEqual(self.wrap()["reason"], "authorization_revoked")
        with db(self.path) as connection:
            self.assertEqual(one(connection, "SELECT allowed FROM grants WHERE volume='a'")["allowed"], 0)

    def test_old_credential_remains_readable_until_old_key_revoked(self):
        self.wrap()
        self.second_key()
        self.regrant()
        self.assertEqual(self.wrap(generation=2, proof="proof-2")["status"], "usable")
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a", 1)["status"], "usable")
            self.assertEqual(availability(connection, "a", 2)["status"], "usable")
        plan = self.call("plan", event_id="plan-a", id="plan", tenant="team", generation=1)
        self.assertEqual(plan["status"], "ready")
        result = self.call("revoke", event_id="revoke-a", id="plan")
        self.assertEqual(result["status"], "done")
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a", 1)["status"], "unavailable")
            self.assertEqual(availability(connection, "a", 2)["status"], "usable")

    def test_new_key_without_matching_grant_cannot_rewrap(self):
        self.wrap()
        self.second_key()
        failed = self.wrap(generation=2, proof="proof-2")
        self.assertEqual(failed["reason"], "grant_generation_mismatch")
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a")["generation"], 1)

    def test_offline_volume_defers_rotation_and_preserves_old_readability(self):
        self.wrap()
        self.second_key()
        self.regrant()
        self.call("volume", event_id="a-offline", id="a", tenant="team",
                  online=False, revision=2)
        self.assertEqual(self.wrap(generation=2, proof="proof-2")["status"], "deferred")
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a")["generation"], 1)
        self.call("volume", event_id="a-online", id="a", tenant="team",
                  online=True, revision=3)
        self.assertEqual(self.wrap(generation=2, proof="proof-2",
                                   event_id="wrap-a-2-retry")["status"], "usable")

    def test_interrupted_rewrap_keeps_old_envelope_and_records_attempt(self):
        self.wrap()
        self.second_key()
        self.regrant()
        failed = self.wrap(generation=2, proof="proof-2",
                           event_id="interrupted", simulate_failure=True)
        self.assertEqual(failed["status"], "failed")
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a")["generation"], 1)
            self.assertEqual(one(connection,
                "SELECT state FROM wrap_attempts WHERE event_id='interrupted'")["state"], "failed")
        self.assertEqual(self.wrap(generation=2, proof="proof-2")["status"], "usable")

    def test_partial_multivolume_rotation_blocks_old_key_revocation(self):
        self.call("volume", event_id="volume-b", id="b", tenant="team", online=True)
        self.call("grant", event_id="grant-b-1", tenant="team", volume="b",
                  generation=1, allowed=True, revision=1)
        self.wrap("a")
        self.wrap("b")
        self.second_key()
        self.regrant("a")
        self.regrant("b")
        self.wrap("a", generation=2, proof="proof-2")
        plan = self.call("plan", event_id="plan-a", id="plan", tenant="team", generation=1)
        self.assertEqual(plan["blocked_volumes"], ["b"])
        self.assertEqual(self.call("revoke", event_id="attempt-1", id="plan")["status"], "blocked")
        self.wrap("b", generation=2, proof="proof-2")
        final = self.call("revoke", event_id="attempt-2", id="plan")
        self.assertEqual(final["status"], "done")
        self.assertEqual({item["volume"] for item in final["availability"]}, {"a", "b"})
        self.assertTrue(all(item["status"] == "usable" for item in final["availability"]))

    def test_proof_mismatch_quarantines_current_volume(self):
        self.wrap()
        with db(self.path) as connection:
            connection.execute("UPDATE envelopes SET proof='forged' WHERE volume='a'")
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a")["status"], "quarantined")
        result = self.call("restore", event_id="restore-1", volume="a", expected_generation=1)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "proof_mismatch")

    def test_restore_requires_expected_envelope_generation(self):
        self.wrap()
        result = self.call("restore", event_id="restore-1", volume="a", expected_generation=2)
        self.assertEqual(result["reason"], "restore_generation_mismatch")
        self.assertEqual(self.call("restore", event_id="restore-2", volume="a",
                                   expected_generation=1)["status"], "restorable")

    def test_lost_key_reports_unrecoverable_dependent_volumes(self):
        self.wrap()
        lost = self.call("lose", event_id="loss-1", tenant="team", generation=1,
                         reason="escrow unreadable")
        self.assertEqual(lost["unrecoverable_volumes"], ["a"])
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a")["reason"], "key_lost")
            self.assertEqual(one(connection, "SELECT kind FROM key_incidents")["kind"], "lost")
        self.second_key()
        self.regrant()
        self.assertEqual(self.wrap(generation=2, proof="proof-2")["reason"],
                         "source_envelope_unreadable")

    def test_revoke_then_new_key_loss_recomputes_current_availability(self):
        self.wrap()
        self.second_key()
        self.regrant()
        self.wrap(generation=2, proof="proof-2")
        self.call("plan", event_id="plan-before-loss", id="retire-old",
                  tenant="team", generation=1)
        self.assertEqual(self.call("revoke", event_id="finish-old",
                                   id="retire-old")["status"], "done")
        before = run(self.path, "report", {"tenant": "team"})
        self.assertEqual(before["volumes"][0]["status"], "usable")
        self.call("lose", event_id="lose-new", tenant="team", generation=2,
                  reason="media failure")
        after = run(self.path, "report", {"tenant": "team"})
        self.assertEqual(after["volumes"][0]["status"], "unavailable")
        self.assertNotEqual(before["evidence_digest"], after["evidence_digest"])
        self.assertEqual(self.call("read", event_id="read-after-loss",
                                   volume="a")["reason"], "key_lost")

    def test_revoke_replay_does_not_change_key_generation_twice(self):
        self.wrap()
        self.second_key()
        self.regrant()
        self.wrap(generation=2, proof="proof-2")
        self.call("plan", event_id="plan-a", id="plan", tenant="team", generation=1)
        first = self.call("revoke", event_id="revoke-a", id="plan")
        second = self.call("revoke", event_id="revoke-a", id="plan")
        third = self.call("revoke", event_id="revoke-b", id="plan")
        self.assertEqual(first["status"], second["status"])
        self.assertEqual(third["reason"], "idempotent_revocation")
        with db(self.path) as connection:
            self.assertEqual(one(connection,
                "SELECT status FROM keys WHERE tenant='team' AND generation=1")["status"], "revoked")
            self.assertEqual(connection.execute(
                "SELECT count(*) FROM key_incidents").fetchone()[0], 0)

    def test_plan_ready_then_public_historical_activation_blocks_revoke(self):
        self.wrap()
        self.second_key()
        self.regrant()
        self.wrap(generation=2, proof="proof-2")
        plan = self.call("plan", event_id="plan-ready", id="plan",
                         tenant="team", generation=1)
        self.assertEqual(plan["status"], "ready")
        activated = self.call("activate", event_id="activate-old", volume="a",
                              expected_current_generation=2, historical_generation=1)
        self.assertEqual(activated["status"], "activated")
        result = self.call("revoke", event_id="revoke-after-restore", id="plan")
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["blocked_volumes"], ["a"])
        with db(self.path) as connection:
            self.assertEqual(one(connection,
                "SELECT current_generation FROM revocation_items WHERE plan_id='plan'")["current_generation"], 1)

    def test_revoked_historical_key_cannot_be_activated(self):
        self.wrap()
        self.second_key()
        self.regrant()
        self.wrap(generation=2, proof="proof-2")
        self.call("plan", event_id="plan-ready", id="plan", tenant="team", generation=1)
        self.call("revoke", event_id="revoke-old", id="plan")
        result = self.call("activate", event_id="activate-forbidden", volume="a",
                           expected_current_generation=2, historical_generation=1)
        self.assertEqual(result["reason"], "historical_key_unreadable")

    def test_stale_envelope_precondition_preserves_current_version(self):
        self.wrap()
        self.second_key()
        self.regrant()
        failed = self.wrap(generation=2, proof="proof-2",
                           expected_previous_generation=0)
        self.assertEqual(failed["reason"], "stale_envelope_precondition")
        with db(self.path) as connection:
            self.assertEqual(availability(connection, "a")["generation"], 1)


if __name__ == "__main__":
    unittest.main()
