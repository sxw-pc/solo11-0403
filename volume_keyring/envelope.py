"""Volume envelope rewrap, historical readability and restore checks."""

from .key import current
from .store import one, decision, fingerprint


def _attempt(c, p, state, reason, previous):
    c.execute("INSERT INTO wrap_attempts VALUES(?,?,?,?,?,?)",
              (p["event_id"], p["volume"], int(p["generation"]), state,
               reason, previous))
    decision(c, p["volume"], "wrap", state,
             {"target_generation": int(p["generation"]), "reason": reason,
              "previous_generation": previous})
    return {"status": state, "reason": reason,
            "previous_generation": previous, "generation": int(p["generation"])}


def wrap(c, p):
    tenant, volume_id = str(p["tenant"]), str(p["volume"])
    target = int(p["generation"])
    volume = one(c, "SELECT * FROM volumes WHERE id=?", (volume_id,))
    old = one(c, "SELECT * FROM envelopes WHERE volume=?", (volume_id,))
    previous = old["generation"] if old else None
    if not volume or volume["tenant"] != tenant:
        return _attempt(c, p, "rejected", "unknown_or_foreign_volume", previous)
    if not volume["online"]:
        return _attempt(c, p, "deferred", "volume_offline", previous)
    if old and availability(c, volume_id)["status"] != "usable":
        return _attempt(c, p, "rejected", "source_envelope_unreadable", previous)
    grant = one(c, "SELECT * FROM grants WHERE tenant=? AND volume=?", (tenant, volume_id))
    if not grant or not grant["allowed"]:
        return _attempt(c, p, "rejected", "authorization_revoked", previous)
    if grant["generation"] != target:
        return _attempt(c, p, "rejected", "grant_generation_mismatch", previous)
    latest = current(c, tenant)
    if not latest or latest["generation"] != target:
        return _attempt(c, p, "rejected", "not_current_key_generation", previous)
    if latest["proof"] != p.get("proof"):
        return _attempt(c, p, "rejected", "key_proof_mismatch", previous)
    if old and target <= old["generation"]:
        return _attempt(c, p, "rejected", "nonadvancing_envelope", previous)
    expected = p.get("expected_previous_generation")
    if expected is not None and previous != expected:
        return _attempt(c, p, "rejected", "stale_envelope_precondition", previous)
    if not p.get("wrapped"):
        return _attempt(c, p, "rejected", "empty_wrapped_key", previous)
    if p.get("wrapped_digest") and p["wrapped_digest"] != fingerprint(p["wrapped"]):
        return _attempt(c, p, "rejected", "wrapped_payload_digest_mismatch", previous)
    if p.get("simulate_failure"):
        return _attempt(c, p, "failed", "rewrap_interrupted_before_commit", previous)
    c.execute("INSERT INTO envelope_versions VALUES(?,?,?,?,?,?)",
              (volume_id, target, str(p["wrapped"]), latest["proof"],
               "readable", p["event_id"]))
    c.execute("INSERT INTO envelopes VALUES(?,?,?,?,?) ON CONFLICT(volume) DO UPDATE SET"
              " generation=excluded.generation,wrapped=excluded.wrapped,"
              " proof=excluded.proof,status=excluded.status",
              (volume_id, target, str(p["wrapped"]), latest["proof"], "usable"))
    c.execute("INSERT INTO wrap_attempts VALUES(?,?,?,?,?,?)",
              (p["event_id"], volume_id, target, "committed", "atomic_rewrap", previous))
    decision(c, volume_id, "wrap", "usable",
             {"from": previous, "to": target, "event_id": p["event_id"]})
    return {"status": "usable", "generation": target,
            "previous_generation": previous, "wrapped_digest": fingerprint(p["wrapped"])}


def availability(c, volume_id, generation=None):
    volume = one(c, "SELECT * FROM volumes WHERE id=?", (volume_id,))
    if not volume:
        return {"status": "unavailable", "reason": "unknown_volume"}
    if generation is None:
        env = one(c, "SELECT * FROM envelopes WHERE volume=?", (volume_id,))
    else:
        env = one(c, "SELECT generation,wrapped,proof,state AS status"
                  " FROM envelope_versions WHERE volume=? AND generation=?",
                  (volume_id, int(generation)))
    if not env:
        return {"status": "unavailable", "reason": "missing_envelope"}
    key = one(c, "SELECT * FROM keys WHERE tenant=? AND generation=?",
              (volume["tenant"], env["generation"]))
    if not key or key["status"] != "active":
        reason = "key_lost" if key and key["status"] == "lost" else "key_revoked"
        return {"status": "unavailable", "reason": reason,
                "generation": env["generation"]}
    if key["proof"] != env["proof"]:
        return {"status": "quarantined", "reason": "proof_mismatch",
                "generation": env["generation"]}
    if env["status"] not in {"usable", "readable"}:
        return {"status": "unavailable", "reason": "envelope_inactive",
                "generation": env["generation"]}
    return {"status": "usable", "generation": env["generation"],
            "wrapped_digest": fingerprint(env["wrapped"])}


def restore(c, p):
    volume_id = str(p["volume"])
    expected = int(p["expected_generation"])
    current_env = availability(c, volume_id)
    if current_env["status"] != "usable":
        status, reason = "rejected", current_env["reason"]
    elif current_env["generation"] != expected:
        status, reason = "rejected", "restore_generation_mismatch"
    else:
        status, reason = "restorable", "current_envelope_verified"
    c.execute("INSERT INTO restore_checks VALUES(?,?,?,?,?)",
              (p["event_id"], volume_id, expected, status, reason))
    decision(c, volume_id, "restore", status,
             {"expected_generation": expected, "observed": current_env})
    return {"status": status, "reason": reason,
            "expected_generation": expected,
            "observed_generation": current_env.get("generation")}


def activate_historical(c, p):
    """Promote an already retained envelope during an authorized recovery."""
    volume_id = str(p["volume"])
    target = int(p["historical_generation"])
    expected = int(p["expected_current_generation"])
    volume = one(c, "SELECT * FROM volumes WHERE id=?", (volume_id,))
    current_row = one(c, "SELECT * FROM envelopes WHERE volume=?", (volume_id,))
    history = one(c, "SELECT * FROM envelope_versions WHERE volume=? AND generation=?",
                  (volume_id, target))
    if not volume or not current_row:
        status, reason = "rejected", "unknown_current_envelope"
    elif current_row["generation"] != expected:
        status, reason = "rejected", "stale_recovery_precondition"
    elif not history:
        status, reason = "rejected", "historical_envelope_missing"
    elif availability(c, volume_id, target)["status"] != "usable":
        status, reason = "rejected", "historical_key_unreadable"
    else:
        status, reason = "activated", "historical_envelope_restored"
        c.execute("UPDATE envelopes SET generation=?,wrapped=?,proof=?,status='usable'"
                  " WHERE volume=?",
                  (target, history["wrapped"], history["proof"], volume_id))
    c.execute("INSERT INTO recovery_actions VALUES(?,?,?,?,?,?)",
              (p["event_id"], volume_id, expected, target, status, reason))
    decision(c, volume_id, "activate", status,
             {"from": expected, "to": target, "reason": reason})
    return {"status": status, "reason": reason, "volume": volume_id,
            "from_generation": expected, "to_generation": target}
