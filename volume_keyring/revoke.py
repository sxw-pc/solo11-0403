"""Old-generation revocation plans and per-volume availability evidence."""

import json

from . import material
from .envelope import availability
from .store import decision, fingerprint, many, one


def _inventory(c, tenant):
    return many(c, "SELECT v.id, e.generation FROM volumes v"
                " LEFT JOIN envelopes e ON e.volume=v.id"
                " WHERE v.tenant=? ORDER BY v.id", (tenant,))


def _object_dependents(c, tenant, generation, at=0):
    """Live retained references whose tenant can only read the object through
    the key generation being revoked. A DEK without a same-name new-generation
    wrap still reads when the new-generation material span reconstructs it."""
    rows = many(c, "SELECT r.id AS ref, b.dek AS dek, d.material AS material"
                   " FROM object_refs r JOIN volumes v ON v.id=r.volume"
                   " JOIN object_blobs b ON b.id=r.blob JOIN object_deks d ON d.id=b.dek"
                   " WHERE v.tenant=? AND r.state='live' AND b.state='live'"
                   " AND d.state='active' AND r.retain_until>? ORDER BY r.id",
                (tenant, int(at)))
    blocked = []
    for row in rows:
        if not material.reduces(material.held(c, tenant, generation + 1), row["material"]):
            blocked.append({"ref": row["ref"], "dek": row["dek"]})
    return blocked


def _items(c, plan_id, tenant, generation):
    inventory = _inventory(c, tenant)
    blocked = []
    for item in inventory:
        current = item["generation"]
        status = "blocking" if current == generation else (
            "unwrapped" if current is None else "safe")
        if status == "blocking":
            blocked.append(item["id"])
        c.execute("INSERT INTO revocation_items"
                  "(plan_id,volume,initial_generation,current_generation,state)"
                  " VALUES(?,?,?,?,?) ON CONFLICT(plan_id,volume) DO UPDATE SET"
                  " current_generation=excluded.current_generation,state=excluded.state",
                  (plan_id, item["id"], current, current, status))
    return blocked


def plan(c, p):
    plan_id, tenant = str(p["id"]), str(p["tenant"])
    generation = int(p["generation"])
    at = int(p.get("at", 0))
    if one(c, "SELECT * FROM revocations WHERE id=?", (plan_id,)):
        return {"status": "rejected", "reason": "plan_id_in_use"}
    key = one(c, "SELECT * FROM keys WHERE tenant=? AND generation=?",
              (tenant, generation))
    if not key or key["status"] != "active":
        return {"status": "rejected", "reason": "inactive_key"}
    successor = one(c, "SELECT * FROM keys WHERE tenant=? AND generation>?"
                    " AND status='active' ORDER BY generation LIMIT 1",
                    (tenant, generation))
    blocked = _items(c, plan_id, tenant, generation)
    object_blocked = _object_dependents(c, tenant, generation, at)
    if not successor:
        status, reason = "blocked", "no_active_successor"
    elif blocked:
        status, reason = "blocked", "current_envelopes_depend_on_old_key"
    elif object_blocked:
        status, reason = "blocked", "retained_objects_depend_on_old_generation_wraps"
    else:
        status, reason = "ready", "all_wrapped_volumes_moved"
    evidence = {"blocked": blocked, "object_blocked": object_blocked,
                "successor": successor["generation"] if successor else None}
    c.execute("INSERT INTO revocations VALUES(?,?,?,?,?)",
              (plan_id, tenant, generation, status, json.dumps(evidence, sort_keys=True)))
    decision(c, tenant, "revocation", status,
             {"generation": generation, "reason": reason, **evidence})
    return {"status": status, "reason": reason,
            "blocked_volumes": blocked,
            "blocked_objects": object_blocked,
            "successor_generation": evidence["successor"],
            "evidence_digest": fingerprint(evidence)}


def finish(c, p):
    plan_id = str(p["id"])
    saved = one(c, "SELECT * FROM revocations WHERE id=?", (plan_id,))
    if not saved:
        return {"status": "rejected", "reason": "unknown_plan"}
    if saved["status"] == "done":
        return {"status": "done", "generation": saved["generation"],
                "reason": "idempotent_revocation"}
    tenant, generation = saved["tenant"], saved["generation"]
    at = int(p.get("at", 0))
    successor = one(c, "SELECT * FROM keys WHERE tenant=? AND generation>?"
                    " AND status='active' ORDER BY generation LIMIT 1",
                    (tenant, generation))
    blocked = _items(c, plan_id, tenant, generation)
    object_blocked = _object_dependents(c, tenant, generation, at)
    if not successor or blocked or object_blocked:
        if not successor:
            reason = "no_active_successor"
        elif blocked:
            reason = "partial_rotation"
        else:
            reason = "retained_objects_depend_on_old_generation_wraps"
        evidence = {"blocked": blocked, "object_blocked": object_blocked,
                    "reason": reason}
        c.execute("UPDATE revocations SET status='blocked',evidence=? WHERE id=?",
                  (json.dumps(evidence, sort_keys=True), plan_id))
        decision(c, tenant, "revocation", "blocked",
                 {"generation": generation, "blocked": blocked,
                  "object_blocked": object_blocked, "reason": reason})
        return {"status": "blocked", "reason": reason, "blocked_volumes": blocked,
                "blocked_objects": object_blocked}
    c.execute("UPDATE keys SET status='revoked' WHERE tenant=? AND generation=?",
              (tenant, generation))
    proofs = []
    for item in _inventory(c, tenant):
        result = availability(c, item["id"])
        source_digest = fingerprint({"plan": plan_id, "volume": item["id"],
                                     "generation": item["generation"], "result": result})
        c.execute("INSERT INTO availability_proofs"
                  "(volume,generation,status,reason,source_digest) VALUES(?,?,?,?,?)",
                  (item["id"], item["generation"], result["status"],
                   result.get("reason", "current_key_active"), source_digest))
        proofs.append({"volume": item["id"], **result, "source_digest": source_digest})
    c.execute("UPDATE revocations SET status='done',evidence=? WHERE id=?",
              (json.dumps({"proofs": proofs}, sort_keys=True), plan_id))
    decision(c, tenant, "revocation", "done",
             {"generation": generation, "proofs": proofs})
    return {"status": "done", "generation": generation,
            "availability": proofs, "evidence_digest": fingerprint(proofs)}
