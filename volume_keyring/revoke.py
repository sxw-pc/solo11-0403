"""Old-generation revocation plans and per-volume availability evidence."""

import json

from .envelope import availability
from .store import decision, fingerprint, many, one


def _inventory(c, tenant):
    return many(c, "SELECT v.id, e.generation FROM volumes v"
                " LEFT JOIN envelopes e ON e.volume=v.id"
                " WHERE v.tenant=? ORDER BY v.id", (tenant,))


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
    if not successor:
        status, reason = "blocked", "no_active_successor"
    elif blocked:
        status, reason = "blocked", "current_envelopes_depend_on_old_key"
    else:
        status, reason = "ready", "all_wrapped_volumes_moved"
    evidence = {"blocked": blocked, "successor": successor["generation"] if successor else None}
    c.execute("INSERT INTO revocations VALUES(?,?,?,?,?)",
              (plan_id, tenant, generation, status, json.dumps(evidence, sort_keys=True)))
    decision(c, tenant, "revocation", status,
             {"generation": generation, "reason": reason, **evidence})
    return {"status": status, "reason": reason,
            "blocked_volumes": blocked,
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
    successor = one(c, "SELECT * FROM keys WHERE tenant=? AND generation>?"
                    " AND status='active' ORDER BY generation LIMIT 1",
                    (tenant, generation))
    blocked = _items(c, plan_id, tenant, generation)
    if not successor or blocked:
        reason = "no_active_successor" if not successor else "partial_rotation"
        c.execute("UPDATE revocations SET status='blocked',evidence=? WHERE id=?",
                  (json.dumps({"blocked": blocked, "reason": reason}, sort_keys=True), plan_id))
        decision(c, tenant, "revocation", "blocked",
                 {"generation": generation, "blocked": blocked, "reason": reason})
        return {"status": "blocked", "reason": reason, "blocked_volumes": blocked}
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
