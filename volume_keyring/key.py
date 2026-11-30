"""Tenant key generations, grants, volume inventory and loss incidents."""

from .store import one, many, decision


def current(c, tenant):
    return one(c, "SELECT * FROM keys WHERE tenant=? AND status='active'"
               " ORDER BY generation DESC LIMIT 1", (tenant,))


def create(c, p):
    tenant = str(p["tenant"])
    generation = int(p["generation"])
    latest = one(c, "SELECT MAX(generation) AS g FROM keys WHERE tenant=?", (tenant,))
    expected = (latest["g"] or 0) + 1
    if generation != expected:
        return {"status": "rejected", "reason": "nonsequential_generation", "expected": expected}
    if not p.get("proof"):
        return {"status": "rejected", "reason": "missing_proof"}
    # Every entry that can raise the current generation must respect an active
    # campaign: plain key creation cannot bypass the staged-activation gate.
    from .workers import advancement_blocked
    guard = advancement_blocked(c, tenant, generation)
    if guard:
        return {"status": "rejected", "reason": guard["reason"],
                "campaign": guard["campaign"], "pending": guard["pending"]}
    c.execute("INSERT INTO keys VALUES(?,?,?,?)",
              (tenant, generation, str(p["proof"]), "active"))
    decision(c, tenant, "key", "active", {"generation": generation,
                                        "event_id": p["event_id"]})
    return {"status": "active", "generation": generation,
            "previous_generation": expected - 1 if expected > 1 else None}


def grant(c, p):
    tenant, volume = str(p["tenant"]), str(p["volume"])
    generation = int(p["generation"])
    revision = int(p.get("revision", 1))
    key = one(c, "SELECT * FROM keys WHERE tenant=? AND generation=?",
              (tenant, generation))
    if not key or key["status"] != "active":
        return {"status": "rejected", "reason": "inactive_key"}
    old = one(c, "SELECT * FROM grants WHERE tenant=? AND volume=?", (tenant, volume))
    if old and revision <= old["revision"]:
        return {"status": "rejected", "reason": "stale_grant_revision",
                "current_revision": old["revision"]}
    c.execute("INSERT INTO grants(tenant,volume,allowed,generation,revision)"
              " VALUES(?,?,?,?,?) ON CONFLICT(tenant,volume) DO UPDATE SET"
              " allowed=excluded.allowed,generation=excluded.generation,"
              " revision=excluded.revision",
              (tenant, volume, int(bool(p["allowed"])), generation, revision))
    status = "allowed" if p["allowed"] else "denied"
    decision(c, volume, "grant", status, {"tenant": tenant, "generation": generation,
                                          "revision": revision})
    return {"status": status, "volume": volume, "revision": revision}


def register(c, p):
    volume, tenant = str(p["id"]), str(p["tenant"])
    revision = int(p.get("revision", 1))
    old = one(c, "SELECT * FROM volumes WHERE id=?", (volume,))
    if old and old["tenant"] != tenant:
        return {"status": "rejected", "reason": "volume_tenant_immutable"}
    if old and revision <= old["revision"]:
        return {"status": "rejected", "reason": "stale_volume_revision",
                "current_revision": old["revision"]}
    c.execute("INSERT INTO volumes(id,tenant,online,status,revision)"
              " VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
              " online=excluded.online,status=excluded.status,revision=excluded.revision",
              (volume, tenant, int(bool(p["online"])), "registered", revision))
    decision(c, volume, "inventory", "online" if p["online"] else "offline",
             {"tenant": tenant, "revision": revision})
    return {"status": "registered", "online": bool(p["online"]), "revision": revision}


def lose(c, p):
    tenant, generation = str(p["tenant"]), int(p["generation"])
    key = one(c, "SELECT * FROM keys WHERE tenant=? AND generation=?",
              (tenant, generation))
    if not key or key["status"] != "active":
        return {"status": "rejected", "reason": "key_not_active"}
    affected = [item["id"] for item in many(
        c, "SELECT v.id FROM volumes v JOIN envelopes e ON e.volume=v.id"
        " WHERE v.tenant=? AND e.generation=? ORDER BY v.id", (tenant, generation))]
    c.execute("UPDATE keys SET status='lost' WHERE tenant=? AND generation=?",
              (tenant, generation))
    c.execute("INSERT INTO key_incidents VALUES(?,?,?,?,?)",
              (p["event_id"], tenant, generation, "lost", str(p.get("reason", "unknown"))))
    decision(c, tenant, "loss", "unrecoverable" if affected else "no_current_dependents",
             {"generation": generation, "affected": affected})
    return {"status": "lost", "generation": generation,
            "unrecoverable_volumes": affected}


def stage(c, p):
    """Register a future generation without making it current."""
    tenant,generation=str(p['tenant']),int(p['generation'])
    latest=one(c,'SELECT MAX(generation) AS g FROM keys WHERE tenant=?',(tenant,))
    if generation!=(latest['g'] or 0)+1 or not p.get('proof') or not isinstance(p['ready'],int) or p['ready']<0:
        return {'status':'rejected','reason':'invalid_staged_generation'}
    c.execute("INSERT INTO keys VALUES(?,?,?,'staged')",(tenant,generation,p['proof']))
    c.execute('INSERT INTO staged_key_readiness VALUES(?,?,?)',(tenant,generation,p['ready']))
    decision(c,tenant,'key-stage','staged',{'generation':generation,'ready':p['ready']})
    return {'status':'staged','generation':generation,'ready':p['ready']}


def activate_staged(c,p):
    tenant,generation=str(p['tenant']),int(p['generation'])
    target=one(c,'SELECT * FROM keys WHERE tenant=? AND generation=?',(tenant,generation))
    readiness=one(c,'SELECT * FROM staged_key_readiness WHERE tenant=? AND generation=?',(tenant,generation))
    active=current(c,tenant)
    if not target or target['status']!='staged' or not readiness or p['at']<readiness['ready'] or (active and active['generation']>=generation):
        return {'status':'rejected','reason':'staged_key_not_ready_or_advancing'}
    clock=one(c,'SELECT now FROM rotation_clock WHERE singleton=1')['now']
    if p['at']<clock:return {'status':'rejected','reason':'activation_clock_retroactive'}
    from .workers import advancement_blocked
    guard=advancement_blocked(c,tenant,generation)
    if guard:
        return {'status':'rejected','reason':guard['reason'],
                'campaign':guard['campaign'],'pending':guard['pending']}
    c.execute('UPDATE rotation_clock SET now=? WHERE singleton=1',(p['at'],))
    c.execute("UPDATE keys SET status='active' WHERE tenant=? AND generation=?",(tenant,generation))
    decision(c,tenant,'key-activate','active',{'generation':generation,'at':p['at']})
    return {'status':'active','generation':generation,'at':p['at']}
