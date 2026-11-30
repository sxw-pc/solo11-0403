"""Offline CLI: each operation accepts a deterministic local fixture."""

import argparse
import json

from . import envelope, key, revoke, workers
from .store import db, decision, fingerprint, one


def read(c, p):
    result = envelope.availability(c, str(p["volume"]), p.get("generation"))
    source_digest = fingerprint({"volume": p["volume"],
                                 "requested_generation": p.get("generation"),
                                 "result": result})
    c.execute("INSERT INTO availability_proofs"
              "(volume,generation,status,reason,source_digest) VALUES(?,?,?,?,?)",
              (p["volume"], result.get("generation"), result["status"],
               result.get("reason", "verified"), source_digest))
    decision(c, p["volume"], "readability", result["status"],
             {"requested_generation": p.get("generation"),
              "source_digest": source_digest})
    return {**result, "volume": p["volume"], "evidence_digest": source_digest}


def report(c, p):
    tenant = str(p["tenant"])
    records = []
    for volume in c.execute("SELECT id FROM volumes WHERE tenant=? ORDER BY id", (tenant,)):
        item = envelope.availability(c, volume["id"])
        records.append({"volume": volume["id"], **item})
    key_rows = [dict(item) for item in c.execute(
        "SELECT generation,status FROM keys WHERE tenant=? ORDER BY generation", (tenant,))]
    plan_rows = [dict(item) for item in c.execute(
        "SELECT id,generation,status FROM revocations WHERE tenant=? ORDER BY id", (tenant,))]
    payload = {"tenant": tenant, "keys": key_rows, "volumes": records, "plans": plan_rows}
    return {**payload, "evidence_digest": fingerprint(payload)}


HANDLERS = {
    "key": key.create,
    "grant": key.grant,
    "volume": key.register,
    "lose": key.lose,
    "wrap": envelope.wrap,
    "envelope": envelope.wrap,
    "restore": envelope.restore,
    "activate": envelope.activate_historical,
    "read": read,
    "plan": revoke.plan,
    "revoke": revoke.finish,
}
HANDLERS.update(workers.HANDLERS)
HANDLERS.update({'key-stage':key.stage,'key-activate':key.activate_staged})


def run(path, kind, p):
    if kind == "report":
        with db(path) as connection:
            return report(connection, p)
    setup = p.get("setup", [])
    for step in setup:
        outcome = run(path, step["command"], step["request"])
        if outcome["status"] in {"rejected", "deferred", "failed", "blocked"} and outcome["status"] not in step.get("allow_status", []):
            return {"status": "blocked", "reason": "fixture_setup_failed",
                    "upstream": outcome}
    payload = {field: value for field, value in p.items() if field != "setup"}
    with db(path) as connection:
        workers.initialize(connection)
        old = one(connection, "SELECT * FROM events WHERE id=?", (payload["event_id"],))
        if old:
            if json.loads(old["payload"]) != payload or old["kind"] != kind:
                raise ValueError("changed replay")
            return json.loads(old["result"])
        result = HANDLERS[kind](connection, payload)
        connection.execute("INSERT INTO events VALUES(?,?,?,?)",
                           (payload["event_id"], kind,
                            json.dumps(payload, sort_keys=True),
                            json.dumps(result, sort_keys=True)))
        decision(connection, str(payload.get("volume") or payload.get("tenant") or payload.get("id")),
                 kind, result["status"],
                 {"event_id": payload["event_id"], "reason": result.get("reason"),
                  "input_digest": fingerprint(payload)})
        return result


def main():
    parser = argparse.ArgumentParser(description="Offline volume key generation and revocation")
    parser.add_argument("command", choices=[*HANDLERS, "report"])
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--db", default="volume-keyring.sqlite")
    args = parser.parse_args()
    with open(args.fixture, encoding="utf8") as stream:
        request = json.load(stream)
    print(json.dumps(run(args.db, args.command, request),
                     ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
