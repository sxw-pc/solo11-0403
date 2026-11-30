import hashlib,json,sqlite3
from contextlib import contextmanager
SCHEMA='''
CREATE TABLE IF NOT EXISTS keys(tenant TEXT, generation INTEGER, proof TEXT, status TEXT, PRIMARY KEY(tenant,generation));
CREATE TABLE IF NOT EXISTS grants(tenant TEXT, volume TEXT, allowed INTEGER, generation INTEGER, revision INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(tenant,volume));
CREATE TABLE IF NOT EXISTS volumes(id TEXT PRIMARY KEY, tenant TEXT, online INTEGER, status TEXT, revision INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS envelopes(volume TEXT PRIMARY KEY, generation INTEGER, wrapped TEXT, proof TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS envelope_versions(volume TEXT, generation INTEGER, wrapped TEXT, proof TEXT, state TEXT, event_id TEXT, PRIMARY KEY(volume,generation));
CREATE TABLE IF NOT EXISTS wrap_attempts(event_id TEXT PRIMARY KEY, volume TEXT, target_generation INTEGER, state TEXT, reason TEXT, previous_generation INTEGER);
CREATE TABLE IF NOT EXISTS key_incidents(event_id TEXT PRIMARY KEY, tenant TEXT, generation INTEGER, kind TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS revocations(id TEXT PRIMARY KEY, tenant TEXT, generation INTEGER, status TEXT, evidence TEXT);
CREATE TABLE IF NOT EXISTS revocation_items(plan_id TEXT, volume TEXT, initial_generation INTEGER, current_generation INTEGER, state TEXT, PRIMARY KEY(plan_id,volume));
CREATE TABLE IF NOT EXISTS restore_checks(request_id TEXT PRIMARY KEY, volume TEXT, expected_generation INTEGER, status TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS recovery_actions(event_id TEXT PRIMARY KEY, volume TEXT, from_generation INTEGER, to_generation INTEGER, status TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS availability_proofs(id INTEGER PRIMARY KEY, volume TEXT, generation INTEGER, status TEXT, reason TEXT, source_digest TEXT);
CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, kind TEXT, payload TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, object_id TEXT, kind TEXT, result TEXT, evidence TEXT);
'''
@contextmanager
def db(path):
    c=sqlite3.connect(path);c.row_factory=sqlite3.Row;c.executescript(SCHEMA)
    for table,column in [('grants','revision'),('volumes','revision')]:
        existing={r['name'] for r in c.execute(f'PRAGMA table_info({table})')}
        if column not in existing:
            c.execute(f'ALTER TABLE {table} ADD COLUMN {column} INTEGER NOT NULL DEFAULT 1')
    try:yield c;c.commit()
    except:c.rollback();raise
    finally:c.close()
def one(c,sql,args=()):
    r=c.execute(sql,args).fetchone();return dict(r) if r else None
def many(c,sql,args=()):return [dict(r) for r in c.execute(sql,args)]
def decision(c,obj,kind,result,evidence):
    c.execute('INSERT INTO decisions(object_id,kind,result,evidence) VALUES(?,?,?,?)',
              (obj,kind,result,json.dumps(evidence,sort_keys=True)))
def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
