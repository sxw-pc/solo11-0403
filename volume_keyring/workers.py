"""Local FIFO rewrap workers with observable channel and source-handle effects."""
import json
from . import envelope,key
from .store import one,many,fingerprint

SCHEMA='''
CREATE TABLE IF NOT EXISTS rotation_channels(id TEXT PRIMARY KEY,blocked TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rotation_tasks(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,volume TEXT NOT NULL,tenant TEXT NOT NULL,target INTEGER NOT NULL,proof TEXT NOT NULL,new_wrapped TEXT NOT NULL,cost INTEGER NOT NULL,release INTEGER NOT NULL,channels TEXT NOT NULL,expected_source INTEGER NOT NULL,state TEXT NOT NULL,channel TEXT,started INTEGER,ends INTEGER,source_generation INTEGER,source_payload TEXT,handle_live INTEGER NOT NULL DEFAULT 0,result TEXT);
CREATE TABLE IF NOT EXISTS rotation_clock(singleton INTEGER PRIMARY KEY,now INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS staged_key_readiness(tenant TEXT NOT NULL,generation INTEGER NOT NULL,ready INTEGER NOT NULL,PRIMARY KEY(tenant,generation));
'''
def initialize(c):
    for statement in SCHEMA.split(';'):
        if statement.strip():c.execute(statement)
    c.execute('INSERT OR IGNORE INTO rotation_clock VALUES(1,0)')
def channel(c,p):
    blocks=p.get('blocked',[])
    if any(not isinstance(x,list) or len(x)!=2 or not all(isinstance(t,int) for t in x) or not 0<=x[0]<x[1]<=20 for x in blocks):
        return {'status':'rejected','reason':'invalid_channel_calendar'}
    if one(c,'SELECT * FROM rotation_channels WHERE id=?',(p['id'],)):
        return {'status':'rejected','reason':'channel_is_immutable'}
    c.execute('INSERT INTO rotation_channels VALUES(?,?)',(p['id'],json.dumps(blocks)))
    return {'status':'registered','channel':p['id']}
def enqueue(c,p):
    volume=one(c,'SELECT * FROM volumes WHERE id=?',(p['volume'],))
    current=envelope.availability(c,p['volume'])
    allowed=p['channels']
    if not volume or volume['tenant']!=p['tenant'] or current['status']!='usable' or current['generation']!=p['expected_source']:
        return {'status':'rejected','reason':'source_volume_not_readable_at_generation'}
    if not isinstance(p['cost'],int) or not 1<=p['cost']<=4 or not isinstance(p['release'],int) or not 0<=p['release']<=10 or not allowed or len(allowed)!=len(set(allowed)) or any(not one(c,'SELECT 1 FROM rotation_channels WHERE id=?',(ch,)) for ch in allowed):
        return {'status':'rejected','reason':'invalid_work_profile'}
    c.execute('INSERT INTO rotation_tasks(id,volume,tenant,target,proof,new_wrapped,cost,release,channels,expected_source,state) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(p['id'],p['volume'],p['tenant'],p['target'],p['proof'],p['new_wrapped'],p['cost'],p['release'],json.dumps(allowed),p['expected_source'],'queued'))
    return {'status':'queued','task':p['id']}
def _may_start(c,job,ch,now):
    if job['release']>now or ch['id'] not in json.loads(job['channels']):return False
    if any(now<b and now+job['cost']>a for a,b in json.loads(ch['blocked'])):return False
    if one(c,"SELECT 1 FROM rotation_tasks WHERE state='running' AND tenant=?",(job['tenant'],)):return False
    volume=one(c,'SELECT * FROM volumes WHERE id=?',(job['volume'],))
    source=envelope.availability(c,job['volume'])
    target=key.current(c,job['tenant'])
    grant=one(c,'SELECT * FROM grants WHERE tenant=? AND volume=?',(job['tenant'],job['volume']))
    return bool(volume and volume['online'] and source['status']=='usable' and source['generation']==job['expected_source'] and target and target['generation']==job['target'] and target['proof']==job['proof'] and grant and grant['allowed'] and grant['generation']==job['target'])
def tick(c,p):
    now=p['now'];clock=one(c,'SELECT now FROM rotation_clock WHERE singleton=1')['now']
    if not isinstance(now,int) or now<clock:return {'status':'rejected','reason':'worker_clock_retroactive'}
    c.execute('UPDATE rotation_clock SET now=? WHERE singleton=1',(now,))
    finished=[];started=[]
    for job in many(c,"SELECT * FROM rotation_tasks WHERE state='running' AND ends<=? ORDER BY id",(now,)):
        result=envelope.wrap(c,{'event_id':'worker-finish-'+job['id'],'tenant':job['tenant'],'volume':job['volume'],'generation':job['target'],'proof':job['proof'],'wrapped':job['new_wrapped'],'expected_previous_generation':job['expected_source']})
        state='committed' if result['status']=='usable' else 'failed'
        c.execute('UPDATE rotation_tasks SET state=?,source_payload=NULL,handle_live=0,result=? WHERE id=?',(state,json.dumps(result),job['id']))
        finished.append({'task':job['id'],'state':state,'result':result})
    for ch in many(c,'SELECT * FROM rotation_channels ORDER BY id'):
        if one(c,"SELECT 1 FROM rotation_tasks WHERE state='running' AND channel=?",(ch['id'],)):continue
        for job in many(c,"SELECT * FROM rotation_tasks WHERE state='queued' ORDER BY seq"):
            if not _may_start(c,job,ch,now):continue
            source=one(c,'SELECT * FROM envelopes WHERE volume=?',(job['volume'],))
            c.execute("UPDATE rotation_tasks SET state='running',channel=?,started=?,ends=?,source_generation=?,source_payload=?,handle_live=1 WHERE id=?",(ch['id'],now,now+job['cost'],source['generation'],source['proof'],job['id']))
            started.append({'task':job['id'],'channel':ch['id'],'ends':now+job['cost']});break
    return {'status':'ticked','now':now,'finished':finished,'started':started}
def inspect(c,p):
    job=one(c,'SELECT * FROM rotation_tasks WHERE id=?',(p['id'],))
    if not job:return {'status':'rejected','reason':'unknown_task'}
    return {'status':job['state'],'task':job['id'],'channel':job['channel'],'started':job['started'],'ends':job['ends'],'source_generation':job['source_generation'],'handle_live':bool(job['handle_live'])}
def read_handle(c,p):
    job=one(c,'SELECT * FROM rotation_tasks WHERE id=?',(p['id'],))
    if not job or job['tenant']!=p['tenant'] or not job['handle_live']:
        return {'status':'unavailable','reason':'worker_handle_not_live_for_tenant'}
    volume=p.get('volume',job['volume'])
    owner=one(c,'SELECT tenant FROM volumes WHERE id=?',(volume,))
    old=one(c,'SELECT * FROM envelope_versions WHERE volume=? AND generation=?',(volume,job['source_generation']))
    material=one(c,'SELECT * FROM keys WHERE tenant=? AND generation=?',(job['tenant'],job['source_generation']))
    # A directory revocation does not withdraw an already-held device key handle.
    # Physical loss is a separate trusted incident and disables all its copies.
    if not owner or owner['tenant']!=job['tenant'] or not old or old['proof']!=job['source_payload'] or not material or material['status']=='lost':
        return {'status':'unavailable','reason':'source_handle_cannot_open_requested_envelope'}
    return {'status':'usable','source_generation':job['source_generation'],'volume':volume,'wrapped_digest':fingerprint(old['wrapped'])}
HANDLERS={'rotation-channel':channel,'rotation-enqueue':enqueue,'rotation-tick':tick,'rotation-inspect':inspect,'rotation-read-handle':read_handle}
