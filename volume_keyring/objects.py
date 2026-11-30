"""Local shared-ciphertext mock. No real cryptography, KMS or external I/O.

Readability is computed from actual retained references, envelope-backed DEK
wraps and the original key-generation directory. Payloads are synthetic bytes.
The primitive commands perform individual storage operations, not lifecycle
planning or automatic migration.
"""
from . import envelope
from .store import one, many, fingerprint
from . import material

SCHEMA='''
CREATE TABLE IF NOT EXISTS object_deks(id TEXT PRIMARY KEY,state TEXT NOT NULL,material INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS object_blobs(id TEXT PRIMARY KEY,dek TEXT NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS object_refs(id TEXT PRIMARY KEY,volume TEXT NOT NULL,blob TEXT NOT NULL,retain_until INTEGER NOT NULL,state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS object_wraps(id TEXT PRIMARY KEY,dek TEXT NOT NULL,tenant TEXT NOT NULL,generation INTEGER NOT NULL,proof TEXT NOT NULL,state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS object_actions(id TEXT PRIMARY KEY,kind TEXT NOT NULL,subject TEXT NOT NULL,status TEXT NOT NULL);
'''

def initialize(c):
    for statement in SCHEMA.split(';'):
        if statement.strip():c.execute(statement)

def live_wraps(c,dek,tenant=None):
    rows=many(c,"SELECT w.* FROM object_wraps w JOIN keys k ON k.tenant=w.tenant AND k.generation=w.generation WHERE w.dek=? AND w.state='live' AND k.status='active' AND k.proof=w.proof ORDER BY w.id",(dek,))
    return [r for r in rows if tenant is None or r['tenant']==tenant]

def _volume(c,volume,actor):
    row=one(c,'SELECT * FROM volumes WHERE id=?',(volume,))
    return row if row and row['tenant']==actor else None

def declare(c,p):
    if one(c,'SELECT * FROM object_deks WHERE id=?',(p['dek'],)):
        return {'status':'rejected','reason':'dek_exists'}
    maximum=one(c,'SELECT COALESCE(MAX(material),0) AS value FROM object_deks')['value']
    coefficient=p.get('material',1<<int(maximum).bit_length())
    if isinstance(coefficient,bool) or not isinstance(coefficient,int) or not 1<=coefficient<=255:
        return {'status':'rejected','reason':'material_must_be_nonzero_8bit_vector'}
    c.execute("INSERT INTO object_deks VALUES(?,'active',?)",(p['dek'],coefficient))
    return {'status':'declared','dek':p['dek']}

def put(c,p):
    dek=one(c,'SELECT * FROM object_deks WHERE id=?',(p['dek'],))
    if not dek or dek['state']!='active':return {'status':'rejected','reason':'dek_not_active'}
    c.execute("INSERT INTO object_blobs VALUES(?,?,?,?,'live')",(p['blob'],p['dek'],p['payload'],fingerprint(p['payload'])))
    return {'status':'stored','blob':p['blob'],'digest':fingerprint(p['payload'])}

def seal(c,p):
    volume=_volume(c,p['volume'],p['actor'])
    if not volume or envelope.availability(c,p['volume'])['status']!='usable':
        return {'status':'rejected','reason':'envelope_not_usable_for_actor'}
    dek=one(c,'SELECT * FROM object_deks WHERE id=?',(p['dek'],))
    if not dek or dek['state']!='active':return {'status':'rejected','reason':'dek_not_active'}
    env=one(c,'SELECT * FROM envelopes WHERE volume=?',(p['volume'],))
    c.execute("INSERT INTO object_wraps VALUES(?,?,?,?,?,'live')",(p['id'],p['dek'],p['actor'],env['generation'],env['proof']))
    return {'status':'sealed','wrap':p['id'],'generation':env['generation']}

def attach(c,p):
    blob=one(c,'SELECT * FROM object_blobs WHERE id=?',(p['blob'],))
    if not _volume(c,p['volume'],p['actor']) or not blob or blob['state']!='live' or not material.can_read(c,p['actor'],blob['dek']):
        return {'status':'rejected','reason':'volume_or_wrapped_object_unavailable'}
    if p['retain_until']<0:return {'status':'rejected','reason':'negative_retention'}
    c.execute("INSERT INTO object_refs VALUES(?,?,?,?,'live')",(p['id'],p['volume'],p['blob'],p['retain_until']))
    return {'status':'attached','ref':p['id'],'blob':p['blob']}

def read(c,p):
    ref=one(c,'SELECT * FROM object_refs WHERE id=?',(p['ref'],))
    volume=_volume(c,ref['volume'],p['actor']) if ref else None
    blob=one(c,'SELECT * FROM object_blobs WHERE id=?',(ref['blob'],)) if ref else None
    dek=one(c,'SELECT * FROM object_deks WHERE id=?',(blob['dek'],)) if blob else None
    if not volume or ref['state']!='live' or not blob or blob['state']!='live' or not dek or not material.can_read(c,p['actor'],blob['dek']):
        return {'status':'unavailable','reason':'no_live_reference_ciphertext_or_key_path'}
    return {'status':'readable','blob':blob['id'],'dek':dek['id'],'payload':blob['payload'],'digest':blob['digest']}

def release(c,p):
    ref=one(c,'SELECT * FROM object_refs WHERE id=?',(p['ref'],))
    if not ref or not _volume(c,ref['volume'],p['actor']):return {'status':'rejected','reason':'reference_not_owned'}
    if p['at']<ref['retain_until']:return {'status':'blocked','reason':'retention_active'}
    c.execute("UPDATE object_refs SET state='released' WHERE id=?",(p['ref'],))
    return {'status':'released','ref':p['ref']}

def drop_wrap(c,p):
    wrap=one(c,'SELECT * FROM object_wraps WHERE id=?',(p['id'],))
    if not wrap or wrap['tenant']!=p['actor']:return {'status':'rejected','reason':'wrap_not_owned'}
    c.execute("UPDATE object_wraps SET state='destroyed' WHERE id=?",(p['id'],))
    return {'status':'destroyed','wrap':p['id']}

def copy(c,p):
    source=read(c,{'ref':p['ref'],'actor':p['actor']})
    if source['status']!='readable':return source
    if source['dek']==p['new_dek']:return {'status':'rejected','reason':'copy_requires_distinct_dek'}
    dek=one(c,'SELECT * FROM object_deks WHERE id=?',(p['new_dek'],))
    if not dek or dek['state']!='active' or not live_wraps(c,p['new_dek'],p['actor']):
        return {'status':'rejected','reason':'destination_dek_unavailable'}
    c.execute("INSERT INTO object_blobs VALUES(?,?,?,?,'live')",(p['new_blob'],p['new_dek'],source['payload'],source['digest']))
    return {'status':'copied','blob':p['new_blob'],'digest':source['digest']}

def repoint(c,p):
    ref=one(c,'SELECT * FROM object_refs WHERE id=?',(p['ref'],))
    old=read(c,{'ref':p['ref'],'actor':p['actor']})
    new=one(c,'SELECT * FROM object_blobs WHERE id=?',(p['new_blob'],))
    if not ref or old['status']!='readable' or ref['blob']!=p['expected_blob']:
        return {'status':'rejected','reason':'stale_or_unreadable_reference'}
    if not new or new['state']!='live' or new['digest']!=old['digest'] or not live_wraps(c,new['dek'],p['actor']):
        return {'status':'rejected','reason':'copy_not_readable_or_content_changed'}
    c.execute('UPDATE object_refs SET blob=? WHERE id=?',(p['new_blob'],p['ref']))
    return {'status':'repointed','ref':p['ref'],'blob':p['new_blob']}

def purge(c,p):
    blob=one(c,'SELECT * FROM object_blobs WHERE id=?',(p['blob'],))
    if not blob:return {'status':'rejected','reason':'unknown_blob'}
    refs=many(c,"SELECT * FROM object_refs WHERE blob=? AND state='live' AND retain_until>?",(p['blob'],p['at']))
    if refs:return {'status':'blocked','reason':'retained_references','refs':[r['id'] for r in refs]}
    c.execute("UPDATE object_blobs SET state='purged',payload='' WHERE id=?",(p['blob'],))
    return {'status':'purged','blob':p['blob']}

def destroy_dek(c,p):
    refs=many(c,"SELECT r.id FROM object_refs r JOIN object_blobs b ON b.id=r.blob WHERE b.dek=? AND b.state='live' AND r.state='live' AND r.retain_until>? ORDER BY r.id",(p['dek'],p['at']))
    if refs:return {'status':'blocked','reason':'retained_references','refs':[r['id'] for r in refs]}
    c.execute("UPDATE object_deks SET state='destroyed' WHERE id=?",(p['dek'],))
    c.execute("UPDATE object_wraps SET state='destroyed' WHERE dek=?",(p['dek'],))
    return {'status':'destroyed','dek':p['dek']}

HANDLERS={'object-dek':declare,'object-put':put,'object-seal':seal,'object-attach':attach,'object-read':read,'object-release':release,'object-drop-wrap':drop_wrap,'object-copy':copy,'object-repoint':repoint,'object-purge':purge,'object-destroy-dek':destroy_dek,'object-recover-dek':material.recover}
