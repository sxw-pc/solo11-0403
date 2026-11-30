"""Finite binary key-material mock, not a cryptography implementation.

A public nonzero coefficient vector names a linear combination of independent
unknown secret bits. The mock answers whether actually held key material can
reconstruct another key. It does not expose or generate production secrets.
"""
from .store import many,one

def reduces(vectors,target):
    basis={}
    for value in vectors:
        value=int(value)
        while value:
            bit=value.bit_length()-1
            if bit in basis:value^=basis[bit]
            else:basis[bit]=value;break
    value=int(target)
    while value:
        bit=value.bit_length()-1
        if bit not in basis:return False
        value^=basis[bit]
    return True

def held(c,tenant):
    return [r['material'] for r in many(c,"SELECT DISTINCT d.material FROM object_deks d JOIN object_wraps w ON w.dek=d.id JOIN keys k ON k.tenant=w.tenant AND k.generation=w.generation WHERE d.state='active' AND w.state='live' AND w.tenant=? AND k.status='active' AND k.proof=w.proof",(tenant,))]

def can_read(c,tenant,dek):
    item=one(c,'SELECT * FROM object_deks WHERE id=?',(dek,))
    return bool(item and reduces(held(c,tenant),item['material']))

def recover(c,p):
    item=one(c,'SELECT * FROM object_deks WHERE id=?',(p['dek'],))
    volume=one(c,'SELECT * FROM volumes WHERE id=?',(p['volume'],))
    if not item or not volume or volume['tenant']!=p['actor'] or not can_read(c,p['actor'],p['dek']):
        return {'status':'rejected','reason':'material_not_reconstructible_for_actor'}
    c.execute("UPDATE object_deks SET state='active' WHERE id=?",(p['dek'],))
    return {'status':'recovered','dek':p['dek']}
