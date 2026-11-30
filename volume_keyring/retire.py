"""Joint tenant-retirement destruction arrangements.

A retirement request is bound to concrete old blob identities and seals the
material directory at request time. Two executable arrangements are offered:

* ``copy_purge``      - copy the still-retained contents of every target blob
                        to an independent destination DEK, repoint the retained
                        references, then physically purge the old blobs. Old
                        material stays available for other uses.
* ``material_shrink`` - migrate every retained object whose material is about
                        to lose availability onto the destination DEK, then
                        destroy the smallest sealed DEK set that pushes the
                        target materials outside the reconstructible span.

Every primitive move is submitted as its own event with a real receipt.
Interruptions resume from the facts already committed; nothing is reset and
there is no rollback batch. A destruction verdict must prove both that each
surviving target blob's material is outside the active span of the sealed,
fixed material directory, and that every live retained reference still reads
its original content. Purge receipts exclude a blob from the material proof.
"""

import itertools
import json

from . import material, objects
from .store import decision, fingerprint, many, one

SCHEMA = '''
CREATE TABLE IF NOT EXISTS retire_requests(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,at INTEGER NOT NULL,arrangement TEXT NOT NULL,targets TEXT NOT NULL,migration_dek TEXT NOT NULL,seed TEXT NOT NULL,state TEXT NOT NULL,evidence TEXT);
CREATE TABLE IF NOT EXISTS retire_sealed(request_id TEXT NOT NULL,dek TEXT NOT NULL,material INTEGER NOT NULL,PRIMARY KEY(request_id,dek));
CREATE TABLE IF NOT EXISTS retire_steps(request_id TEXT NOT NULL,seq INTEGER NOT NULL,kind TEXT NOT NULL,subject TEXT NOT NULL,params TEXT NOT NULL,state TEXT NOT NULL,receipt TEXT,PRIMARY KEY(request_id,seq));
'''

ARRANGEMENTS = ('copy_purge', 'material_shrink')
MAX_BLOBS, MAX_DEKS, MAX_REFS, MAX_SYMBOLS = 3, 4, 8, 8


def initialize(c):
    for statement in SCHEMA.split(';'):
        if statement.strip():
            c.execute(statement)


def _request(c, request_id):
    return one(c, 'SELECT * FROM retire_requests WHERE id=?', (request_id,))


def _step_row(c, request_id, seq):
    return one(c, 'SELECT * FROM retire_steps WHERE request_id=? AND seq=?',
               (request_id, seq))


def _sealed_active_materials(c, request_id):
    return [r['material'] for r in many(
        c, "SELECT s.material FROM retire_sealed s JOIN object_deks d ON d.id=s.dek"
           " WHERE s.request_id=? AND d.state='active' ORDER BY s.dek", (request_id,))]


def _unsealed_active_deks(c, request_id):
    return [r['id'] for r in many(
        c, "SELECT d.id FROM object_deks d WHERE d.state='active' AND d.id NOT IN"
           " (SELECT dek FROM retire_sealed WHERE request_id=?) ORDER BY d.id",
        (request_id,))]


def _live_retained_refs(c, at):
    return many(c, "SELECT r.*, v.tenant AS owner FROM object_refs r"
                   " JOIN volumes v ON v.id=r.volume"
                   " WHERE r.state='live' AND r.retain_until>? ORDER BY r.id", (at,))


def _retained_refs_for_blob(c, blob, at):
    return [r for r in _live_retained_refs(c, at) if r['blob'] == blob]


def _validate(c, p):
    request_id = str(p['id'])
    if one(c, 'SELECT * FROM retire_requests WHERE id=?', (request_id,)):
        return None, {'status': 'rejected', 'reason': 'request_id_in_use'}
    if p.get('seed') not in material.REGISTERED_SEEDS:
        return None, {'status': 'rejected', 'reason': 'unregistered_material_seed'}
    arrangement = str(p.get('arrangement', ''))
    if arrangement not in ARRANGEMENTS:
        return None, {'status': 'rejected', 'reason': 'unknown_arrangement'}
    at = int(p.get('at', 0))
    if at < 0:
        return None, {'status': 'rejected', 'reason': 'negative_activity_time'}
    targets = [str(x) for x in p.get('targets', [])]
    if not targets or len(targets) > MAX_BLOBS:
        return None, {'status': 'rejected', 'reason': 'target_count_out_of_bounds'}
    blob_rows = [one(c, 'SELECT b.*, d.material AS material FROM object_blobs b'
                         ' JOIN object_deks d ON d.id=b.dek WHERE b.id=?', (b,))
                 for b in targets]
    if any(row is None for row in blob_rows):
        return None, {'status': 'rejected', 'reason': 'target_blob_identity_unknown'}
    if len(set(targets)) != len(targets):
        return None, {'status': 'rejected', 'reason': 'duplicate_target_identity'}
    migration_dek = str(p['migration_dek'])
    dek_row = one(c, "SELECT * FROM object_deks WHERE id=? AND state='active'",
                  (migration_dek,))
    if not dek_row or not objects.live_wraps(c, migration_dek, p['tenant']):
        return None, {'status': 'rejected', 'reason': 'migration_dek_unavailable'}
    sealed = many(c, "SELECT d.id AS dek, d.material AS material FROM object_deks d"
                     " WHERE d.state='active' ORDER BY d.id")
    if len(sealed) > MAX_DEKS:
        return None, {'status': 'rejected', 'reason': 'dek_count_out_of_bounds'}
    if any(int(row['material']).bit_length() > MAX_SYMBOLS for row in sealed):
        return None, {'status': 'rejected', 'reason': 'material_space_out_of_bounds'}
    refs = _live_retained_refs(c, at)
    if len(refs) > MAX_REFS:
        return None, {'status': 'rejected', 'reason': 'reference_count_out_of_bounds'}
    target_deks = {row['dek'] for row in blob_rows}
    if migration_dek in target_deks:
        return None, {'status': 'rejected',
                      'reason': 'migration_dek_must_be_independent_of_targets'}
    base = {'id': request_id, 'tenant': str(p['tenant']), 'at': at,
            'arrangement': arrangement, 'targets': targets,
            'migration_dek': migration_dek, 'seed': p['seed'],
            'blob_rows': blob_rows, 'sealed': sealed, 'refs': refs}
    return base, None


def _destroy_set(c, base):
    """Smallest sealed DEK set (lexicographically first) whose removal pushes
    every target material outside the remaining sealed active span."""
    target_materials = {row['material'] for row in base['blob_rows']}
    names = [row['dek'] for row in base['sealed']
             if row['dek'] != base['migration_dek']]
    vectors = {row['dek']: row['material'] for row in base['sealed']}
    for size in range(1, len(names) + 1):
        for destroyed in itertools.combinations(sorted(names), size):
            remaining = [vectors[name] for name in names if name not in destroyed]
            remaining.append(vectors[base['migration_dek']])
            if all(not material.reduces(remaining, target)
                   for target in target_materials):
                return list(destroyed)
    return None


def _build_steps(c, base):
    at, tenant, targets = base['at'], base['tenant'], base['targets']
    steps, seq = [], 0

    def add(kind, subject, params):
        nonlocal seq
        seq += 1
        steps.append({'seq': seq, 'kind': kind, 'subject': subject, 'params': params})

    # Releasable references move first, acting as each reference's real owner.
    for blob in targets:
        for ref in many(c, "SELECT r.*, v.tenant AS owner FROM object_refs r"
                           " JOIN volumes v ON v.id=r.volume"
                           " WHERE r.blob=? AND r.state='live' ORDER BY r.id", (blob,)):
            if ref['retain_until'] <= at:
                add('object-release', ref['id'], {'actor': ref['owner']})
            elif ref['owner'] != tenant:
                return None, {'status': 'rejected',
                              'reason': 'foreign_retained_reference_on_target'}

    if base['arrangement'] == 'copy_purge':
        migrating = targets
    else:
        destroyed = _destroy_set(c, base)
        if destroyed is None:
            return None, {'status': 'rejected',
                          'reason': 'no_sealed_set_makes_target_unreconstructible'}
        base['destroyed'] = destroyed
        # Every retained object sitting on a doomed DEK must migrate, including
        # blobs that are not themselves retirement targets.
        rows = many(c, "SELECT DISTINCT b.id AS blob FROM object_blobs b"
                       " JOIN object_refs r ON r.blob=b.id"
                       " WHERE b.dek IN (%s) AND b.state='live' AND r.state='live'"
                       " AND r.retain_until>? ORDER BY b.id"
                    % ','.join('?' for _ in destroyed),
                    (*destroyed, at))
        migrating = [row['blob'] for row in rows]

    migration = []
    for blob in migrating:
        retained = _retained_refs_for_blob(c, blob, at)
        if not retained:
            continue
        if any(ref['owner'] != tenant for ref in retained):
            return None, {'status': 'rejected',
                          'reason': 'foreign_retained_reference_on_target'}
        source = retained[0]
        new_blob = 'retire-copy-' + blob
        add('object-copy', new_blob,
            {'source_ref': source['id'], 'source_blob': blob, 'actor': source['owner']})
        for ref in retained:
            add('object-repoint', ref['id'],
                {'new_blob': new_blob, 'expected_blob': blob, 'actor': ref['owner']})
        migration.append({'blob': blob, 'new_blob': new_blob,
                          'refs': [r['id'] for r in retained]})

    if base['arrangement'] == 'copy_purge':
        for blob in targets:
            add('object-purge', blob, {})
    else:
        for dek in base['destroyed']:
            add('object-destroy-dek', dek, {})
    base['migration'] = migration
    return steps, None


def plan(c, p):
    initialize(c)
    base, error = _validate(c, p)
    if error:
        return error
    steps, error = _build_steps(c, base)
    if error:
        return error
    c.execute("INSERT INTO retire_requests(id,tenant,at,arrangement,targets,"
              "migration_dek,seed,state,evidence) VALUES(?,?,?,?,?,?,?,'planned',NULL)",
              (base['id'], base['tenant'], base['at'], base['arrangement'],
               json.dumps(base['targets']), base['migration_dek'], base['seed']))
    c.executemany("INSERT INTO retire_steps(request_id,seq,kind,subject,params,"
                  "state,receipt) VALUES(?,?,?,?,?,'pending',NULL)",
                  [(base['id'], row['seq'], row['kind'], row['subject'],
                    json.dumps(row['params'], sort_keys=True)) for row in steps])
    c.executemany("INSERT INTO retire_sealed(request_id,dek,material) VALUES(?,?,?)",
                  [(base['id'], row['dek'], row['material']) for row in base['sealed']])
    evidence = {'arrangement': base['arrangement'], 'targets': base['targets'],
                'migration_dek': base['migration_dek'], 'migration': base['migration'],
                'destroyed': base.get('destroyed', []),
                'sealed_deks': [row['dek'] for row in base['sealed']],
                'step_count': len(steps)}
    decision(c, base['id'], 'retire-plan', 'planned', evidence)
    return {'status': 'planned', 'request': base['id'],
            'arrangement': base['arrangement'], 'steps': steps,
            'migration_scope': base['migration'],
            'destroyed_deks': base.get('destroyed', []),
            'sealed_seed': base['seed'], 'evidence_digest': fingerprint(evidence)}


def _preflight(c, row, request):
    at = request['at']
    if row['kind'] == 'object-purge':
        refs = [r['id'] for r in _retained_refs_for_blob(c, row['subject'], at)]
        if refs:
            return {'status': 'blocked',
                    'reason': 'unprotected_retained_reference', 'refs': refs}
    if row['kind'] == 'object-destroy-dek':
        refs = [r['id'] for r in _live_retained_refs(c, at)
                if one(c, 'SELECT dek FROM object_blobs WHERE id=?',
                       (r['blob'],))['dek'] == row['subject']]
        if refs:
            return {'status': 'blocked',
                    'reason': 'unprotected_retained_reference', 'refs': refs}
    return None


def step(c, p):
    initialize(c)
    request = _request(c, str(p['id']))
    if not request:
        return {'status': 'rejected', 'reason': 'unknown_retirement_request'}
    row = _step_row(c, request['id'], int(p['seq']))
    if not row:
        return {'status': 'rejected', 'reason': 'unknown_step'}
    if row['state'] == 'done':
        return {'status': 'done', 'request': request['id'], 'seq': row['seq'],
                'kind': row['kind'], 'subject': row['subject'],
                'receipt': json.loads(row['receipt']), 'replayed': True}
    blocked = _preflight(c, row, request)
    if blocked:
        decision(c, request['id'], 'retire-step', 'blocked',
                 {'seq': row['seq'], 'kind': row['kind'], **blocked})
        return blocked
    params = json.loads(row['params'])
    if row['kind'] == 'object-release':
        result = objects.release(c, {'ref': row['subject'], 'actor': params['actor'],
                                     'at': request['at']})
    elif row['kind'] == 'object-copy':
        result = objects.copy(c, {'ref': params['source_ref'], 'actor': params['actor'],
                                  'new_blob': row['subject'],
                                  'new_dek': request['migration_dek']})
    elif row['kind'] == 'object-repoint':
        result = objects.repoint(c, {'ref': row['subject'], 'actor': params['actor'],
                                     'new_blob': params['new_blob'],
                                     'expected_blob': params['expected_blob']})
    elif row['kind'] == 'object-purge':
        result = objects.purge(c, {'blob': row['subject'], 'at': request['at']})
    elif row['kind'] == 'object-destroy-dek':
        result = objects.destroy_dek(c, {'dek': row['subject'], 'at': request['at']})
    else:
        return {'status': 'rejected', 'reason': 'unknown_step_kind'}
    if result['status'] not in {'released', 'copied', 'repointed', 'purged', 'destroyed'}:
        return result
    c.execute("UPDATE retire_steps SET state='done',receipt=? WHERE request_id=? AND seq=?",
              (json.dumps(result, sort_keys=True), request['id'], row['seq']))
    decision(c, request['id'], 'retire-step', result['status'],
             {'seq': row['seq'], 'kind': row['kind'], 'receipt_digest': fingerprint(result)})
    return {'status': 'done', 'request': request['id'], 'seq': row['seq'],
            'kind': row['kind'], 'subject': row['subject'], 'receipt': result}


def verify(c, p):
    initialize(c)
    request = _request(c, str(p['id']))
    if not request:
        return {'status': 'rejected', 'reason': 'unknown_retirement_request'}
    at = request['at']
    targets = json.loads(request['targets'])
    purge_receipts = {
        row['subject']: json.loads(row['receipt'])
        for row in many(c, "SELECT * FROM retire_steps WHERE request_id=? AND kind='object-purge'"
                           " AND state='done'", (request['id'],))}
    span = _sealed_active_materials(c, request['id'])
    target_evidence, failures = [], []
    for blob_id in targets:
        if blob_id in purge_receipts:
            target_evidence.append({'blob': blob_id, 'conclusion': 'purged_receipt',
                                    'receipt': purge_receipts[blob_id]})
            continue
        blob = one(c, 'SELECT * FROM object_blobs WHERE id=?', (blob_id,))
        if not blob:
            failures.append({'blob': blob_id, 'reason': 'target_identity_unknown'})
            continue
        if blob['state'] != 'live':
            failures.append({'blob': blob_id, 'reason': 'target_not_live_without_receipt'})
            continue
        dek = one(c, 'SELECT * FROM object_deks WHERE id=?', (blob['dek'],))
        if not dek or material.reduces(span, dek['material']):
            failures.append({'blob': blob_id, 'reason': 'material_reconstructible',
                             'dek': blob['dek']})
            target_evidence.append({'blob': blob_id, 'conclusion': 'material_reconstructible',
                                    'dek': blob['dek']})
        else:
            target_evidence.append({'blob': blob_id, 'conclusion': 'material_outside_active_span',
                                    'dek': blob['dek'], 'active_span': sorted(span)})
    retention_evidence = []
    for ref in _live_retained_refs(c, at):
        outcome = objects.read(c, {'ref': ref['id'], 'actor': ref['owner']})
        entry = {'ref': ref['id'], 'tenant': ref['owner'], 'blob': ref['blob'],
                 'status': outcome['status']}
        if outcome['status'] == 'readable':
            entry['digest'] = outcome['digest']
        else:
            entry['reason'] = outcome.get('reason')
            failures.append({'ref': ref['id'], 'reason': 'retained_content_unreadable'})
        retention_evidence.append(entry)
    unsealed = _unsealed_active_deks(c, request['id'])
    evidence = {'targets': target_evidence, 'retention': retention_evidence,
                'unsealed_active_deks': unsealed, 'sealed_active_span': sorted(span),
                'purge_receipts': sorted(purge_receipts)}
    status = 'verified' if not failures else 'blocked'
    return {'status': status, 'request': request['id'], 'failures': failures,
            'evidence': evidence, 'evidence_digest': fingerprint(evidence)}


def finalize(c, p):
    initialize(c)
    request = _request(c, str(p['id']))
    if not request:
        return {'status': 'rejected', 'reason': 'unknown_retirement_request'}
    if request['state'] == 'finalized':
        return {'status': 'finalized', 'request': request['id'],
                'evidence_digest': fingerprint(json.loads(request['evidence'])),
                'replayed': True}
    pending = many(c, "SELECT * FROM retire_steps WHERE request_id=? AND state!='done'"
                      " ORDER BY seq", (request['id'],))
    if pending:
        return {'status': 'blocked', 'reason': 'steps_still_pending',
                'pending': [row['seq'] for row in pending]}
    verdict = verify(c, p)
    if verdict['status'] != 'verified':
        decision(c, request['id'], 'retire-finalize', 'blocked',
                 {'failures': verdict['failures']})
        return {'status': 'blocked', 'reason': 'destruction_or_retention_proof_failed',
                'failures': verdict['failures'],
                'evidence_digest': verdict['evidence_digest']}
    c.execute("UPDATE retire_requests SET state='finalized',evidence=? WHERE id=?",
              (json.dumps(verdict['evidence'], sort_keys=True), request['id']))
    decision(c, request['id'], 'retire-finalize', 'finalized',
             {'evidence_digest': verdict['evidence_digest']})
    return {'status': 'finalized', 'request': request['id'],
            'evidence': verdict['evidence'],
            'evidence_digest': verdict['evidence_digest']}


HANDLERS = {'retire-plan': plan, 'retire-step': step,
            'retire-verify': verify, 'retire-finalize': finalize}
