"""Joint retirement of shared ciphertext with retained co-tenant snapshots.

Scenario (materials are finite binary vectors over at most eight independent
symbols, not real secrets):

* DEK K1 holds material X (vector 1), K2 holds Y (vector 2), K3 holds X xor Y
  (vector 3); new DEK N holds independent Z (vector 4).
* Old objects T, S, R are sealed under K1, K2, K3 respectively.
* Tenant jia's T reference is releasable at time 10; tenant yi's T/S/R
  references are all retained until 100.
* Yi's volume header already advanced to key generation 2, but the three
  object wraps only exist under generation 1; N is already wrapped under
  generation 2.

The tests read real synthetic payloads and real material reconstruction
results rather than comparing names or reference counts.
"""

import tempfile
import unittest
from pathlib import Path

from volume_keyring.__main__ import run
from volume_keyring.material import REGISTERED_SEEDS, reduces
from volume_keyring.store import db, many, one

SEED = 'seed-2e1e786bd3d5064adc2ac274'
assert SEED in REGISTERED_SEEDS
NOW, RETAIN_UNTIL = 10, 100
PAYLOAD = {'T': 'synthetic-T-payload', 'S': 'synthetic-S-payload',
           'R': 'synthetic-R-payload'}


class SharedRetirementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / 'shared-retire.sqlite')
        self.n = 0
        self._build_directory()

    def call(self, command, **payload):
        self.n += 1
        payload.setdefault('event_id', 'event-%d' % self.n)
        return run(self.path, command, payload)

    def _build_directory(self):
        # Both tenants, generation 1 keys and volumes.
        for tenant, volume in [('jia', 'vol-jia'), ('yi', 'vol-yi')]:
            self.call('key', tenant=tenant, generation=1, proof=tenant + '-p1')
            self.call('volume', id=volume, tenant=tenant, online=True)
            self.call('grant', tenant=tenant, volume=volume,
                      generation=1, allowed=True)
            self.call('wrap', tenant=tenant, volume=volume, generation=1,
                      proof=tenant + '-p1', wrapped=tenant + '-envelope-1')
        # Sealed material directory: X, Y, X xor Y and independent Z.
        for dek, vector in [('K1', 1), ('K2', 2), ('K3', 3), ('N', 4)]:
            self.call('object-dek', dek=dek, material=vector)
        # Old objects under the three related materials.
        for blob, dek in [('T', 'K1'), ('S', 'K2'), ('R', 'K3')]:
            self.call('object-put', blob=blob, dek=dek, payload=PAYLOAD[blob])
        # T/S/R object wraps are sealed while both volume headers are still at
        # generation 1, so they genuinely only exist under the old generation.
        for idx, dek in enumerate(['K1', 'K2', 'K3']):
            self.call('object-seal', id='jia-wrap-%d' % idx, dek=dek,
                      volume='vol-jia', actor='jia')
            self.call('object-seal', id='yi-wrap-%d' % idx, dek=dek,
                      volume='vol-yi', actor='yi')
        # Yi advances its volume header to generation 2.
        self.call('key', tenant='yi', generation=2, proof='yi-p2')
        self.call('grant', tenant='yi', volume='vol-yi', generation=2,
                  allowed=True, revision=2)
        self.call('wrap', tenant='yi', volume='vol-yi', generation=2,
                  proof='yi-p2', wrapped='yi-envelope-2')
        # The new independent DEK N is wrapped only in yi's new generation.
        self.call('object-seal', id='yi-wrap-N', dek='N',
                  volume='vol-yi', actor='yi')
        # References: jia's T reference is releasable now, yi keeps all to 100.
        self.call('object-attach', id='jia-ref-T', volume='vol-jia',
                  blob='T', actor='jia', retain_until=NOW)
        for blob in ['T', 'S', 'R']:
            self.call('object-attach', id='yi-ref-' + blob, volume='vol-yi',
                      blob=blob, actor='yi', retain_until=RETAIN_UNTIL)

    # -- helpers -----------------------------------------------------------

    def read(self, ref, actor):
        return self.call('object-read', ref=ref, actor=actor)

    def assert_yi_reads_original_payloads(self):
        for blob in ['T', 'S', 'R']:
            result = self.read('yi-ref-' + blob, 'yi')
            self.assertEqual(result['status'], 'readable')
            self.assertEqual(result['payload'], PAYLOAD[blob])

    def run_request(self, request_id, arrangement):
        planned = self.call('retire-plan', id=request_id, tenant='yi', at=NOW,
                            arrangement=arrangement, targets=['T'],
                            migration_dek='N', seed=SEED)
        self.assertEqual(planned['status'], 'planned', planned)
        for row in planned['steps']:
            done = self.call('retire-step', id=request_id, seq=row['seq'])
            self.assertEqual(done['status'], 'done', done)
        return planned

    # -- 1. baseline real reads --------------------------------------------

    def test_baseline_references_really_read_synthetic_payloads(self):
        self.assertEqual(self.read('jia-ref-T', 'jia')['payload'], PAYLOAD['T'])
        self.assert_yi_reads_original_payloads()
        with db(self.path) as c:
            generations = {r['id']: r['generation'] for r in many(
                c, "SELECT id,generation FROM object_wraps WHERE tenant='yi'"
                   " ORDER BY id")}
        self.assertEqual(generations['yi-wrap-0'], 1)
        self.assertEqual(generations['yi-wrap-N'], 2)
        self.assertTrue(reduces([2, 3], 1))  # Y and X xor Y reconstruct X.

    # -- 2. arrangement A: copy T to N, purge old physical T ----------------

    def test_copy_purge_arrangement_migrates_one_blob_and_keeps_materials(self):
        planned = self.call('retire-plan', id='retire-A', tenant='yi', at=NOW,
                            arrangement='copy_purge', targets=['T'],
                            migration_dek='N', seed=SEED)
        self.assertEqual(planned['status'], 'planned', planned)
        self.assertEqual(planned['migration_scope'],
                         [{'blob': 'T', 'new_blob': 'retire-copy-T',
                           'refs': ['yi-ref-T']}])
        self.assertEqual(planned['destroyed_deks'], [])
        kinds = [(row['kind'], row['subject']) for row in planned['steps']]
        self.assertEqual(kinds, [
            ('object-release', 'jia-ref-T'),
            ('object-copy', 'retire-copy-T'),
            ('object-repoint', 'yi-ref-T'),
            ('object-purge', 'T'),
        ])
        # Halfway through: every retained content still reads verbatim and the
        # purge cannot run before the pointer moved.
        self.assertEqual(self.call('retire-step', id='retire-A', seq=1)['status'], 'done')
        self.assertEqual(self.call('retire-step', id='retire-A', seq=2)['status'], 'done')
        self.assertEqual(self.read('jia-ref-T', 'jia')['status'], 'unavailable')
        self.assert_yi_reads_original_payloads()
        # The irreversible purge is blocked while a retained reference still
        # points at the physical T blob.
        self.assertEqual(self.call('retire-step', id='retire-A', seq=4)['reason'],
                         'unprotected_retained_reference')
        self.assertEqual(self.call('retire-step', id='retire-A', seq=3)['status'], 'done')
        self.assertEqual(self.call('retire-step', id='retire-A', seq=4)['status'], 'done')

        final = self.call('retire-finalize', id='retire-A')
        self.assertEqual(final['status'], 'finalized', final)
        target = next(item for item in final['evidence']['targets']
                      if item['blob'] == 'T')
        self.assertEqual(target['conclusion'], 'purged_receipt')
        self.assertEqual({item['ref']: item['status']
                          for item in final['evidence']['retention']},
                         {'yi-ref-T': 'readable', 'yi-ref-S': 'readable',
                          'yi-ref-R': 'readable'})
        # Old physical ciphertext no longer exists, its identity not its digest.
        with db(self.path) as c:
            self.assertEqual(one(c, "SELECT state FROM object_blobs WHERE id='T'")['state'],
                             'purged')
            self.assertEqual(one(c, "SELECT blob FROM object_refs WHERE id='yi-ref-T'")['blob'],
                             'retire-copy-T')
        # K1/K2/K3 remain active inventory material and may be sealed again.
        self.assertEqual(self.call('object-seal', id='yi-reseal-K1', dek='K1',
                                   volume='vol-yi', actor='yi')['status'], 'sealed')
        self.assert_yi_reads_original_payloads()
        # Replaying an already applied step returns the stored receipt.
        replay = self.call('retire-step', id='retire-A', seq=4,
                           event_id='replay-purge')
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['receipt']['status'], 'purged')

    # -- 3. arrangement B: shrink material availability ---------------------

    def test_material_shrink_destroys_K1_K2_and_leaves_X_unreconstructible(self):
        planned = self.run_request('retire-B', 'material_shrink')
        self.assertEqual(planned['destroyed_deks'], ['K1', 'K2'])
        migrated = sorted(item['blob'] for item in planned['migration_scope'])
        self.assertEqual(migrated, ['S', 'T'])
        final = self.call('retire-finalize', id='retire-B')
        self.assertEqual(final['status'], 'finalized', final)
        self.assert_yi_reads_original_payloads()
        # The old T blob may remain on media, but its material X can no longer
        # be reconstructed from the surviving active materials (X xor Y, Z).
        with db(self.path) as c:
            self.assertEqual(one(c, "SELECT state FROM object_deks WHERE id='K1'")['state'],
                             'destroyed')
            self.assertEqual(one(c, "SELECT state FROM object_deks WHERE id='K2'")['state'],
                             'destroyed')
            active = [r['material'] for r in many(
                c, "SELECT material FROM object_deks WHERE state='active' ORDER BY id")]
        self.assertEqual(sorted(active), [3, 4])
        self.assertFalse(reduces(active, 1))
        self.assertTrue(reduces(active, 3))  # R's own material remains held.
        # Recovering or re-sealing K1 must fail: the component is gone.
        self.assertEqual(
            self.call('object-recover-dek', dek='K1', actor='yi',
                      volume='vol-yi')['reason'],
            'material_not_reconstructible_for_actor')
        self.assertEqual(self.call('object-seal', id='yi-reseal-K1-again',
                                   dek='K1', volume='vol-yi',
                                   actor='yi')['reason'], 'dek_not_active')

    # -- 4. copying T alone and destroying K1 is not a retirement -----------

    def test_copy_T_then_destroy_K1_alone_leaves_T_material_reconstructible(self):
        planned = self.call('retire-plan', id='retire-bad', tenant='yi', at=NOW,
                            arrangement='material_shrink', targets=['T'],
                            migration_dek='N', seed=SEED)
        self.assertEqual(planned['destroyed_deks'], ['K1', 'K2'])
        # Execute every move and the K1 destruction, but leave the K2 step
        # pending: this is exactly "copy T, then destroy K1".
        k2_seq = next(row['seq'] for row in planned['steps']
                      if row['kind'] == 'object-destroy-dek' and row['subject'] == 'K2')
        for row in planned['steps']:
            if row['seq'] != k2_seq:
                self.assertEqual(self.call('retire-step', id='retire-bad',
                                           seq=row['seq'])['status'], 'done')
        verdict = self.call('retire-verify', id='retire-bad')
        self.assertEqual(verdict['status'], 'blocked')
        self.assertIn('material_reconstructible',
                      [item['conclusion'] for item in verdict['evidence']['targets']])
        self.assertEqual(self.call('retire-finalize',
                                   id='retire-bad')['reason'],
                         'steps_still_pending')
        # The surviving Y and X xor Y really reconstruct X, so yi retains a
        # genuine read path to the old T material and can bring K1 back.
        with db(self.path) as c:
            held = [r['material'] for r in many(
                c, "SELECT DISTINCT material FROM object_deks WHERE state='active'")]
        self.assertTrue(reduces(held, 1))
        self.assertEqual(self.call('object-recover-dek', dek='K1', actor='yi',
                                   volume='vol-yi')['status'], 'recovered')
        self.assertEqual(self.call('object-seal', id='yi-reseal-K1-late',
                                   dek='K1', volume='vol-yi',
                                   actor='yi')['status'], 'sealed')
        # Re-applying the queued K1 destruction restores the arrangement; then
        # completing the remaining K2 destruction is what makes the verdict hold.
        self.assertEqual(self.call('object-destroy-dek', dek='K1',
                                   at=NOW)['status'], 'destroyed')
        self.assertEqual(self.call('retire-step', id='retire-bad',
                                   seq=k2_seq)['status'], 'done')
        self.assertEqual(self.call('retire-finalize',
                                   id='retire-bad')['status'], 'finalized')

    # -- 5. interruption resumes from committed facts -----------------------

    def test_interrupted_run_resumes_without_redoing_established_facts(self):
        planned = self.call('retire-plan', id='retire-resume', tenant='yi',
                            at=NOW, arrangement='copy_purge', targets=['T'],
                            migration_dek='N', seed=SEED)
        steps = planned['steps']
        # Simulate a crash after release and copy.
        for row in steps[:2]:
            self.assertEqual(self.call('retire-step', id='retire-resume',
                                       seq=row['seq'])['status'], 'done')
        with db(self.path) as c:
            done = [r['seq'] for r in many(
                c, "SELECT seq FROM retire_steps WHERE request_id='retire-resume'"
                   " AND state='done' ORDER BY seq")]
        self.assertEqual(done, [1, 2])
        # Replaying committed steps is harmless; the remaining steps continue.
        self.assertEqual(self.call('retire-step', id='retire-resume', seq=1,
                                   event_id='resume-1')['replayed'], True)
        for row in steps[2:]:
            self.assertEqual(self.call('retire-step', id='retire-resume',
                                       seq=row['seq'])['status'], 'done')
        self.assertEqual(self.call('retire-finalize',
                                   id='retire-resume')['status'], 'finalized')
        self.assert_yi_reads_original_payloads()
        with db(self.path) as c:
            receipts = many(c, "SELECT seq,receipt FROM retire_steps"
                               " WHERE request_id='retire-resume' ORDER BY seq")
        self.assertEqual(len(receipts), len(steps))
        self.assertTrue(all(r['receipt'] for r in receipts))

    # -- 6. a new retained reference must be protected, not deleted ---------

    def test_newly_added_retained_reference_blocks_purge_until_repointed(self):
        planned = self.call('retire-plan', id='retire-late', tenant='yi',
                            at=NOW, arrangement='copy_purge', targets=['T'],
                            migration_dek='N', seed=SEED)
        for row in planned['steps'][:3]:
            self.assertEqual(self.call('retire-step', id='retire-late',
                                       seq=row['seq'])['status'], 'done')
        # A new retention obligation appears while the activity is in flight.
        self.call('object-attach', id='yi-late-T', volume='vol-yi', blob='T',
                  actor='yi', retain_until=RETAIN_UNTIL)
        blocked = self.call('retire-step', id='retire-late', seq=4)
        self.assertEqual(blocked['status'], 'blocked')
        self.assertEqual(blocked['reason'], 'unprotected_retained_reference')
        self.assertEqual(blocked['refs'], ['yi-late-T'])
        # Protect it with a real copy/repoint; content must stay byte-identical.
        copied = self.call('object-copy', ref='yi-late-T', actor='yi',
                           new_blob='late-copy-T', new_dek='N')
        self.assertEqual(copied['status'], 'copied')
        self.assertEqual(self.call('object-repoint', ref='yi-late-T', actor='yi',
                                   new_blob='late-copy-T',
                                   expected_blob='T')['status'], 'repointed')
        self.assertEqual(self.call('retire-step', id='retire-late',
                                   seq=4)['status'], 'done')
        final = self.call('retire-finalize', id='retire-late')
        self.assertEqual(final['status'], 'finalized', final)
        late = next(item for item in final['evidence']['retention']
                    if item['ref'] == 'yi-late-T')
        self.assertEqual(late['digest'],
                         next(item['digest'] for item in final['evidence']['retention']
                              if item['ref'] == 'yi-ref-T'))
        self.assertEqual(self.read('yi-late-T', 'yi')['payload'], PAYLOAD['T'])

    # -- 7. post-plan external material cannot join the proof ---------------

    def test_material_registered_after_request_is_excluded_from_verdict(self):
        self.run_request('retire-A2', 'copy_purge')
        # A brand-new DEK naming material X again appears after the request
        # was sealed. It is excluded from the destruction proof: a renamed
        # alias carrying the same old entropy cannot act as fresh evidence.
        self.call('object-dek', dek='LATE-X', material=1)
        verdict = self.call('retire-verify', id='retire-A2')
        self.assertEqual(verdict['status'], 'verified')
        self.assertEqual(verdict['evidence']['unsealed_active_deks'], ['LATE-X'])
        self.assertEqual(sorted(verdict['evidence']['sealed_active_span']), [1, 2, 3, 4])
        self.assertEqual(self.call('retire-finalize',
                                   id='retire-A2')['status'], 'finalized')
        # An unknown seed cannot start another activity.
        bad = self.call('retire-plan', id='retire-bad-seed', tenant='yi', at=NOW,
                        arrangement='copy_purge', targets=['S'],
                        migration_dek='N', seed='seed-not-registered')
        self.assertEqual(bad['reason'], 'unregistered_material_seed')

    # -- 8. old-generation revocation around object wraps -------------------

    def test_old_generation_revocation_tracks_object_wrap_readability(self):
        # Retirement of T completes while S/R still rely on gen-1 wraps.
        self.run_request('retire-C', 'copy_purge')
        self.assertEqual(self.call('retire-finalize',
                                   id='retire-C')['status'], 'finalized')
        plan = self.call('plan', id='rev-yi-gen1', tenant='yi', generation=1,
                         at=NOW)
        self.assertEqual(plan['status'], 'blocked')
        self.assertEqual(plan['reason'],
                         'retained_objects_depend_on_old_generation_wraps')
        self.assertEqual(sorted(item['ref'] for item in plan['blocked_objects']),
                         ['yi-ref-R', 'yi-ref-S'])
        blocked = self.call('revoke', id='rev-yi-gen1', at=NOW)
        self.assertEqual(blocked['status'], 'blocked')
        self.assertEqual(sorted(item['ref'] for item in blocked['blocked_objects']),
                         ['yi-ref-R', 'yi-ref-S'])
        # Reads still follow the actual old-generation wraps and materials.
        self.assert_yi_reads_original_payloads()
        # Wrap K1 and K2 in the new generation. K3 has no same-name gen-2 wrap,
        # but R's X xor Y is reconstructible from the new-generation X and Y.
        self.call('object-seal', id='yi-gen2-K1', dek='K1',
                  volume='vol-yi', actor='yi')
        self.call('object-seal', id='yi-gen2-K2', dek='K2',
                  volume='vol-yi', actor='yi')
        with db(self.path) as c:
            self.assertEqual(sorted(r['id'] for r in many(
                c, "SELECT id FROM object_wraps WHERE tenant='yi' AND generation=2"
                   " AND state='live' ORDER BY id")),
                ['yi-gen2-K1', 'yi-gen2-K2', 'yi-wrap-N'])
        # Read results now follow the new material/wrap arrangement.
        from volume_keyring.material import held
        with db(self.path) as c:
            gen2_span = held(c, 'yi', 2)
        self.assertEqual(sorted(gen2_span), [1, 2, 4])
        self.assertTrue(reduces(gen2_span, 3))
        done = self.call('revoke', id='rev-yi-gen1', at=NOW)
        self.assertEqual(done['status'], 'done', done)
        with db(self.path) as c:
            self.assertEqual(one(c, "SELECT status FROM keys WHERE tenant='yi'"
                                    " AND generation=1")['status'], 'revoked')
        # S reads via Y; R reconstructs X xor Y from gen-2 X and Y.
        self.assertEqual(self.read('yi-ref-S', 'yi')['payload'], PAYLOAD['S'])
        r_result = self.read('yi-ref-R', 'yi')
        self.assertEqual(r_result['status'], 'readable')
        self.assertEqual(r_result['payload'], PAYLOAD['R'])
        # Drop the gen-2 Y wrap: S loses its read immediately, R still has no
        # same-name K3 wrap and can no longer reconstruct X xor Y.
        self.call('object-drop-wrap', id='yi-gen2-K2', actor='yi')
        self.assertEqual(self.read('yi-ref-S', 'yi')['status'], 'unavailable')
        self.assertEqual(self.read('yi-ref-R', 'yi')['status'], 'unavailable')
        # The old revocation plan and the T retirement receipts remain.
        with db(self.path) as c:
            self.assertEqual(one(c, "SELECT status FROM revocations WHERE id='rev-yi-gen1'")['status'],
                             'done')
            self.assertEqual(one(c, "SELECT state FROM retire_requests WHERE id='retire-C'")['state'],
                             'finalized')
            purge = one(c, "SELECT receipt FROM retire_steps WHERE request_id='retire-C'"
                           " AND kind='object-purge'")
        self.assertIn('purged', purge['receipt'])


if __name__ == '__main__':
    unittest.main()
