import tempfile,unittest
from pathlib import Path
from volume_keyring.__main__ import run
from volume_keyring.store import db,one
from volume_keyring.envelope import availability

class KeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=str(Path(self.tmp.name)/'db.sqlite')
        self.k1=dict(event_id='k1',tenant='t',generation=1,proof='p1')
        run(self.path,'key',self.k1)
        run(self.path,'volume',dict(event_id='v',id='vol',tenant='t',online=True))
        run(self.path,'grant',dict(event_id='g',tenant='t',volume='vol',generation=1,allowed=True))
    def wrap(self,gen=1,proof='p1',event='w'):
        return run(self.path,'wrap',dict(event_id=event,tenant='t',volume='vol',generation=gen,proof=proof,wrapped='cipher'))
    def test_generation_and_proof(self):
        self.assertEqual(run(self.path,'key',dict(event_id='k3',tenant='t',generation=3,proof='p3'))['reason'],'nonsequential_generation')
        self.assertEqual(self.wrap(proof='bad')['reason'],'key_proof_mismatch')
        self.assertEqual(self.wrap(event='good')['status'],'usable')
    def test_partial_rotation_blocks_revoke(self):
        self.wrap()
        run(self.path,'key',dict(event_id='k2',tenant='t',generation=2,proof='p2'))
        plan=run(self.path,'plan',dict(event_id='plan',id='plan',tenant='t',generation=1))
        self.assertEqual(plan['blocked_volumes'],['vol'])
        self.assertEqual(run(self.path,'revoke',dict(event_id='revoke1',id='plan'))['status'],'blocked')
        run(self.path,'grant',dict(event_id='g2',tenant='t',volume='vol',generation=2,allowed=True,revision=2))
        self.wrap(gen=2,proof='p2',event='w2')
        self.assertEqual(run(self.path,'revoke',dict(event_id='revoke2',id='plan'))['status'],'done')
        with db(self.path) as c:self.assertEqual(availability(c,'vol')['status'],'usable')
    def test_offline_and_revoked_grant(self):
        run(self.path,'volume',dict(event_id='v2',id='offline',tenant='t',online=False))
        run(self.path,'grant',dict(event_id='g2',tenant='t',volume='offline',generation=1,allowed=True))
        self.assertEqual(run(self.path,'wrap',dict(event_id='w2',tenant='t',volume='offline',generation=1,proof='p1',wrapped='cipher'))['status'],'deferred')
        run(self.path,'grant',dict(event_id='g3',tenant='t',volume='vol',generation=1,allowed=False,revision=2))
        self.assertEqual(self.wrap()['reason'],'authorization_revoked')
    def test_changed_replay(self):
        self.assertEqual(run(self.path,'key',self.k1)['status'],'active')
        with self.assertRaises(ValueError):run(self.path,'key',{**self.k1,'proof':'other'})
    def test_wrap_failure_preserves_old_envelope(self):
        self.wrap();run(self.path,'key',dict(event_id='k2',tenant='t',generation=2,proof='p2'))
        run(self.path,'grant',dict(event_id='g2',tenant='t',volume='vol',generation=2,allowed=True,revision=2))
        self.assertEqual(self.wrap(gen=2,proof='wrong',event='bad')['reason'],'key_proof_mismatch')
        with db(self.path) as c:
            self.assertEqual(availability(c,'vol')['status'],'usable')
            self.assertEqual(availability(c,'vol')['generation'],1)
    def test_missing_envelope_is_unavailable(self):
        with db(self.path) as c:self.assertEqual(availability(c,'vol')['reason'],'missing_envelope')
    def test_revoke_plan_rechecks_current_dependencies(self):
        run(self.path,'key',dict(event_id='k2',tenant='t',generation=2,proof='p2'))
        plan=run(self.path,'plan',dict(event_id='plan',id='plan',tenant='t',generation=1))
        self.assertEqual(plan['status'],'ready')
        with db(self.path) as c:
            c.execute('INSERT INTO envelopes VALUES(?,?,?,?,?)',('vol',1,'late-cipher','p1','usable'))
        self.assertEqual(run(self.path,'revoke',dict(event_id='revoke',id='plan'))['status'],'blocked')
