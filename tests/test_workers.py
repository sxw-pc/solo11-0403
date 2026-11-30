import tempfile,unittest
from pathlib import Path
from volume_keyring.__main__ import run
class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'workers.sqlite';self.n=0
        self.call('key',tenant='t',generation=1,proof='p1')
        self.call('volume',id='v',tenant='t',online=True)
        self.call('grant',tenant='t',volume='v',generation=1,allowed=True)
        self.call('wrap',tenant='t',volume='v',generation=1,proof='p1',wrapped='old-synthetic-wrap')
        self.call('key',tenant='t',generation=2,proof='p2')
        self.call('grant',tenant='t',volume='v',generation=2,allowed=True,revision=2)
        self.call('rotation-channel',id='X',blocked=[])
    def call(self,command,**p):
        self.n+=1;return run(self.path,command,{'event_id':'event-'+str(self.n),**p})
    def enqueue(self):
        return self.call('rotation-enqueue',id='job',tenant='t',volume='v',target=2,proof='p2',new_wrapped='new-synthetic-wrap',expected_source=1,cost=2,release=0,channels=['X'])
    def test_actual_tick_commits_original_envelope_and_wipes_handle(self):
        self.enqueue();self.call('rotation-tick',now=0)
        self.assertEqual(self.call('rotation-read-handle',id='job',tenant='t')['status'],'usable')
        self.call('rotation-tick',now=1)
        self.assertEqual(self.call('read',volume='v')['generation'],1)
        self.call('rotation-tick',now=2)
        self.assertEqual(self.call('rotation-inspect',id='job')['status'],'committed')
        self.assertEqual(self.call('rotation-read-handle',id='job',tenant='t')['status'],'unavailable')
        self.assertEqual(self.call('read',volume='v')['generation'],2)
    def test_existing_direct_wrap_and_revocation_do_not_wipe_live_worker(self):
        self.enqueue();self.call('rotation-tick',now=0)
        self.call('wrap',tenant='t',volume='v',generation=2,proof='p2',wrapped='direct-new')
        self.assertEqual(self.call('plan',id='old',tenant='t',generation=1)['status'],'ready')
        self.assertEqual(self.call('revoke',id='old')['status'],'done')
        self.assertEqual(self.call('rotation-read-handle',id='job',tenant='t')['status'],'usable')
        self.assertEqual(self.call('read',volume='v',generation=1)['status'],'unavailable')
        self.call('rotation-tick',now=2)
        self.assertEqual(self.call('rotation-inspect',id='job')['status'],'failed')
        self.assertEqual(self.call('rotation-read-handle',id='job',tenant='t')['status'],'unavailable')
    def test_same_tenant_has_one_device_slot_across_channels(self):
        self.call('rotation-channel',id='Y',blocked=[])
        self.call('volume',id='v2',tenant='t',online=True)
        self.call('grant',tenant='t',volume='v2',generation=2,allowed=True)
        self.call('wrap',tenant='t',volume='v2',generation=2,proof='p2',wrapped='v2-current')
        self.call('key',tenant='t',generation=3,proof='p3')
        self.call('grant',tenant='t',volume='v',generation=3,allowed=True,revision=3)
        self.call('grant',tenant='t',volume='v2',generation=3,allowed=True,revision=2)
        self.call('rotation-enqueue',id='j1',tenant='t',volume='v',target=3,proof='p3',new_wrapped='new-v',expected_source=1,cost=2,release=0,channels=['X'])
        self.call('rotation-enqueue',id='j2',tenant='t',volume='v2',target=3,proof='p3',new_wrapped='new-v2',expected_source=2,cost=2,release=0,channels=['Y'])
        result=self.call('rotation-tick',now=0)
        self.assertEqual(len(result['started']),1)
        self.call('rotation-tick',now=2)
        self.assertEqual(self.call('rotation-inspect',id='j2')['started'],2)
    def test_calendar_and_source_revision_are_real_start_conditions(self):
        self.call('rotation-channel',id='blocked',blocked=[[0,3]])
        self.call('rotation-enqueue',id='later',tenant='t',volume='v',target=2,proof='p2',new_wrapped='later-wrap',expected_source=1,cost=2,release=0,channels=['blocked'])
        self.assertEqual(self.call('rotation-tick',now=0)['started'],[])
        self.assertEqual(self.call('rotation-tick',now=3)['started'][0]['task'],'later')
    def test_stage_does_not_change_current_target_until_actual_activation(self):
        self.call('key-stage',tenant='t',generation=3,proof='p3',ready=2)
        self.assertEqual(self.call('key-activate',tenant='t',generation=3,at=1)['status'],'rejected')
        self.enqueue();self.call('rotation-tick',now=0)
        self.assertEqual(self.call('rotation-tick',now=2)['finished'][0]['state'],'committed')
        self.assertEqual(self.call('key-activate',tenant='t',generation=3,at=2)['status'],'active')
    def test_activation_before_worker_callback_is_an_actual_distinct_order(self):
        self.call('key-stage',tenant='t',generation=3,proof='p3',ready=2)
        self.enqueue();self.call('rotation-tick',now=0)
        self.assertEqual(self.call('key-activate',tenant='t',generation=3,at=2)['status'],'active')
        result=self.call('rotation-tick',now=2)
        self.assertEqual(result['finished'][0]['state'],'failed')
        self.assertEqual(self.call('read',volume='v')['generation'],1)

if __name__=='__main__':unittest.main()
