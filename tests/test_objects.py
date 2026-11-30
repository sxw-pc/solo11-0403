import tempfile,unittest
from pathlib import Path
from volume_keyring.__main__ import run

class ObjectTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'objects.sqlite';self.n=0
        for t,v in [('left','lv'),('right','rv')]:
            self.call('key',tenant=t,generation=1,proof=t+'-p1')
            self.call('volume',id=v,tenant=t,online=True)
            self.call('grant',tenant=t,volume=v,generation=1,allowed=True)
            self.call('wrap',tenant=t,volume=v,generation=1,proof=t+'-p1',wrapped=t+'-envelope')
        self.call('object-dek',dek='shared')
        self.call('object-put',blob='blob',dek='shared',payload='synthetic-cipher-content')
        for t,v,r in [('left','lv','old'),('right','rv','survivor')]:
            self.call('object-seal',id='wrap-'+t,dek='shared',volume=v,actor=t)
            self.call('object-attach',id=r,volume=v,blob='blob',actor=t,retain_until=0 if t=='left' else 100)
    def call(self,command,**p):
        self.n+=1
        return run(self.path,command,{'event_id':'event-'+str(self.n),**p})
    def test_one_owner_dropped_wrap_does_not_erase_other_owner_access(self):
        self.assertEqual(self.call('object-read',ref='survivor',actor='right')['status'],'readable')
        self.call('object-drop-wrap',id='wrap-left',actor='left')
        self.assertEqual(self.call('object-read',ref='old',actor='left')['status'],'unavailable')
        self.assertEqual(self.call('object-read',ref='survivor',actor='right')['status'],'readable')
    def test_retention_stops_purge_and_dek_destruction(self):
        self.assertEqual(self.call('object-purge',blob='blob',at=1)['reason'],'retained_references')
        self.assertEqual(self.call('object-destroy-dek',dek='shared',at=1)['reason'],'retained_references')
    def test_real_copy_preserves_payload_and_stale_repoint_fails(self):
        self.call('object-dek',dek='new')
        self.call('object-seal',id='new-wrap',dek='new',volume='rv',actor='right')
        copied=self.call('object-copy',ref='survivor',actor='right',new_blob='copy',new_dek='new')
        self.assertEqual(copied['status'],'copied')
        self.assertEqual(self.call('object-repoint',ref='survivor',actor='right',new_blob='copy',expected_blob='wrong')['reason'],'stale_or_unreadable_reference')
        self.assertEqual(self.call('object-repoint',ref='survivor',actor='right',new_blob='copy',expected_blob='blob')['status'],'repointed')
        self.assertEqual(self.call('object-purge',blob='blob',at=1)['status'],'purged')
        result=self.call('object-read',ref='survivor',actor='right')
        self.assertEqual(result['status'],'readable');self.assertEqual(result['payload'],'synthetic-cipher-content')
        self.assertEqual(self.call('object-read',ref='old',actor='left')['status'],'unavailable')
    def test_key_incident_changes_live_object_readability(self):
        self.assertEqual(self.call('object-read',ref='survivor',actor='right')['status'],'readable')
        self.call('lose',tenant='right',generation=1)
        self.assertEqual(self.call('object-read',ref='survivor',actor='right')['status'],'unavailable')
        self.assertEqual(self.call('object-read',ref='old',actor='left')['status'],'readable')
    def test_wrong_content_cannot_be_repointed(self):
        self.call('object-dek',dek='other')
        self.call('object-seal',id='other-wrap',dek='other',volume='rv',actor='right')
        self.call('object-put',blob='different',dek='other',payload='another-content')
        self.assertEqual(self.call('object-repoint',ref='survivor',actor='right',new_blob='different',expected_blob='blob')['reason'],'copy_not_readable_or_content_changed')

if __name__=='__main__':unittest.main()
