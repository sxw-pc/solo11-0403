"""Staged bridge-rotation campaigns: three real options, real tick fulfillment."""
import tempfile,unittest
from pathlib import Path
from volume_keyring.__main__ import run
from volume_keyring.store import db,one,many
from volume_keyring.envelope import availability

class BridgeRotationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=str(Path(self.tmp.name)/'bridge.sqlite');self.n=0
        # Two same-tenant volumes at generation 1; gen2 active, gen3 staged, ready at tick 2.
        self.call('key',tenant='t',generation=1,proof='p1')
        for vid in ('A','B'):
            self.call('volume',id=vid,tenant='t',online=True)
            self.call('grant',tenant='t',volume=vid,generation=1,allowed=True,revision=1)
            self.call('wrap',tenant='t',volume=vid,generation=1,proof='p1',wrapped=f'{vid}-gen1')
        self.call('key',tenant='t',generation=2,proof='p2')
        self.call('key-stage',tenant='t',generation=3,proof='p3',ready=2)
        for vid in ('A','B'):
            self.call('grant',tenant='t',volume=vid,generation=2,allowed=True,revision=2)
        self.call('rotation-channel',id='X',blocked=[])
        self.call('rotation-channel',id='Y',blocked=[])
        self.campaign_id='camp-1'

    def call(self,command,**p):
        self.n+=1
        return run(self.path,command,{'event_id':f'event-{self.n}',**p})

    def plan_payload(self,deadline=4,channels=('X','Y')):
        return {'id':self.campaign_id,'deadline':deadline,'channels':list(channels),
                'tenants':[{'tenant':'t','weight':1}],
                'volumes':[{'volume':v,'bridge_allowed':True,'cost_2':1,'cost_3':1,
                            'release_2':0,'release_3':0,
                            'channels_2':list(channels),'channels_3':list(channels)} for v in ('A','B')]}

    def plan(self):
        return self.call('rotation-campaign-plan',**self.plan_payload())

    def option(self,result,bridged):
        want=f"bridge:{','.join(sorted(bridged))}" if bridged else 'bridge:none'
        matches=[o for o in result['options'] if o['option_id']==want]
        self.assertEqual(len(matches),1,result['options'])
        return matches[0]

    def select(self,opt_id):
        return self.call('rotation-campaign-select',id=self.campaign_id,option_id=opt_id)

    def ticks(self,upto):
        out=[]
        for t in range(upto+1):
            out.append(self.call('rotation-tick',now=t))
        return out

    def versions(self,vid):
        with db(self.path) as c:
            return [r['generation'] for r in c.execute(
                'SELECT generation FROM envelope_versions WHERE volume=? ORDER BY generation',(vid,))]

    def task_row(self,tid):
        with db(self.path) as c:return one(c,'SELECT * FROM rotation_tasks WHERE id=?',(tid,))

    def key_status(self,generation):
        with db(self.path) as c:
            return one(c,'SELECT status FROM keys WHERE tenant=? AND generation=?',('t',generation))['status']

    # ------------------------------------------------------------------ #
    def test_plan_returns_the_full_non_dominated_front_with_concrete_steps(self):
        result=self.plan()
        self.assertEqual(result['status'],'planned')
        # The two volumes are symmetric, so bridging just A or just B are distinct
        # paths with the SAME non-dominated score (3 starts, closure at 3). The full
        # front keeps both rather than collapsing them into one switch: none / one / both.
        self.assertEqual([o['option_id'] for o in result['options']],
                         ['bridge:none','bridge:A','bridge:B','bridge:A,B'])
        direct=self.option(result,set())
        bridge_a=self.option(result,{'A'})
        bridge_b=self.option(result,{'B'})
        bridge_both=self.option(result,{'A','B'})
        self.assertEqual((direct['starts'],direct['weighted_old_availability']),(2,4))
        self.assertEqual((bridge_a['starts'],bridge_a['weighted_old_availability']),(3,3))
        self.assertEqual((bridge_b['starts'],bridge_b['weighted_old_availability']),(3,3))
        self.assertEqual((bridge_both['starts'],bridge_both['weighted_old_availability']),(4,2))
        # the two equal-score middle options differ in their concrete per-volume path
        self.assertTrue(bridge_a['paths']['A']['bridged'])
        self.assertFalse(bridge_a['paths']['B']['bridged'])
        self.assertTrue(bridge_b['paths']['B']['bridged'])
        self.assertFalse(bridge_b['paths']['A']['bridged'])
        # every option carries executable steps incl. activation and real revocation
        for opt in result['options']:
            kinds=[s['kind'] for s in opt['steps']]
            self.assertIn('activate',kinds);self.assertIn('close',kinds)
            self.assertTrue(all(s['kind']!='wrap' or s['ends']<=4 for s in opt['steps']))

    def test_three_tradeoff_levels_are_distinctly_selectable(self):
        # the operator-facing requirement's three tiers: 2 starts/close@4,
        # 3 starts/close@3, 4 starts/close@2 are all present and selectable
        result=self.plan()
        tiers={(o['starts'],o['weighted_old_availability']) for o in result['options']}
        self.assertEqual(tiers,{(2,4),(3,3),(4,2)})

    def test_option_1_direct_two_starts_old_one_closes_at_four(self):
        result=self.plan();opt=self.option(result,set())
        self.select(opt['option_id'])
        self.ticks(4)
        self.assertEqual(self.versions('A'),[1,3]);self.assertEqual(self.versions('B'),[1,3])
        with db(self.path) as c:
            tasks=many(c,"SELECT id,state,started,ends FROM rotation_tasks WHERE campaign_id='camp-1' ORDER BY id")
        self.assertEqual(len(tasks),2)
        self.assertTrue(all(t['state']=='committed' for t in tasks))
        self.assertEqual(sorted((t['started'],t['ends']) for t in tasks),[(2,3),(3,4)])
        self.assertEqual(self.key_status(1),'revoked')
        self.assertEqual(self.call('read',volume='A',generation=1)['status'],'unavailable')
        self.assertEqual(self.call('read',volume='A')['status'],'usable')
        self.assertEqual(self.call('read',volume='A')['generation'],3)
        insp=self.call('rotation-campaign-inspect',id=self.campaign_id)
        self.assertEqual(insp['status'],'completed');self.assertEqual(insp['started_count'],2)
        self.assertEqual(insp['tenants'][0]['closure_tick'],4)

    def test_option_2_three_starts_old_one_closes_at_three(self):
        result=self.plan();opt=self.option(result,{'A'})
        self.select(opt['option_id'])
        self.ticks(4)
        self.assertEqual(self.versions('A'),[1,2,3]);self.assertEqual(self.versions('B'),[1,3])
        with db(self.path) as c:
            tasks=many(c,"SELECT id,state,started,ends,target FROM rotation_tasks WHERE campaign_id='camp-1' ORDER BY id")
        self.assertEqual(len(tasks),3);self.assertTrue(all(t['state']=='committed' for t in tasks))
        a2=next(t for t in tasks if t['id'].endswith('A-gen2'))
        self.assertEqual((a2['started'],a2['ends']),(0,1))
        b3=next(t for t in tasks if t['id'].endswith('B-gen3'))
        self.assertEqual((b3['started'],b3['ends']),(2,3))
        self.assertEqual(self.key_status(1),'revoked')
        self.assertEqual(self.call('read',volume='A',generation=1)['status'],'unavailable')
        self.assertEqual(self.call('read',volume='B',generation=1)['status'],'unavailable')
        self.assertEqual(self.call('read',volume='B')['generation'],3)
        insp=self.call('rotation-campaign-inspect',id=self.campaign_id)
        self.assertEqual(insp['tenants'][0]['closure_tick'],3)

    def test_option_3_four_starts_old_one_closes_at_two(self):
        result=self.plan();opt=self.option(result,{'A','B'})
        self.select(opt['option_id'])
        self.ticks(4)
        self.assertEqual(self.versions('A'),[1,2,3]);self.assertEqual(self.versions('B'),[1,2,3])
        with db(self.path) as c:
            tasks=many(c,"SELECT id,state,started,ends,target FROM rotation_tasks WHERE campaign_id='camp-1' ORDER BY id")
        self.assertEqual(len(tasks),4);self.assertTrue(all(t['state']=='committed' for t in tasks))
        b2=next(t for t in tasks if t['id'].endswith('B-gen2'))
        self.assertEqual((b2['started'],b2['ends']),(1,2))
        # gen3 work cannot start before activation at tick 2
        for t in tasks:
            if t['target']==3:self.assertGreaterEqual(t['started'],2)
        self.assertEqual(self.key_status(1),'revoked')
        self.assertEqual(self.call('read',volume='A',generation=1)['status'],'unavailable')
        self.assertEqual(self.call('read',volume='A',generation=2)['status'],'usable')
        self.assertEqual(self.call('read',volume='A')['generation'],3)
        insp=self.call('rotation-campaign-inspect',id=self.campaign_id)
        self.assertEqual(insp['tenants'][0]['closure_tick'],2)

    def test_activation_before_bridge_commit_is_rejected_on_both_entries(self):
        result=self.plan();opt=self.option(result,{'A','B'})
        self.select(opt['option_id'])
        # tick 0 starts A2; at tick 1 B2 starts, and it will only really commit at tick 2
        self.call('rotation-tick',now=0);self.call('rotation-tick',now=1)
        b2=self.task_row('camp-1-B-gen2')
        self.assertEqual((b2['started'],b2['ends'],b2['state']),(1,2,'running'))
        early=self.call('key-activate',tenant='t',generation=3,at=2)
        self.assertEqual(early['status'],'rejected')
        self.assertEqual(early['reason'],'campaign_transition_not_committed')
        # ordinary key creation cannot bypass the gate either
        self.call('key',tenant='t',generation=4,proof='p4')
        with db(self.path) as c:
            self.assertIsNone(one(c,"SELECT 1 FROM keys WHERE tenant='t' AND generation=4"))
        # the tick itself commits B2 first, then activates gen3 in the same tick
        out=self.call('rotation-tick',now=2)
        self.assertEqual([f['state'] for f in out['finished']],['committed'])
        self.assertEqual(self.key_status(3),'active')
        self.assertEqual(self.task_row('camp-1-B-gen2')['state'],'committed')

    def test_two_channels_cannot_share_one_tenant_device_slot(self):
        # even with both channels idle, same-tenant jobs serialize
        result=self.plan();opt=self.option(result,set())
        self.select(opt['option_id'])
        out=self.call('rotation-tick',now=2)
        self.assertEqual(len(out['started']),1)
        with db(self.path) as c:
            running=many(c,"SELECT channel FROM rotation_tasks WHERE state='running'")
        self.assertEqual(len(running),1)

    def test_maintenance_window_is_observed_by_campaign_schedule_and_tick(self):
        # block X on [1,2): planner must route A2 (tick 0 still fits) and later work around it
        with db(self.path) as c:
            c.execute("UPDATE rotation_channels SET blocked=? WHERE id='X'",('[[1,2]]',))
        payload=self.plan_payload()
        result=self.call('rotation-campaign-plan',**payload)
        for opt in result['options']:
            for step in opt['steps']:
                if step['kind']=='wrap' and step['channel']=='X':
                    self.assertFalse(step['start']<2 and step['ends']>1)
        opt=self.option(result,{'A','B'});self.select(opt['option_id'])
        self.call('rotation-tick',now=0)
        a2=self.task_row('camp-1-A-gen2')
        self.assertEqual(a2['channel'],'X')  # [0,1) is clear
        self.call('rotation-tick',now=1)
        b2=self.task_row('camp-1-B-gen2')
        self.assertEqual(b2['channel'],'Y')  # X is blocked over [1,2)

    def test_restart_keeps_committed_prefix_and_resumes_on_real_receipts(self):
        result=self.plan();opt=self.option(result,{'A','B'})
        self.select(opt['option_id'])
        self.call('rotation-tick',now=0);self.call('rotation-tick',now=1)
        # simulate a fresh process reopening the same database
        self.assertEqual(self.versions('A'),[1,2])
        self.assertEqual(self.task_row('camp-1-A-gen2')['state'],'committed')
        b2=self.task_row('camp-1-B-gen2');self.assertEqual(b2['state'],'running')
        self.call('rotation-tick',now=2)  # verifies B2's real receipt before activating gen3
        self.assertEqual(self.task_row('camp-1-B-gen2')['state'],'committed')
        self.assertEqual(self.key_status(3),'active')
        self.ticks(4)
        self.assertEqual(self.call('rotation-campaign-inspect',id=self.campaign_id)['status'],'completed')

    def test_grant_revocation_invalidates_campaign_without_blocking_safety_action(self):
        result=self.plan();opt=self.option(result,set())
        self.select(opt['option_id'])
        self.call('rotation-tick',now=2)
        # safety withdrawal must never be refused for schedule progress
        self.call('grant',tenant='t',volume='B',generation=3,allowed=False,revision=4)
        out=self.call('rotation-tick',now=3)
        self.assertEqual(out['invalid_campaigns'][0]['reason'],'authorization_revoked')
        insp=self.call('rotation-campaign-inspect',id=self.campaign_id)
        self.assertEqual(insp['status'],'invalid')
        # committed envelope and task history are retained
        self.assertEqual(self.versions('A'),[1,3])

    def test_missing_volume_profile_is_rejected(self):
        payload=self.plan_payload()
        payload['volumes']=[payload['volumes'][0]]
        out=self.call('rotation-campaign-plan',**payload)
        self.assertEqual(out['status'],'rejected')
        self.assertEqual(out['reason'],'campaign_volume_profile_missing')
        self.assertEqual(out['volumes'],['B'])

    def test_failed_start_still_counts_once_resumed_and_no_fake_envelope(self):
        # take the gen3 volume offline at tick 2: the start is deferred, not faked
        result=self.plan();opt=self.option(result,set())
        self.select(opt['option_id'])
        self.call('volume',id='A',tenant='t',online=False,revision=2)
        out=self.call('rotation-tick',now=2)
        self.assertEqual(out['started'],[])
        self.call('volume',id='A',tenant='t',online=True,revision=3)
        self.call('rotation-tick',now=2)  # same tick retry now really starts
        row=self.task_row('camp-1-A-gen3')
        self.assertEqual((row['started'],row['state']),(2,'running'))
        self.assertEqual(self.versions('A'),[1])

    def test_weighted_availability_uses_tenant_closure_not_sum_of_volume_ticks(self):
        # second tenant with weight 2; its closure must count once, weighted
        self.call('volume',id='C',tenant='t2',online=True)
        self.call('key',tenant='t2',generation=1,proof='q1')
        self.call('grant',tenant='t2',volume='C',generation=1,allowed=True)
        self.call('wrap',tenant='t2',volume='C',generation=1,proof='q1',wrapped='C-gen1')
        self.call('key',tenant='t2',generation=2,proof='q2')
        self.call('key-stage',tenant='t2',generation=3,proof='q3',ready=2)
        self.call('grant',tenant='t2',volume='C',generation=2,allowed=True,revision=2)
        payload={'id':'camp-multi','deadline':4,'channels':['X','Y'],
                 'tenants':[{'tenant':'t','weight':1},{'tenant':'t2','weight':2}],
                 'volumes':[{'volume':v,'bridge_allowed':True,'cost_2':1,'cost_3':1,
                             'release_2':0,'release_3':0,'channels_2':['X','Y'],'channels_3':['X','Y']}
                            for v in ('A','B','C')]}
        out=self.call('rotation-campaign-plan',**payload)
        self.assertEqual(out['status'],'planned')
        direct=next(o for o in out['options'] if o['option_id']=='bridge:none')
        # t's two volumes serialize to 4 and t2's lone volume closes at 3 (parallel
        # across tenants on two channels): 1*4 + 2*3 = 10, not a sum over volumes
        self.assertEqual(direct['weighted_old_availability'],10)
        self.assertEqual(direct['tenant_closures'],{'t':4,'t2':3})

    def test_real_wrap_failure_invalidates_campaign_and_keeps_start_count(self):
        # direct option: revoke the gen3 grant after activation so the real worker
        # wrap fails the original authorization check. The start still counts and
        # the original wrap records a failure instead of fabricating an envelope.
        result=self.plan();opt=self.option(result,set())
        self.select(opt['option_id'])
        self.call('rotation-tick',now=2)  # activates gen3, issues grants, starts A3
        self.assertEqual(self.task_row('camp-1-A-gen3')['state'],'running')
        self.call('grant',tenant='t',volume='A',generation=3,allowed=False,revision=4)
        out=self.call('rotation-tick',now=3)
        self.assertEqual(out['finished'][0]['state'],'failed')
        self.assertEqual(out['finished'][0]['result']['reason'],'authorization_revoked')
        # the failed start is retained with its real timing; no gen3 envelope exists
        row=self.task_row('camp-1-A-gen3')
        self.assertEqual(row['state'],'failed');self.assertIsNotNone(row['started'])
        self.assertEqual(self.versions('A'),[1])
        self.assertEqual(self.call('rotation-campaign-inspect',id=self.campaign_id)['status'],'invalid')

    def test_planning_is_readonly_and_does_not_gate_or_materialize(self):
        self.plan()  # plan only, never selected
        with db(self.path) as c:
            self.assertEqual(many(c,'SELECT * FROM rotation_tasks'),[])
            self.assertEqual(one(c,"SELECT state FROM rotation_campaigns")['state'],'planned')
        # a merely planned campaign must not gate key advancement (only active ones do)
        gate=self.call('key-activate',tenant='t',generation=3,at=2)
        self.assertEqual(gate['status'],'active')

    def test_infeasible_deadline_is_rejected_not_silently_shortened(self):
        payload=self.plan_payload(deadline=2)  # two serial gen3 jobs cannot both finish by 2
        out=self.call('rotation-campaign-plan',**payload)
        self.assertEqual(out['status'],'rejected')
        self.assertEqual(out['reason'],'no_feasible_schedule')

    def test_replanning_after_real_prefix_keeps_committed_envelope_history(self):
        # run bridge-both through tick 2 (both at gen2, gen1 closed), then invalidate
        result=self.plan();opt=self.option(result,{'A','B'})
        self.select(opt['option_id'])
        self.call('rotation-tick',now=0);self.call('rotation-tick',now=1);self.call('rotation-tick',now=2)
        self.assertEqual(self.versions('A'),[1,2])
        # a key incident on gen3 makes the remaining steps infeasible
        self.call('lose',tenant='t',generation=3,reason='media damage')
        out=self.call('rotation-tick',now=3)
        self.assertTrue(out['invalid_campaigns'])
        # history and the committed prefix are retained; nothing rewinds A to gen1
        self.assertEqual(self.versions('A'),[1,2])
        self.assertEqual(self.task_row('camp-1-A-gen2')['state'],'committed')
        insp=self.call('rotation-campaign-inspect',id=self.campaign_id)
        self.assertEqual(insp['status'],'invalid')

    def test_multislot_cost_and_cross_window_are_scheduled_from_real_intervals(self):
        # a cost-3 gen3 job with a maintenance window blocking X over [2,4): the
        # scheduler must place it on a real non-overlapping interval, not just check
        # the start tick. Plan a single-volume campaign so one 3-slot job fits.
        with db(self.path) as c:
            c.execute("UPDATE rotation_channels SET blocked=? WHERE id='X'",('[[2,4]]',))
        payload={'id':'camp-ms','deadline':6,'channels':['X','Y'],
                 'tenants':[{'tenant':'t','weight':1}],
                 'volumes':[{'volume':'A','bridge_allowed':True,'cost_2':1,'cost_3':3,
                             'release_2':0,'release_3':0,'channels_2':['X','Y'],'channels_3':['X','Y']}]}
        # B still depends on gen1: a campaign missing its profile must be refused first
        rejected=self.call('rotation-campaign-plan',**payload)
        self.assertEqual(rejected['reason'],'campaign_volume_profile_missing')
        # move B forward out of the way through its own completed wrap is heavy; instead
        # cover both volumes but give B a cost-1 profile so A's cost-3 job still fits
        payload['volumes'].append({'volume':'B','bridge_allowed':False,'cost_3':1,
                                   'release_3':0,'channels_3':['X','Y']})
        result=self.call('rotation-campaign-plan',**payload)
        self.assertEqual(result['status'],'planned')
        direct=next(o for o in result['options'] if o['option_id']=='bridge:none')
        a3=next(s for s in direct['steps'] if s.get('volume')=='A')
        self.assertEqual((a3['start'],a3['ends']),(2,5))  # real three-slot interval
        self.assertNotEqual(a3['channel'],'X')           # X blocked over [2,4)
        self.assertEqual(a3['channel'],'Y')
        sel=self.call('rotation-campaign-select',id='camp-ms',option_id='bridge:none')
        self.assertEqual(sel['status'],'active')
        self.call('rotation-tick',now=2)
        with db(self.path) as c:
            row=one(c,"SELECT started,ends,cost FROM rotation_tasks WHERE id='camp-ms-A-gen3'")
        self.assertEqual((row['started'],row['ends'],row['cost']),(2,5,3))

    def test_fifo_tasks_remain_available_without_campaign(self):
        # no campaign selected at all: the original FIFO enqueue/tick behavior is untouched
        self.call('key-activate',tenant='t',generation=3,at=2)
        self.call('grant',tenant='t',volume='A',generation=3,allowed=True,revision=3)
        self.call('rotation-enqueue',id='solo',tenant='t',volume='A',target=3,proof='p3',
                  new_wrapped='solo-wrap',expected_source=1,cost=1,release=0,channels=['X'])
        out=self.call('rotation-tick',now=2)
        self.assertEqual([s['task'] for s in out['started']],['solo'])
        out=self.call('rotation-tick',now=3)
        self.assertEqual(out['finished'][0]['state'],'committed')

    def test_gen2_only_volume_plans_with_gen1_closable_at_zero(self):
        # advance A to gen2 directly, then a gen3-only campaign must still plan
        self.call('grant',tenant='t',volume='A',generation=2,allowed=True,revision=2)
        self.call('wrap',tenant='t',volume='A',generation=2,proof='p2',wrapped='A-gen2')
        # B remains at gen1; campaign covers both, A contributes no gen1 work
        payload={'id':'camp-g2','deadline':4,'channels':['X','Y'],'tenants':[{'tenant':'t','weight':1}],
                 'volumes':[{'volume':'A','bridge_allowed':False,'cost_3':1,'release_3':0,'channels_3':['X','Y']},
                            {'volume':'B','bridge_allowed':False,'cost_3':1,'release_3':0,'channels_3':['X','Y']}]}
        out=self.call('rotation-campaign-plan',**payload)
        self.assertEqual(out['status'],'planned')
        opt=out['options'][0]
        # closure is driven by B (the remaining gen1 volume), A's path is gen3 only
        self.assertEqual([s['target'] for s in opt['steps'] if s.get('volume')=='A'],[3])

    def test_legacy_channel_outside_campaign_is_rejected_not_crashed(self):
        self.call('rotation-channel',id='Z',blocked=[])
        self.call('rotation-enqueue',id='leg-z',tenant='t',volume='A',target=2,proof='p2',
                  new_wrapped='z',expected_source=1,cost=1,release=0,channels=['Z'])
        out=self.call('rotation-campaign-plan',**self.plan_payload())
        self.assertEqual(out['status'],'rejected')
        self.assertEqual(out['reason'],'legacy_task_channel_outside_campaign')

    def test_legacy_cost_over_campaign_bound_is_rejected(self):
        # enqueue permits cost up to 4, but a campaign caps work at 3 ticks
        self.call('rotation-enqueue',id='leg-c4',tenant='t',volume='A',target=2,proof='p2',
                  new_wrapped='c4',expected_source=1,cost=4,release=0,channels=['X'])
        out=self.call('rotation-campaign-plan',**self.plan_payload(deadline=6))
        self.assertEqual(out['status'],'rejected')
        self.assertEqual(out['reason'],'legacy_task_outside_campaign_bounds')

    def test_running_legacy_bridge_is_adopted_once_and_completes(self):
        self.call('rotation-enqueue',id='legA2',tenant='t',volume='A',target=2,proof='p2',
                  new_wrapped='a2',expected_source=1,cost=1,release=0,channels=['X'])
        self.call('rotation-tick',now=0)  # legA2 really running [0,1)
        result=self.plan()
        opt=self.option(result,{'A'})  # bridge:A would also schedule A->2
        a2=[s for s in opt['steps'] if s.get('volume')=='A' and s.get('target')==2]
        self.assertEqual(len(a2),1)                 # no duplicate of the running prefix
        self.assertEqual(a2[0]['legacy_task'],'legA2')
        self.assertEqual(opt['starts'],3)          # running legA2 + A3 + B3, counted once
        self.select(opt['option_id'])
        self.ticks(6)
        self.assertEqual(self.versions('A'),[1,2,3])
        self.assertEqual(self.call('rotation-campaign-inspect',id=self.campaign_id)['status'],'completed')

if __name__=='__main__':unittest.main()
