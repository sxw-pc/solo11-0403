"""Local FIFO rewrap workers and non-dominated staged rotation campaigns.

The FIFO channel/device-slot model is unchanged for standalone tasks.
A rotation campaign freezes a full batch input, computes every non-dominated
arrangement over actual processing starts versus weighted old-key availability,
and only materializes real rotation_tasks work once an option is selected.
"""
import json
from . import envelope,key,revoke
from .store import one,many,fingerprint

SCHEMA='''
CREATE TABLE IF NOT EXISTS rotation_channels(id TEXT PRIMARY KEY,blocked TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rotation_tasks(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,volume TEXT NOT NULL,tenant TEXT NOT NULL,target INTEGER NOT NULL,proof TEXT NOT NULL,new_wrapped TEXT NOT NULL,cost INTEGER NOT NULL,release INTEGER NOT NULL,channels TEXT NOT NULL,expected_source INTEGER NOT NULL,state TEXT NOT NULL,channel TEXT,started INTEGER,ends INTEGER,source_generation INTEGER,source_payload TEXT,handle_live INTEGER NOT NULL DEFAULT 0,result TEXT);
CREATE TABLE IF NOT EXISTS rotation_clock(singleton INTEGER PRIMARY KEY,now INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS staged_key_readiness(tenant TEXT NOT NULL,generation INTEGER NOT NULL,ready INTEGER NOT NULL,PRIMARY KEY(tenant,generation));
CREATE TABLE IF NOT EXISTS rotation_campaigns(id TEXT PRIMARY KEY,state TEXT NOT NULL,frozen TEXT NOT NULL,options TEXT NOT NULL,selected_option TEXT,deadline INTEGER NOT NULL,invalid_reason TEXT);
CREATE TABLE IF NOT EXISTS rotation_campaign_tenants(campaign TEXT NOT NULL,tenant TEXT NOT NULL,weight INTEGER NOT NULL,closure_tick INTEGER,plan_id TEXT,PRIMARY KEY(campaign,tenant));
CREATE TABLE IF NOT EXISTS rotation_campaign_steps(campaign TEXT NOT NULL,seq INTEGER NOT NULL,kind TEXT NOT NULL,tenant TEXT NOT NULL,volume TEXT,target INTEGER,task TEXT,channel TEXT,planned_start INTEGER,planned_ends INTEGER,at INTEGER,state TEXT NOT NULL,result TEXT,PRIMARY KEY(campaign,seq));
'''
MAX_TENANTS,MAX_VOLUMES,MAX_CHANNELS,MAX_HORIZON,MAX_COST=3,6,2,12,3

def initialize(c):
    for statement in SCHEMA.split(';'):
        if statement.strip():c.execute(statement)
    c.execute('INSERT OR IGNORE INTO rotation_clock VALUES(1,0)')
    existing={r['name'] for r in c.execute('PRAGMA table_info(rotation_tasks)')}
    if 'campaign_id' not in existing:
        c.execute('ALTER TABLE rotation_tasks ADD COLUMN campaign_id TEXT')

def advancement_blocked(c,tenant,generation):
    """Gate every entry that can raise the tenant's current key generation.

    An active campaign may still rely on target-2 bridge wraps that have not
    produced a real committed envelope. Raising current past them would make
    those wraps fail the original current-generation check, so reject early.
    """
    row=one(c,'SELECT campaign FROM rotation_campaign_tenants WHERE tenant=?',(tenant,))
    if not row:return None
    camp=one(c,'SELECT * FROM rotation_campaigns WHERE id=? AND state=\'active\'',(row['campaign'],))
    if not camp:return None
    pending=many(c,'SELECT s.seq,s.volume,s.target,j.state AS task_state FROM rotation_campaign_steps s'
                   ' LEFT JOIN rotation_tasks j ON j.id=s.task WHERE s.campaign=? AND s.kind=\'wrap\''
                   ' AND s.tenant=? AND s.target<? ORDER BY s.seq',(camp['id'],tenant,generation))
    pending=[item for item in pending if item['task_state']!='committed']
    if not pending:return None
    return {'reason':'campaign_transition_not_committed','campaign':camp['id'],'pending':pending}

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

def _window_ok(blocks,start,ends):
    return not any(start<b and ends>a for a,b in blocks)

def _may_start(c,job,ch,now):
    if job['release']>now or ch['id'] not in json.loads(job['channels']):return False
    if not _window_ok(json.loads(ch['blocked']),now,now+job['cost']):return False
    if one(c,"SELECT 1 FROM rotation_tasks WHERE state='running' AND tenant=?",(job['tenant'],)):return False
    volume=one(c,'SELECT * FROM volumes WHERE id=?',(job['volume'],))
    source=envelope.availability(c,job['volume'])
    target=key.current(c,job['tenant'])
    grant=one(c,'SELECT * FROM grants WHERE tenant=? AND volume=?',(job['tenant'],job['volume']))
    return bool(volume and volume['online'] and source['status']=='usable' and source['generation']==job['expected_source'] and target and target['generation']==job['target'] and target['proof']==job['proof'] and grant and grant['allowed'] and grant['generation']==job['target'])

# --------------------------------------------------------------------------- #
# Campaign planning: freeze inputs, enumerate bridge/direct paths, Pareto front
# --------------------------------------------------------------------------- #
def _reject(reason,**extra):
    return {'status':'rejected','reason':reason,**extra}

def _freeze_campaign(c,p):
    cid=str(p['id'])
    if one(c,'SELECT 1 FROM rotation_campaigns WHERE id=?',(cid,)):
        return None,_reject('campaign_id_in_use')
    deadline=p.get('deadline')
    if not isinstance(deadline,int) or not 0<=deadline<=MAX_HORIZON:
        return None,_reject('invalid_deadline')
    tenants_in=p.get('tenants',[])
    profiles=p.get('volumes',[])
    if not isinstance(tenants_in,list) or not tenants_in or len(tenants_in)>MAX_TENANTS:
        return None,_reject('invalid_tenant_set')
    if not isinstance(profiles,list) or not profiles or len(profiles)>MAX_VOLUMES:
        return None,_reject('invalid_volume_profile_set')
    tenant_rows=[];seen_tenants=set()
    for item in tenants_in:
        name=str(item['tenant'])
        if name in seen_tenants or not isinstance(item.get('weight'),int) or item['weight']<=0:
            return None,_reject('invalid_tenant_weight')
        seen_tenants.add(name)
        k2=one(c,"SELECT * FROM keys WHERE tenant=? AND generation=2 AND status='active'",(name,))
        k3=one(c,"SELECT * FROM keys WHERE tenant=? AND generation=3 AND status='staged'",(name,))
        ready=one(c,'SELECT * FROM staged_key_readiness WHERE tenant=? AND generation=3',(name,))
        if not k2 or not k3 or not ready:
            return None,_reject('staged_generation_not_prepared',tenant=name)
        tenant_rows.append({'tenant':name,'weight':item['weight'],'ready_3':ready['ready'],
                            'proof2':k2['proof'],'proof3':k3['proof']})
    channel_ids=p.get('channels')
    if not isinstance(channel_ids,list) or not channel_ids or len(channel_ids)>MAX_CHANNELS or len(channel_ids)!=len(set(channel_ids)):
        return None,_reject('invalid_channel_set')
    channels=[]
    for cname in channel_ids:
        row=one(c,'SELECT * FROM rotation_channels WHERE id=?',(cname,))
        if not row:return None,_reject('unknown_channel',channel=cname)
        channels.append({'id':cname,'blocked':json.loads(row['blocked'])})
    cal={row['id']:row['blocked'] for row in channels}
    seen_volumes=set();frozen_volumes=[]
    for prof in profiles:
        vid=str(prof['volume'])
        if vid in seen_volumes:return None,_reject('duplicate_volume_profile')
        seen_volumes.add(vid)
        volume=one(c,'SELECT * FROM volumes WHERE id=?',(vid,))
        if not volume or volume['tenant'] not in seen_tenants:
            return None,_reject('volume_not_owned_by_campaign_tenant',volume=vid)
        avail=envelope.availability(c,vid)
        if not volume['online'] or avail['status']!='usable' or avail['generation'] not in (1,2):
            return None,_reject('volume_source_not_readable',volume=vid)
        bridge=bool(prof.get('bridge_allowed'))
        if avail['generation']==2 and bridge:
            return None,_reject('bridge_unavailable_from_current_generation',volume=vid)
        jobs_profile={}
        for target in (2,3):
            if target==2 and not bridge:continue
            cost=prof.get(f'cost_{target}');release=prof.get(f'release_{target}',0)
            chans=prof.get(f'channels_{target}')
            if not isinstance(cost,int) or not 1<=cost<=MAX_COST or not isinstance(release,int) or not 0<=release<=deadline:
                return None,_reject('invalid_work_profile',volume=vid,target=target)
            if not isinstance(chans,list) or not chans or len(chans)!=len(set(chans)) or any(ch not in cal for ch in chans):
                return None,_reject('invalid_profile_channels',volume=vid,target=target)
            jobs_profile[target]={'cost':cost,'release':release,'channels':chans}
            # grants for a staged (not yet active) target cannot exist yet under the
            # original grant rules; their presence is enforced for real at tick start.
            key_row=one(c,"SELECT 1 FROM keys WHERE tenant=? AND generation=? AND status='active'",(volume['tenant'],target))
            if key_row:
                grant=one(c,'SELECT * FROM grants WHERE tenant=? AND volume=? AND generation=?',(volume['tenant'],vid,target))
                if not grant or not grant['allowed']:
                    return None,_reject('missing_target_grant',volume=vid,target=target)
            jobs_profile[target]={'cost':cost,'release':release,'channels':chans}
        frozen_volumes.append({'volume':vid,'tenant':volume['tenant'],'bridge_allowed':bridge,
                               'current_generation':avail['generation'],'jobs':jobs_profile})
    # Completeness: every registered volume of a participant that has not reached
    # gen 3 must have a profile. A volume with no envelope row is still registered
    # inventory and cannot be silently treated as nonexistent.
    missing=[]
    for name in seen_tenants:
        for row in many(c,'SELECT v.id FROM volumes v LEFT JOIN envelopes e ON e.volume=v.id'
                          ' WHERE v.tenant=? AND (e.generation IS NULL OR e.generation<3) ORDER BY v.id',(name,)):
            if row['id'] not in seen_volumes:missing.append(row['id'])
    if missing:return None,_reject('campaign_volume_profile_missing',volumes=missing)
    # Existing work of participating tenants is part of the campaign prefix.
    campaign_channel_ids={ch['id'] for ch in channels}
    legacy=[];seen_legacy_keys=set()
    for task in many(c,'SELECT * FROM rotation_tasks WHERE tenant IN (%s) ORDER BY seq'%(','.join('?'*len(seen_tenants))),tuple(seen_tenants)):
        if task['campaign_id'] is not None:
            return None,_reject('tenant_already_on_active_campaign',tenant=task['tenant'])
        if task['state']=='running':
            if task['channel'] not in campaign_channel_ids:
                return None,_reject('legacy_task_channel_outside_campaign',task=task['id'],channel=task['channel'])
            legacy.append({'task':task['id'],'volume':task['volume'],'tenant':task['tenant'],
                           'target':task['target'],'source':task['expected_source'],'cost':task['cost'],
                           'channel':task['channel'],'started':task['started'],'ends':task['ends'],
                           'state':'running'})
            seen_legacy_keys.add((task['volume'],task['target']))
        elif task['state']=='queued':
            matched=next((v for v in frozen_volumes if v['volume']==task['volume']),None)
            if not matched or task['target'] not in matched['jobs'] or task['expected_source']!=matched['current_generation']:
                return None,_reject('legacy_task_conflicts_with_campaign',task=task['id'])
            # campaign bounds still apply to adopted standalone tasks (enqueue allows cost up to 4)
            if not 1<=task['cost']<=MAX_COST or not 0<=task['release']<=deadline:
                return None,_reject('legacy_task_outside_campaign_bounds',task=task['id'])
            task_channels=json.loads(task['channels'])
            if any(ch not in campaign_channel_ids for ch in task_channels):
                return None,_reject('legacy_task_channel_outside_campaign',task=task['id'])
            if (task['volume'],task['target']) in seen_legacy_keys:
                return None,_reject('duplicate_legacy_task',task=task['id'])
            seen_legacy_keys.add((task['volume'],task['target']))
            legacy.append({'task':task['id'],'volume':task['volume'],'tenant':task['tenant'],
                           'target':task['target'],'source':task['expected_source'],'cost':task['cost'],
                           'release':task['release'],'channels':task_channels,
                           'state':'queued'})
        else:
            legacy.append({'task':task['id'],'volume':task['volume'],'tenant':task['tenant'],
                           'target':task['target'],'source':task['expected_source'],
                           'state':task['state'],'started':task['started']})
    frozen={'id':cid,'deadline':deadline,'tenants':tenant_rows,'channels':channels,
            'volumes':frozen_volumes,'legacy':legacy}
    return frozen,None

def _build_jobs(frozen):
    """One ordered job list per bridge subset. Job order guarantees predecessor first.

    Already-running legacy tasks stay outside the search (their slot is occupied
    in the schedule); queued legacy tasks are adopted into the matching job.
    """
    prefix_started=sum(1 for item in frozen['legacy'] if item['state']=='running' and item.get('started') is not None)
    combos=[]
    bridgeable=[v for v in frozen['volumes'] if v['bridge_allowed'] and v['current_generation']==1]
    for mask in range(1<<len(bridgeable)):
        bridged={v['volume'] for i,v in enumerate(bridgeable) if mask&(1<<i)}
        jobs=[]
        for v in frozen['volumes']:
            cur=v['current_generation']
            do_bridge=v['volume'] in bridged
            # Legacy work already accepted into the campaign prefix. A running legacy
            # wrap will really advance this volume, so any later job must source from
            # the generation it produces, not the generation frozen at planning time.
            leg_running=next((l for l in frozen['legacy']
                              if l['state']=='running' and l['volume']==v['volume']),None)
            leg_queued=[l for l in frozen['legacy']
                        if l['state']=='queued' and l['volume']==v['volume']]
            chain=[];covered=set()
            if leg_running:
                chain.append({'volume':v['volume'],'tenant':v['tenant'],'target':leg_running['target'],
                              'source':leg_running['source'],'cost':leg_running['cost'],
                              'release':leg_running['started'],'channels':[leg_running['channel']],
                              'legacy_task':leg_running['task'],'already_running':True})
                covered.add(leg_running['target'])
                cur=leg_running['target']  # the real readable source once it commits
            if do_bridge and 2 not in covered:
                prof=v['jobs'][2]
                chain.append({'volume':v['volume'],'tenant':v['tenant'],'target':2,'source':cur,
                              'cost':prof['cost'],'release':prof['release'],'channels':prof['channels']})
                covered.add(2);cur=2
            if 3 not in covered:
                prof3=v['jobs'][3]
                chain.append({'volume':v['volume'],'tenant':v['tenant'],'target':3,'source':cur,
                              'cost':prof3['cost'],'release':prof3['release'],'channels':prof3['channels']})
            # Adopted queued legacy tasks replace the matching planned job's profile.
            for leg in leg_queued:
                hit=next((j for j in chain if j['target']==leg['target']),None)
                if hit:hit.update({'legacy_task':leg['task'],'cost':leg['cost'],
                                   'release':leg['release'],'channels':leg['channels']})
            jobs.extend(chain)
        jobs.sort(key=lambda j:(j['volume'],j['target']))
        combos.append((bridged,jobs))
    return combos,prefix_started

def _schedule_combo(frozen,jobs,prefix_started):
    deadline=frozen['deadline']
    cal={ch['id']:ch['blocked'] for ch in frozen['channels']}
    readiness={t['tenant']:t['ready_3'] for t in frozen['tenants']}
    weights={t['tenant']:t['weight'] for t in frozen['tenants']}
    occ_t={t['tenant']:[] for t in frozen['tenants']}
    occ_ch={ch['id']:[] for ch in frozen['channels']}
    for leg in frozen['legacy']:
        if leg['state']=='running':
            occ_t[leg['tenant']].append((leg['started'],leg['ends']))
            occ_ch[leg['channel']].append((leg['started'],leg['ends']))
    scheduled={}
    best=None
    def dfs(idx):
        nonlocal best
        if idx==len(jobs):
            closures={}
            for key,(ch,s,e) in scheduled.items():
                job=next(j for j in jobs if (j['volume'],j['target'])==key)
                if job['source']==1:
                    closures[job['tenant']]=max(closures.get(job['tenant'],-1),e)
            for leg in frozen['legacy']:
                if leg['state']=='running' and leg['source']==1:
                    closures[leg['tenant']]=max(closures.get(leg['tenant'],-1),leg['ends'])
            # A tenant whose volumes are already past gen1 at freeze time has no
            # gen1-sourced work, so its gen1 credential is closable from tick 0.
            for t in occ_t:closures.setdefault(t,0)
            weighted=sum(weights[t]*tick for t,tick in closures.items())
            # running legacy jobs are pinned inside scheduled AND counted in
            # prefix_started, so exclude them here; adopted queued legacy jobs are
            # not running and are correctly counted through scheduled.
            running_keys={(j['volume'],j['target']) for j in jobs if j.get('already_running')}
            new_starts=sum(1 for key in scheduled if key not in running_keys)
            starts=prefix_started+new_starts
            canon=tuple(scheduled[k] for k in sorted(scheduled))
            score=(weighted,canon)
            if best is None or score<best[0]:
                best=(score,dict(scheduled),dict(closures),starts)
            return
        job=jobs[idx];key=(job['volume'],job['target'])
        if job.get('already_running'):
            # its real interval is fixed and its slot already occupies occ_*; pin it
            leg=next(l for l in frozen['legacy'] if l.get('task')==job['legacy_task'])
            scheduled[key]=(leg['channel'],leg['started'],leg['ends'])
            dfs(idx+1)
            del scheduled[key]
            return
        lower=job['release']
        pred=next((j for j in jobs if j['volume']==job['volume'] and j['target']<job['target']),None)
        if pred:
            pinned=scheduled[(pred['volume'],pred['target'])]
            lower=max(lower,pinned[2])
        if job['target']==3:lower=max(lower,readiness[job['tenant']])
        for start in range(lower,deadline-job['cost']+1):
            ends=start+job['cost']
            if any(start<pe and ends>ps for ps,pe in occ_t[job['tenant']]):continue
            for ch_id in job['channels']:
                if not _window_ok(cal[ch_id],start,ends):continue
                if any(start<pe and ends>ps for ps,pe in occ_ch[ch_id]):continue
                scheduled[key]=(ch_id,start,ends)
                occ_t[job['tenant']].append((start,ends));occ_ch[ch_id].append((start,ends))
                dfs(idx+1)
                occ_t[job['tenant']].remove((start,ends));occ_ch[ch_id].remove((start,ends))
                del scheduled[key]
    dfs(0)
    return best

def _option_steps(frozen,jobs,schedule,closures,bridged):
    steps=[];seq=0
    # activation per tenant: same tick as its earliest gen3 start, never before readiness
    for t in frozen['tenants']:
        g3=[(s,e) for (v,tg),(ch,s,e) in schedule.items() if tg==3 and next(j for j in jobs if j['volume']==v and j['target']==tg)['tenant']==t['tenant']]
        at=max(t['ready_3'],min((s for s,e in g3),default=t['ready_3']))
        steps.append({'seq':seq,'kind':'activate','tenant':t['tenant'],'generation':3,'at':at});seq+=1
    for (v,tg) in sorted(schedule):
        ch,s,e=schedule[(v,tg)]
        job=next(j for j in jobs if j['volume']==v and j['target']==tg)
        steps.append({'seq':seq,'kind':'wrap','tenant':job['tenant'],'volume':v,'target':tg,
                      'source':job['source'],'channel':ch,'start':s,'ends':e,
                      'legacy_task':job.get('legacy_task')});seq+=1
    for t,tick in closures.items():
        steps.append({'seq':seq,'kind':'close','tenant':t,'generation':1,'at':tick});seq+=1
    # same-tick order: activation first (makes the successor current), then the
    # real old-key closure (revoke needs an active successor), wraps last.
    steps.sort(key=lambda d:(d.get('at',d.get('start')),{'activate':0,'close':1,'wrap':2}[d['kind']],d['seq']))
    for i,d in enumerate(steps):d['seq']=i
    paths={}
    for v in frozen['volumes']:
        paths[v['volume']]={'bridged':v['volume'] in bridged,
                            'targets':[d['target'] for d in steps if d.get('volume')==v['volume']]}
    return steps,paths

def plan_campaign(c,p):
    frozen,err=_freeze_campaign(c,p)
    if err:return err
    combos,prefix_started=_build_jobs(frozen)
    options=[]
    for bridged,jobs in combos:
        best=_schedule_combo(frozen,jobs,prefix_started)
        if best is None:continue
        (_,schedule,closures,starts)=best
        steps,paths=_option_steps(frozen,jobs,schedule,closures,bridged)
        weighted=sum(t['weight']*closures[t['tenant']] for t in frozen['tenants'])
        option_id='bridge:'+','.join(sorted(bridged)) if bridged else 'bridge:none'
        options.append({'option_id':option_id,'starts':starts,
                        'weighted_old_availability':weighted,
                        'tenant_closures':closures,'paths':paths,'steps':steps})
    if not options:return _reject('no_feasible_schedule')
    # Pareto front over (starts, weighted old availability); both minimized.
    # Options with identical scores but different concrete paths are all kept:
    # they are equally non-dominated and the operator chooses the path, not just
    # the score. The bridge subset already makes every option_id unique.
    front=[]
    for opt in options:
        dominated=any(other is not opt and other['starts']<=opt['starts']
                      and other['weighted_old_availability']<=opt['weighted_old_availability']
                      and (other['starts'],other['weighted_old_availability'])!=(opt['starts'],opt['weighted_old_availability'])
                      for other in options)
        if not dominated:front.append(opt)
    front.sort(key=lambda o:(o['starts'],o['weighted_old_availability'],o['option_id']))
    c.execute('INSERT INTO rotation_campaigns(id,state,frozen,options,deadline) VALUES(?,?,?,?,?)',
              (frozen['id'],'planned',json.dumps(frozen,sort_keys=True),json.dumps(front,sort_keys=True),frozen['deadline']))
    for t in frozen['tenants']:
        c.execute('INSERT INTO rotation_campaign_tenants(campaign,tenant,weight) VALUES(?,?,?)',
                  (frozen['id'],t['tenant'],t['weight']))
    return {'status':'planned','campaign':frozen['id'],'options':front,
            'option_count':len(front)}

def _live_inputs_match(c,frozen):
    """Return None when inputs still hold, or a fatal drift reason.

    A temporarily offline volume is not fatal drift: it is a real start
    precondition that _may_start enforces, bounded by the campaign deadline.
    """
    offline=set()
    for t in frozen['tenants']:
        k2=one(c,"SELECT proof,status FROM keys WHERE tenant=? AND generation=2",(t['tenant'],))
        k3=one(c,"SELECT proof,status FROM keys WHERE tenant=? AND generation=3",(t['tenant'],))
        ready=one(c,'SELECT ready FROM staged_key_readiness WHERE tenant=? AND generation=3',(t['tenant'],))
        if not k2 or k2['status']!='active' or k2['proof']!=t['proof2'] or not k3 or k3['proof']!=t['proof3'] or k3['status'] not in ('staged','active') or not ready or ready['ready']!=t['ready_3']:
            return 'staged_generation_drift',offline
    for ch in frozen['channels']:
        row=one(c,'SELECT blocked FROM rotation_channels WHERE id=?',(ch['id'],))
        if not row or json.loads(row['blocked'])!=ch['blocked']:return 'channel_calendar_drift',offline
    for v in frozen['volumes']:
        volume=one(c,'SELECT * FROM volumes WHERE id=?',(v['volume'],))
        avail=envelope.availability(c,v['volume'])
        if not volume:return 'volume_source_drift',offline
        # envelope readability must survive; an offline volume's retained envelope is
        # still readable, so offline only defers new starts (tracked separately).
        if avail['status']!='usable':return 'volume_source_drift',offline
        if not volume['online']:offline.add(v['volume'])
        next_step=one(c,"SELECT target FROM rotation_campaign_steps WHERE campaign=? AND volume=? AND kind='wrap' AND state!='done' ORDER BY seq LIMIT 1",
                      (frozen['id'],v['volume']))
        if next_step is None:
            cur_gen=avail['generation']
            candidates=sorted(int(t) for t in v['jobs'] if int(t)>cur_gen)
            if not candidates:continue
            next_target=candidates[0]
        else:
            if next_step['target'] is None:continue
            next_target=next_step['target']
        key_row=one(c,"SELECT 1 FROM keys WHERE tenant=? AND generation=? AND status='active'",(v['tenant'],next_target))
        if key_row:
            grant=one(c,'SELECT * FROM grants WHERE tenant=? AND volume=? AND generation=?',(v['tenant'],v['volume'],next_target))
            if not grant or not grant['allowed']:return 'authorization_revoked',offline
    known={t['tenant'] for t in frozen['tenants']}
    camp_ids={r['id'] for r in c.execute('SELECT id FROM rotation_campaigns').fetchall()}
    for row in many(c,'SELECT id,volume,tenant,state,campaign_id FROM rotation_tasks WHERE tenant IN (%s)'%(','.join('?'*len(known))),tuple(known)):
        if row['state'] in ('queued','running') and row['campaign_id'] not in camp_ids and not any(l.get('task')==row['id'] for l in frozen['legacy']):
            return 'unaccounted_tenant_task',offline
    return None,offline

def select_campaign(c,p):
    camp=one(c,'SELECT * FROM rotation_campaigns WHERE id=?',(str(p['id']),))
    if not camp:return {'status':'rejected','reason':'unknown_campaign'}
    if camp['state']!='planned':return {'status':'rejected','reason':'campaign_not_selectable','state':camp['state']}
    frozen=json.loads(camp['frozen']);options=json.loads(camp['options'])
    drift,_offline=_live_inputs_match(c,frozen)
    if drift:return {'status':'rejected','reason':drift}
    option=next((o for o in options if o['option_id']==p['option_id']),None)
    if not option:return {'status':'rejected','reason':'unknown_option','available':[o['option_id'] for o in options]}
    proofs={t['tenant']:{2:t['proof2'],3:t['proof3']} for t in frozen['tenants']}
    for step in option['steps']:
        if step['kind']!='wrap':
            c.execute('INSERT INTO rotation_campaign_steps(campaign,seq,kind,tenant,volume,target,planned_start,planned_ends,at,state)'
                      ' VALUES(?,?,?,?,?,?,?,?,?,?)',
                      (camp['id'],step['seq'],step['kind'],step['tenant'],None,step.get('generation'),
                       step.get('start'),step.get('ends'),step.get('at',step.get('start')),'pending'))
            continue
        task_id=step.get('legacy_task') or f"{camp['id']}-{step['volume']}-gen{step['target']}"
        jobs_frozen=next(v for v in frozen['volumes'] if v['volume']==step['volume'])['jobs']
        prof=jobs_frozen[str(step['target'])] if str(step['target']) in jobs_frozen else jobs_frozen[step['target']]
        if not one(c,'SELECT 1 FROM rotation_tasks WHERE id=?',(task_id,)):
            c.execute('INSERT INTO rotation_tasks(id,volume,tenant,target,proof,new_wrapped,cost,release,channels,expected_source,state,campaign_id)'
                      ' VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                      (task_id,step['volume'],step['tenant'],step['target'],proofs[step['tenant']][step['target']],
                       f"wrap-{step['volume']}-gen{step['target']}",prof['cost'],step['start'],
                       json.dumps(prof['channels']),step['source'],'queued',camp['id']))
        else:
            c.execute('UPDATE rotation_tasks SET campaign_id=? WHERE id=?',(camp['id'],task_id))
        c.execute('INSERT INTO rotation_campaign_steps(campaign,seq,kind,tenant,volume,target,task,channel,planned_start,planned_ends,at,state)'
                  ' VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                  (camp['id'],step['seq'],'wrap',step['tenant'],step['volume'],step['target'],task_id,
                   step['channel'],step['start'],step['ends'],step['start'],'pending'))
    c.execute('UPDATE rotation_campaigns SET state=\'active\',selected_option=? WHERE id=?',(option['option_id'],camp['id']))
    return {'status':'active','campaign':camp['id'],'option_id':option['option_id'],
            'starts_planned':option['starts'],'steps':option['steps']}

def _mark_invalid(c,camp_id,reason):
    c.execute('UPDATE rotation_campaigns SET state=\'invalid\',invalid_reason=? WHERE id=? AND state=\'active\'',(reason,camp_id))
    return {'status':'invalid','campaign':camp_id,'reason':reason}

def _run_campaign(c,camp,now):
    camp_id=camp['id'];frozen=json.loads(camp['frozen'])
    drift,offline=_live_inputs_match(c,frozen)
    if drift:return _mark_invalid(c,camp_id,drift)
    steps=many(c,'SELECT * FROM rotation_campaign_steps WHERE campaign=? ORDER BY seq',(camp_id,))
    started=[]
    for step in steps:
        if step['kind']=='wrap':
            task=one(c,'SELECT * FROM rotation_tasks WHERE id=?',(step['task'],))
            if not task:return _mark_invalid(c,camp_id,'campaign_task_missing')
            if task['state']=='failed':return _mark_invalid(c,camp_id,'wrap_task_failed')
            if task['state']=='committed':
                if step['state']!='done':
                    c.execute('UPDATE rotation_campaign_steps SET state=\'done\',result=? WHERE campaign=? AND seq=?',
                              (task['result'],camp_id,step['seq']))
                continue
            if task['state']=='running':continue
            if step['planned_start']>now:continue
            if step['volume'] in offline:continue  # deferred start, retried later
            ch=one(c,'SELECT * FROM rotation_channels WHERE id=?',(step['channel'],))
            if _may_start(c,task,ch,now):
                source=one(c,'SELECT * FROM envelopes WHERE volume=?',(task['volume'],))
                real_ends=now+task['cost']
                c.execute("UPDATE rotation_tasks SET state='running',channel=?,started=?,ends=?,source_generation=?,source_payload=?,handle_live=1 WHERE id=?",
                          (ch['id'],now,real_ends,source['generation'],source['proof'],task['id']))
                c.execute('UPDATE rotation_campaign_steps SET state=\'running\',planned_start=?,planned_ends=? WHERE campaign=? AND seq=?',
                          (now,real_ends,camp_id,step['seq']))
                started.append({'task':task['id'],'channel':ch['id'],'ends':real_ends,'campaign':camp_id})
            # a blocked start is retried on a later tick; the deadline check below judges feasibility
        elif step['kind']=='activate':
            if step['state']=='done':continue
            if step['at']>now:continue
            result=key.activate_staged(c,{'event_id':f'{camp_id}-activate-seq{step["seq"]}',
                                          'tenant':step['tenant'],'generation':step['target'],'at':now})
            if result['status']!='active':return _mark_invalid(c,camp_id,result.get('reason','activation_rejected'))
            # The campaign contract froze target-generation work as authorized; the
            # original grant rules only accept grants once the key is active, so the
            # real grant ledger entries are issued here through the unchanged handler.
            granted=[]
            for v in frozen['volumes']:
                if v['tenant']!=step['tenant'] or str(step['target']) not in v['jobs']:continue
                latest=one(c,'SELECT MAX(revision) AS r FROM grants WHERE tenant=? AND volume=?',(step['tenant'],v['volume']))
                revision=(latest['r'] or 0)+1
                grant_result=key.grant(c,{'event_id':f'{camp_id}-grant-{v["volume"]}-gen{step["target"]}',
                                          'tenant':step['tenant'],'volume':v['volume'],
                                          'generation':step['target'],'allowed':True,'revision':revision})
                if grant_result['status']!='allowed':
                    return _mark_invalid(c,camp_id,'target_grant_rejected:'+grant_result.get('reason','unknown'))
                granted.append({'volume':v['volume'],'generation':step['target'],'revision':revision})
            c.execute('UPDATE rotation_campaign_steps SET state=\'done\',result=? WHERE campaign=? AND seq=?',
                      (json.dumps({'activation':result,'grants':granted}),camp_id,step['seq']))
        elif step['kind']=='close':
            if step['state']=='done':continue
            if step['at']>now:continue
            tenant=step['tenant']
            live=one(c,"SELECT 1 FROM rotation_tasks WHERE tenant=? AND source_generation=? AND handle_live=1",(tenant,step['target']))
            dependent=many(c,'SELECT v.id FROM volumes v JOIN envelopes e ON e.volume=v.id WHERE v.tenant=? AND e.generation=?',(tenant,step['target']))
            if live or dependent:return _mark_invalid(c,camp_id,'old_generation_still_in_use')
            plan_id=f'{camp_id}-close-{tenant}'
            planned=revoke.plan(c,{'id':plan_id,'tenant':tenant,'generation':step['target']})
            if planned['status']!='ready':return _mark_invalid(c,camp_id,'revocation_not_ready:'+planned['reason'])
            finished=revoke.finish(c,{'id':plan_id})
            if finished['status']!='done':return _mark_invalid(c,camp_id,'revocation_blocked:'+finished['reason'])
            c.execute('UPDATE rotation_campaign_tenants SET closure_tick=?,plan_id=? WHERE campaign=? AND tenant=?',
                      (now,plan_id,camp_id,tenant))
            c.execute('UPDATE rotation_campaign_steps SET state=\'done\',result=? WHERE campaign=? AND seq=?',
                      (json.dumps(finished),camp_id,step['seq']))
    pending=many(c,"SELECT 1 FROM rotation_campaign_steps WHERE campaign=? AND state!='done'",(camp_id,))
    if not pending:
        c.execute("UPDATE rotation_campaigns SET state='completed' WHERE id=?",(camp_id,))
    elif now>camp['deadline']:
        return _mark_invalid(c,camp_id,'deadline_exceeded')
    return started

def tick(c,p):
    now=p['now'];clock=one(c,'SELECT now FROM rotation_clock WHERE singleton=1')['now']
    if not isinstance(now,int) or now<clock:return {'status':'rejected','reason':'worker_clock_retroactive'}
    c.execute('UPDATE rotation_clock SET now=? WHERE singleton=1',(now,))
    finished=[];started=[];invalid=[]
    # 1. Real completions first: the original wrap decides commit or failure, never the scheduler.
    for job in many(c,"SELECT * FROM rotation_tasks WHERE state='running' AND ends<=? ORDER BY id",(now,)):
        result=envelope.wrap(c,{'event_id':'worker-finish-'+job['id'],'tenant':job['tenant'],'volume':job['volume'],'generation':job['target'],'proof':job['proof'],'wrapped':job['new_wrapped'],'expected_previous_generation':job['expected_source']})
        state='committed' if result['status']=='usable' else 'failed'
        c.execute('UPDATE rotation_tasks SET state=?,source_payload=NULL,handle_live=0,result=? WHERE id=?',(state,json.dumps(result),job['id']))
        if job['campaign_id']:
            step=one(c,'SELECT seq FROM rotation_campaign_steps WHERE campaign=? AND task=?',(job['campaign_id'],job['id']))
            if step:
                c.execute('UPDATE rotation_campaign_steps SET state=? WHERE campaign=? AND seq=?',
                          ('done' if state=='committed' else 'failed',job['campaign_id'],step['seq']))
        finished.append({'task':job['id'],'state':state,'result':result})
    # 2. Selected campaigns drive their own ordered steps (close -> activate -> start).
    for camp in many(c,"SELECT * FROM rotation_campaigns WHERE state='active' ORDER BY id"):
        outcome=_run_campaign(c,camp,now)
        if isinstance(outcome,list):started.extend(outcome)
        else:invalid.append(outcome)
    # 3. FIFO dispatch is preserved exactly for tasks that no campaign owns.
    for ch in many(c,'SELECT * FROM rotation_channels ORDER BY id'):
        if one(c,"SELECT 1 FROM rotation_tasks WHERE state='running' AND channel=?",(ch['id'],)):continue
        for job in many(c,"SELECT * FROM rotation_tasks WHERE state='queued' AND campaign_id IS NULL ORDER BY seq"):
            if not _may_start(c,job,ch,now):continue
            source=one(c,'SELECT * FROM envelopes WHERE volume=?',(job['volume'],))
            c.execute("UPDATE rotation_tasks SET state='running',channel=?,started=?,ends=?,source_generation=?,source_payload=?,handle_live=1 WHERE id=?",(ch['id'],now,now+job['cost'],source['generation'],source['proof'],job['id']))
            started.append({'task':job['id'],'channel':ch['id'],'ends':now+job['cost']});break
    return {'status':'ticked','now':now,'finished':finished,'started':started,'invalid_campaigns':invalid}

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

def inspect_campaign(c,p):
    camp=one(c,'SELECT * FROM rotation_campaigns WHERE id=?',(str(p['id']),))
    if not camp:return {'status':'rejected','reason':'unknown_campaign'}
    tenants=many(c,'SELECT * FROM rotation_campaign_tenants WHERE campaign=? ORDER BY tenant',(camp['id'],))
    steps=many(c,'SELECT seq,kind,tenant,volume,target,task,channel,planned_start,planned_ends,at,state FROM rotation_campaign_steps WHERE campaign=? ORDER BY seq',(camp['id'],))
    started=many(c,'SELECT id,state,started,ends,channel,handle_live FROM rotation_tasks WHERE campaign_id=? ORDER BY seq',(camp['id'],))
    return {'status':camp['state'],'campaign':camp['id'],'selected_option':camp['selected_option'],
            'invalid_reason':camp['invalid_reason'],'deadline':camp['deadline'],
            'tenants':tenants,'steps':steps,'tasks':started,
            'started_count':sum(1 for t in started if t['started'] is not None),
            'live_handles':sum(1 for t in started if t['handle_live'])}

HANDLERS={'rotation-channel':channel,'rotation-enqueue':enqueue,'rotation-tick':tick,'rotation-inspect':inspect,'rotation-read-handle':read_handle,
          'rotation-campaign-plan':plan_campaign,'rotation-campaign-select':select_campaign,'rotation-campaign-inspect':inspect_campaign}
