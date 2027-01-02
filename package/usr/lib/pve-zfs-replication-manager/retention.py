"""Explicit, GUID-bound retention. Never destroys a dataset or releases foreign holds."""
from datetime import datetime,timezone
import hashlib
import fcntl
import re
import secrets
import signal
import time
from management import read_json,save,encoded,locked
from operations import job_id

IDENTITY=('id','source','source_guid','target','target_dataset_guid','target_pool_guid','quota')
BATCH=50

def policy(state,jid):
    p=state/'retention'/(job_id(jid)+'.json')
    data=read_json(p) if p.exists() else {'schema_version':1,'enabled':False,'keep_last':None,'reason':'not_configured'}
    if not isinstance(data,dict) or data.get('schema_version')!=1 or type(data.get('enabled'))!=bool:raise ValueError('Aufbewahrungsregel hat unbekanntes Format')
    keep=data.get('keep_last')
    if keep is not None and (type(keep)!=int or not 3<=keep<=999):raise ValueError('Ungültige gespeicherte Aufbewahrung')
    if data.get('last_result') is not None and not isinstance(data['last_result'],dict):raise ValueError('Ungültiger Aufbewahrungsnachweis')
    return data

def pins(state,jid):
    p=state/'checkpoint-pins'/(job_id(jid)+'.json')
    data=read_json(p) if p.exists() else {'schema_version':1,'points':{}}
    if not isinstance(data,dict) or data.get('schema_version')!=1 or not isinstance(data.get('points'),dict):raise ValueError('Schutzmarkierungen haben unbekanntes Format')
    return data

def digest(obj):return hashlib.sha256(encoded(obj)).hexdigest()
def identity(d):return {key:d[key] for key in IDENTITY}

class Retention:
    def __init__(self,manager):self.m=manager;self.state=manager.state
    def verified(self,jid,d):
        out={}
        for path in sorted((self.state/'runs'/jid).glob('*.json'),reverse=True)[:2000]:
            row=read_json(path)
            if row.get('result')!='verified' or row.get('source_dataset_guid')!=d['source_guid'] or row.get('target_dataset_guid')!=d['target_dataset_guid']:continue
            name=row.get('snapshot','');guid=row.get('snapshot_guid','')
            if not re.fullmatch(re.escape(jid.replace('-',''))+r'-[A-Za-z0-9-]+',name) or not isinstance(guid,str) or not guid.isdigit():continue
            out[(name,guid)]=True
        return out
    def target(self,jid):
        d,row=self.m.definition(job_id(jid));dst=d['target']+'/'+d['source']
        for name,prop,wanted in [(dst,'guid',d['target_dataset_guid']),(d['target'].split('/')[0],'guid',d['target_pool_guid']),(d['target'],'org.bumavory:zrm-owner',jid),(dst,'receive_resume_token','-')]:
            if self.m.property(name,prop)!=wanted:raise ValueError('Replikatidentität nicht bestätigt: '+prop)
        from zrm import parse_snapshots
        raw=self.m.reader(['/usr/sbin/zfs','list','-H','-p','-r','-t','snapshot','-s','createtxg','-o','name,guid,creation',dst])
        return d,row,dst,parse_snapshots(raw).get(dst,[])
    def refs_many(self,snapshots):
        """One bounded read for a page of exact names; reject missing/foreign facts."""
        names=list(snapshots)
        if not names:return {}
        if len(names)>100 or len(set(names))!=len(names) or any(
                n.count('@')!=1 or not n.split('@')[0] or not n.split('@')[1]
                or n.startswith('-') or any(c in n for c in ('\t','\n','\r','\x00'))
                or len(n)>1024 for n in names):
            raise ValueError('Ungültiger Snapshot-Prüfbereich')
        result={n:{} for n in names}
        raw=self.m.reader(['/usr/sbin/zfs','get','-Hp','-o','name,property,value','userrefs,clones',*names])
        for line in raw.splitlines():
            fields=line.split('\t')
            if len(fields)!=3:raise ValueError('Snapshot-Eigenschaften nicht eindeutig lesbar')
            name,prop,value=fields
            if name not in result or prop not in ('userrefs','clones') or prop in result[name]:
                raise ValueError('Snapshot-Eigenschaften außerhalb des Prüfbereichs')
            result[name][prop]=value
        output={}
        for name,facts in result.items():
            if set(facts)!= {'userrefs','clones'} or not facts['userrefs'].isascii() or not facts['userrefs'].isdigit() or not facts['clones']:
                raise ValueError('Snapshot-Holds/Klone nicht vollständig lesbar')
            output[name]=(int(facts['userrefs']),facts['clones'])
        return output
    def refs(self,snapshot):
        return self.refs_many([snapshot])[snapshot]
    def own_hold(self,snapshot,jid):
        raw=self.m.reader(['/usr/sbin/zfs','holds','-H',snapshot]);tag='zrm-pin-'+jid
        return any(len(c)>=2 and c[0]==snapshot and c[1]==tag for c in (line.split('\t') for line in raw.splitlines()))
    def catalog(self,request):
        if not isinstance(request,dict) or not {'job'}<=set(request)<= {'job','offset'}:raise ValueError('Ungültige Sicherungsstand-Abfrage')
        jid=job_id(request['job']);offset=request.get('offset',0)
        if type(offset)!=int or not 0<=offset<=200000:raise ValueError('Ungültige Seitennummer')
        d,row,dst,points=self.target(jid);known=self.verified(jid,d);marked=pins(self.state,jid)['points'];last=(row.get('last_success') or row).get('snapshot_guid')
        page=[];ordered=list(reversed(points))
        selection=ordered[offset:offset+100]
        reference_facts=self.refs_many([dst+'@'+point['name'] for point in selection])
        for point in selection:
            snapshot=dst+'@'+point['name'];count,_=reference_facts[snapshot]
            own=self.own_hold(snapshot,jid) if count else False
            page.append(dict(point,pinned=point['guid'] in marked or own,held=count,own_hold=own,verified=(point['name'],point['guid']) in known,base=point['guid']==last))
        return {'job':jid,'points':page,'offset':offset,'total':len(points),'policy':policy(self.state,jid),'replica':dst}
    def pin(self,request,actor):
        if not isinstance(request,dict) or set(request)!={'job','snapshot_guid','pinned','confirm'} or request['confirm'] is not True or type(request['pinned'])!=bool:raise ValueError('Schutzänderung ausdrücklich bestätigen')
        jid=job_id(request['job']);guid=request['snapshot_guid']
        if not isinstance(guid,str) or not re.fullmatch('[0-9]{1,20}',guid):raise ValueError('Ungültige Snapshot-GUID')
        with locked(self.state):
            d,_,dst,points=self.target(jid);known=self.verified(jid,d);point=next((p for p in points if p['guid']==guid and (p['name'],guid) in known),None)
            if point is None:raise ValueError('Bestätigter eigener Sicherungsstand nicht verfügbar')
            snap=dst+'@'+point['name'];tag='zrm-pin-'+jid;data=pins(self.state,jid)
            held=self.own_hold(snap,jid)
            if request['pinned']:
                if len(data['points'])>=1000 and guid not in data['points']:raise ValueError('1000 geschützte Stände erreicht')
                if not held:self.m.command(['/usr/sbin/zfs','hold',tag,snap])
                # If saving fails, the real hold remains; retention treats every hold as protected.
                data['points'][guid]={'snapshot':point['name'],'actor':actor,'time':int(time.time())}
            else:
                if held:self.m.command(['/usr/sbin/zfs','release',tag,snap])
                data['points'].pop(guid,None)
            save(self.state/'checkpoint-pins'/(jid+'.json'),data)
            self.m.audit('checkpoint-protected' if request['pinned'] else 'checkpoint-unprotected',actor,jid+':'+guid)
            return {'job':jid,'snapshot_guid':guid,'pinned':request['pinned']}
    def scan(self,jid,keep):
        progress=last_progress(self.state,jid)
        if progress and progress.get('result')=='running':raise ValueError('Unvollständiger Bereinigungslauf muss geprüft werden: '+progress['id'])
        fresh=self.m.validate_existing(jid,scheduled=True,retention=True)
        d=fresh['definition'];source,target=self.m.chain(d['source'],fresh['target']);known=self.verified(jid,d)
        marked=pins(self.state,jid);verified=[p for p in target if (p['name'],p['guid']) in known]
        kept=[p['guid'] for p in verified[-keep:]]
        if fresh['base_guid'] not in kept:kept.append(fresh['base_guid'])
        candidates=[];protected=[];eligible=0
        source_by_guid={p['guid']:p for p in source}
        older=[p for p in target if p['guid'] not in kept];inspected=0;started=time.monotonic()
        for point in older:
            if len(candidates)>=BATCH:break
            if time.monotonic()-started>30:raise ValueError('Aufbewahrungsvorschau überschreitet Prüfzeitbudget; keine Löschung')
            inspected+=1
            reason=None;src=source_by_guid.get(point['guid'])
            if (point['name'],point['guid']) not in known:reason='Kein bestätigter eigener Laufnachweis'
            elif point['guid'] in marked['points']:reason='Vom Betreiber geschützt'
            elif src and src['name']!=point['name']:reason='Quellsnapshot umbenannt; keine automatische Bereinigung'
            elif len(candidates)<BATCH:
                for name in ([d['source']+'@'+point['name']] if src else [])+[fresh['target']+'@'+point['name']]:
                    count,clones=self.refs(name)
                    if count or clones!='-':reason='ZFS-Hold oder Klon vorhanden';break
            if reason:
                if len(protected)<10:protected.append({'snapshot':point['name'],'guid':point['guid'],'reason':reason})
                continue
            eligible+=1
            if len(candidates)<BATCH:candidates.append({'snapshot':point['name'],'guid':point['guid'],'source_present':src is not None,'created':point['creation']})
        return {'job':jid,'keep_last':keep,'identity':identity(d),'source':d['source'],'target':fresh['target'],'base_guid':fresh['base_guid'],
            'kept_guids':kept,'candidates':candidates,'protected_examples':protected,'eligible_count':eligible,
            'remaining_unchecked':len(older)-inspected,'pins_sha256':digest(marked)}
    def plan(self,request,actor):
        if not isinstance(request,dict) or set(request)!={'job','mode','keep_last'}:raise ValueError('Ungültige Aufbewahrungsfelder')
        jid=job_id(request['job']);mode=request['mode'];keep=request['keep_last']
        if mode not in ('manual','automatic','disable') or type(keep)!=int or not 3<=keep<=999:raise ValueError('Mindestens 3, maximal 999 neueste Punkte behalten')
        if mode=='disable':
            d,_=self.m.definition(jid);data={'job':jid,'keep_last':keep,'identity':identity(d),'candidates':[]}
        else:data=self.scan(jid,keep)
        data.update(mode=mode,old_policy_sha256=digest(policy(self.state,jid)),
            notice='Nur bestätigte eigene Snapshot-GUIDs; neueste Punkte, aktuelle Basis, Holds/Klone und geschützte Stände bleiben erhalten. Keine Datasets, Gastkonfigurationen, Run-/Restore-Nachweise oder fremden Snapshots löschen. Maximal 50 Punkte pro Durchgang. Automatik erst nach einem weiteren erfolgreichen Transfer.')
        return self.m.new_plan('retention',actor,data)
    def guard(self,plan):
        d,_=self.m.definition(plan['job'])
        if identity(d)!=plan['identity']:raise ValueError('Auftragsidentität nach Retention-Vorschau verändert')
        for name,prop,wanted in [(plan['source'],'guid',d['source_guid']),(plan['target'],'guid',d['target_dataset_guid']),
                (d['target'].split('/')[0],'guid',d['target_pool_guid']),(d['target'],'org.bumavory:zrm-owner',d['id'])]:
            if self.m.property(name,prop)!=wanted:raise ValueError('Dataset-/Pool-Identität während Bereinigung verändert')
        src,dst=self.m.chain(plan['source'],plan['target'])
        if not dst or dst[-1]['guid']!=plan['base_guid'] or plan['base_guid'] not in {p['guid'] for p in src}:raise ValueError('Inkrementelle Basis während Bereinigung verändert')
        if not set(plan['kept_guids'])<={p['guid'] for p in dst}:raise ValueError('Zu behaltender Sicherungsstand fehlt; Bereinigung blockiert')
        if digest(pins(self.state,d['id']))!=plan['pins_sha256']:raise ValueError('Schutzmarkierungen nach Vorschau verändert')
        return src,dst
    def prune(self,plan,actor):
        from retention_contract import contract,verified_action
        receipt=contract(plan)
        jid=plan['job'];run='retention-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+secrets.token_hex(3)
        path=self.state/'retention-runs'/jid/(run+'.json')
        record={'schema_version':1,'id':run,'job':jid,'started':int(time.time()),'result':'running','deleted':[],'keep_last':plan['keep_last'],'mode':plan['mode'],'contract_sha256':receipt['contract_sha256']}
        self.progress(path,record)
        def interrupted(_sig,_frame):raise RuntimeError('Aufbewahrung abgebrochen; Fortschritt prüfen')
        previous_signal=signal.signal(signal.SIGTERM,interrupted)
        try:
            for point in plan['candidates']:
                src,dst=self.guard(plan)
                expected=(point['snapshot'],point['guid'])
                if expected not in {(p['name'],p['guid']) for p in dst}:raise ValueError('Geplanter Zielpunkt fehlt oder GUID geändert')
                present=expected in {(p['name'],p['guid']) for p in src}
                if present!=point['source_present']:raise ValueError('Quellpunkt nach Vorschau verändert')
                names=([plan['source']+'@'+point['snapshot']] if present else [])+[plan['target']+'@'+point['snapshot']]
                # Validate the whole pair before the first delete. New holds/clones block, never force.
                for snap in names:
                    count,clones=self.refs(snap)
                    guid=self.m.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',snap]).strip()
                    if count or clones!='-' or guid!=point['guid']:raise ValueError('GUID, Hold oder Klon nach Vorschau verändert')
                for snap in names:
                    verified_action(receipt,snap,point['guid'])
                    self.guard(plan)
                    if self.m.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',snap]).strip()!=point['guid']:raise ValueError('Snapshot unmittelbar vor Löschung verändert')
                    count,clones=self.refs(snap)
                    if count or clones!='-':raise ValueError('Neuer Hold/Klon blockiert Löschung')
                    record['current_action']={'snapshot':snap,'guid':point['guid']};self.progress(path,record)
                    self.m.command(['/usr/sbin/zfs','destroy','--',snap])
                    record['deleted'].append({'snapshot':snap,'guid':point['guid']});record.pop('current_action',None);self.progress(path,record)
                    self.m.audit('retention-snapshot-deleted',actor,snap+':'+point['guid'])
                    print('RETENTION: Snapshot entfernt: '+snap+' GUID '+point['guid'],flush=True)
            record.update(result='verified',ended=int(time.time()))
            self.progress(path,record);self.finish(jid,record)
            print('PASS: Aufbewahrung geprüft; neueste Basis und geschützte Stände erhalten.',flush=True)
            return record
        except Exception as exc:
            record.update(result='failed',error=str(exc)[:500],ended=int(time.time()));self.progress(path,record);self.finish(jid,record,disable=True)
            self.m.audit('retention-failed',actor,jid);raise
        finally:signal.signal(signal.SIGTERM,previous_signal)
    def progress(self,path,record):
        save(self.state/'retention-current'/(record['job']+'.json'),record)
        save(path,record)
    def finish(self,jid,result,disable=False):
        old=policy(self.state,jid);old['last_result']={key:result.get(key) for key in ('id','result','ended','error')};old['last_result']['deleted_snapshots']=len(result['deleted'])
        if disable:old.update(enabled=False,reason='error')
        save(self.state/'retention'/(jid+'.json'),old)
    def apply(self,token,actor):
        with locked(self.state):
            plan=self.m.consume(token,'retention',actor);jid=plan['job']
            if digest(policy(self.state,jid))!=plan['old_policy_sha256']:raise ValueError('Aufbewahrungsregel nach Vorschau verändert')
            if plan['mode']=='disable':
                old=policy(self.state,jid);old.update(enabled=False,reason='manual');save(self.state/'retention'/(jid+'.json'),old)
                self.m.audit('retention-disabled',actor,jid);return {'job':jid,'enabled':False}
            fresh=self.scan(jid,plan['keep_last'])
            for key in ('identity','base_guid','kept_guids','candidates','pins_sha256'):
                if fresh[key]!=plan[key]:raise ValueError('Aufbewahrungsvorschau veraltet: '+key)
            if plan['mode']=='automatic':
                new={'schema_version':1,'enabled':True,'keep_last':plan['keep_last'],'identity':plan['identity'],'reason':'authorized','authorized_by':actor}
                save(self.state/'retention'/(jid+'.json'),new);self.m.audit('retention-authorized',actor,jid)
                return {'job':jid,'enabled':True,'starts':'after_next_verified_transfer'}
            return self.prune(plan,actor)
    def after_verified(self,jid,actor):
        # Caller owns management.lock; this hook never changes transfer success evidence.
        old=policy(self.state,jid)
        if not old.get('enabled'):return None
        try:
            fresh=self.scan(jid,old['keep_last'])
            if old['identity']!=fresh['identity']:raise ValueError('Freigegebene Aufbewahrungsidentität verändert')
            fresh['mode']='automatic'
            return self.prune(fresh,actor)
        except Exception as exc:
            old=policy(self.state,jid);old.update(enabled=False,reason='error',last_result={'result':'failed','error':str(exc)[:500],'ended':int(time.time())})
            save(self.state/'retention'/(jid+'.json'),old)
            print('WARN: Aufbewahrung pausiert: '+str(exc)[:500]+'. Replikationscheckpoint bleibt bestätigt.',flush=True)
            return None


def last_progress(state,jid):
    current=state/'retention-current'/(job_id(jid)+'.json')
    if current.exists():return read_json(current)
    paths=sorted((state/'retention-runs'/job_id(jid)).glob('retention-*.json'),key=lambda p:(p.stat().st_mtime_ns,p.name),reverse=True)
    return read_json(paths[0]) if paths else None

def status(state,jid):
    result=policy(state,jid);progress=last_progress(state,jid)
    if progress:result['last_run']={k:progress.get(k) for k in ('id','result','started','ended','error','current_action')};result['last_run']['deleted_snapshots']=len(progress.get('deleted',[]))
    if progress and progress.get('result')=='running':
        lock=state/'management.lock'
        try:
            from management import safe_file
            safe_file(lock)
            with lock.open('r') as fd:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            result['incomplete']=True
        except BlockingIOError:pass
        except OSError:result['incomplete']=True
    return result


def pause_all(manager):
    for path in sorted((manager.state/'retention').glob('*.json')):
        jid=job_id(path.stem);data=policy(manager.state,jid)
        if data['enabled']:
            data.update(enabled=False,reason='plugin_removed');save(path,data)
            manager.audit('retention-disabled:plugin_removed','root@pam',jid)
    # Protected points and their real ZFS holds intentionally remain untouched.
