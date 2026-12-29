"""Root-only local replication primitives; scheduling and repeats are separate modules."""
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import time
from zrm import capture, collect, dataset_name

PAYLOAD=Path(__file__).resolve().parent/'engine_payload'
STATE=Path('/var/lib/pve-zfs-replication-manager')
OWNER='org.bumavory:zrm-owner'
MAX_KEEP=1000000

def external_replication_present(report):
    # Proxmox ships pvesr even when no native replication is configured.
    return bool(report.get('external_jobs')) or any(
        entry.get('engine') != 'pvesr' for entry in report.get('engines', [])
    )

def encoded(obj):return (json.dumps(obj,ensure_ascii=False,sort_keys=True)+'\n').encode()
def safe_file(path):
    for p in (path,*path.parents):
        if p.is_symlink():raise ValueError('Symlink abgewiesen: '+str(p))
    if path.exists() and not path.is_file():raise ValueError('Keine reguläre Datei: '+str(path))

def save(path,obj):
    safe_file(path);path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
    tmp=path.with_name('.'+path.name+'.'+secrets.token_hex(6))
    fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb') as f:f.write(encoded(obj));f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)

def read_json(path):
    safe_file(path)
    with path.open('rb') as f:raw=f.read(262145)
    if len(raw)>262144:raise ValueError('Statusdatei zu groß')
    return json.loads(raw)

@contextlib.contextmanager
def locked(state=STATE):
    safe_file(state/'management.lock');state.mkdir(mode=0o700,parents=True,exist_ok=True)
    state.chmod(0o700)
    with (state/'management.lock').open('a') as f:
        os.chmod(state/'management.lock',0o600)
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

def onboarding_seen(state=STATE):
    with locked(state):
        path=state/'onboarding.json'
        data=read_json(path) if path.exists() else {'pending':False}
        first=data.get('pending') is True
        if first:save(path,{'pending':False,'seen_at':int(time.time())})
        return {'show_setup':first}

def engine_status(state=STATE):
    manifest=read_json(PAYLOAD/'manifest.json')
    path=state/'engine'/manifest['commit']/'bashclub-zsync'
    safe_file(path)
    ready=path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest()==manifest['files']['bashclub-zsync']
    return {'ready':ready,'channel':'development','commit':manifest['commit'],'source':manifest['source'],
            'capabilities':{'local_initial':True,'incremental':'GUID_VALIDATED_EXISTING_JOB','resume':'UNSUPPORTED','schedules':'MANAGER_SYSTEMD'}}

def managed_status(state=STATE):
    engine=engine_status(state);jobs=[]
    folder=state/'managed'
    if folder.is_dir():
        for path in sorted(folder.glob('*.json'))[:100]:
            row=read_json(path)
            # Never export saved guest configuration, private paths or confirmation tokens.
            jobs.append({k:row.get(k) for k in ('id','guest','target','phase','error','started','ended','verified','snapshot','snapshot_guid','source_dataset_guid','target_dataset_guid','last_success','last_attempt','run_count','hold_warning')})
    onboard=state/'onboarding.json'
    return {'engine':engine,'jobs':jobs,'onboarding':read_json(onboard) if onboard.exists() else {'pending':False}}

class Manager:
    def __init__(self,state=STATE,reader=capture,inventory=collect,runner=None,guest_root=Path('/etc/pve')):
        self.state=state;self.reader=reader;self.inventory=inventory;self.runner=runner;self.guest_root=guest_root
    def command(self,args):
        if self.runner:return self.runner(args)
        from suite_window import mutation
        mutation(args)
        return subprocess.run(args,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},check=True,capture_output=True,text=True,timeout=30)
    def property(self,name,prop):
        dataset_name(name)
        try:return self.reader(['/usr/sbin/zfs','get','-H','-o','value',prop,name]).strip()
        except (OSError,ValueError,subprocess.SubprocessError) as exc:raise ValueError('ZFS-Abfrage fehlgeschlagen: '+name+' / '+prop) from exc
    def audit(self,operation,actor,entity):
        path=self.state/'audit.jsonl';safe_file(path)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'ab') as f:f.write(encoded({'time':int(time.time()),'actor':actor,'operation':operation,'entity':entity}));f.flush();os.fsync(f.fileno())
    def new_plan(self,kind,actor,data):
        token=secrets.token_hex(16)
        save(self.state/'plans'/(token+'.json'),{'kind':kind,'actor':actor,'created':int(time.time()),'data':data})
        return {'plan':token,'expires_in':300,'kind':kind,'preview':data}
    def consume(self,token,kind,actor):
        if not isinstance(token,str) or not re.fullmatch('[a-f0-9]{32}',token):raise ValueError('Ungültiger Plan')
        path=self.state/'plans'/(token+'.json');plan=read_json(path)
        if plan['kind']!=kind or plan['actor']!=actor or not 0<=time.time()-plan['created']<=300:raise ValueError('Plan abgelaufen oder falscher Eigentümer')
        # Consume before mutation: retries cannot start a duplicate task.
        os.rename(path,path.with_suffix('.consumed'))
        self.audit('consume-'+kind,actor,token)
        return plan['data']
    def install_plan(self,actor):
        status=engine_status(self.state)
        return self.new_plan('engine',actor,dict(status,notice='Isolierter, per SHA256 fixierter Entwicklungsquellstand; kein stabiles APT-Paket, keine Änderung vorhandener Engines.'))
    def install(self,token,actor):
        with locked(self.state):
            plan=self.consume(token,'engine',actor);manifest=read_json(PAYLOAD/'manifest.json')
            if plan['commit']!=manifest['commit']:raise ValueError('Engine-Quellstand hat sich geändert')
            for binary in ('/bin/bash','/usr/bin/flock','/usr/bin/awk','/usr/bin/which'):
                if not Path(binary).is_file():raise ValueError('Engine-Voraussetzung fehlt: '+binary)
            dest=self.state/'engine'/manifest['commit'];safe_file(dest/'bashclub-zsync')
            dest.mkdir(parents=True,mode=0o700,exist_ok=True)
            for name,expected in manifest['files'].items():
                raw=(PAYLOAD/name).read_bytes()
                if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Engine-Payload-Prüfsumme falsch')
                target=dest/name
                if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest()!=expected:raise ValueError('Installierte Engine wurde verändert')
                if not target.exists():
                    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700)
                    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            self.audit('engine-installed',actor,manifest['commit'])
            return {'installed':True,'commit':manifest['commit']}
    def validate_job(self,request,report=None):
        if not isinstance(request,dict) or set(request)!={'guest','pool','parent','quota_gib'}:raise ValueError('Ungültige Job-Felder')
        guestid=request['guest'];pool=request['pool'];parent=request['parent'];quota=request['quota_gib']
        if not isinstance(guestid,str) or not re.fullmatch(r'(?:lxc|qemu)/[1-9][0-9]{1,8}',guestid):raise ValueError('Ungültiger Gast')
        if not isinstance(parent,str) or not 1<=len(parent)<=120:raise ValueError('Ungültiger Parent-Pfad')
        dataset_name(pool);dataset_name(pool+'/'+parent)
        if '/' in pool:raise ValueError('Ungültiger Zielpfad')
        if type(quota) is not int or not 1<=quota<=1024:raise ValueError('Eine Gesamtquota von 1 bis 1024 GiB ist für diesen Test erforderlich')
        if not engine_status(self.state)['ready']:raise ValueError('Zuerst die ausgewiesene Engine installieren')
        report=report if report is not None else self.inventory()
        if external_replication_present(report):raise ValueError('Externe Engine erkannt: Übernahme/Konfliktprüfung erforderlich; keine Doppelsteuerung')
        guest=next((g for g in report['guests'] if g['id']==guestid),None)
        if not guest or not guest['eligible']:raise ValueError('Gast-Diskumfang nicht vollständig verfügbar')
        if guest['kind']!='lxc' or len(guest['disks'])!=1:raise ValueError('Erster Schreibtest unterstützt genau eine LXC-ZFS-Root-Disk; VM/Mehrdisk folgen separat')
        disk=guest['disks'][0];source=disk['dataset'];dataset_name(source)
        if disk['drive']!='rootfs':raise ValueError('Keine einzelne Root-Disk')
        if any(n.startswith(source+'/') for n in report['dataset_names']):raise ValueError('Quelle hat zusätzliche Child-Datasets; separater Scope erforderlich')
        target=pool+'/'+parent+'/lxc-'+str(guest['vmid']);dataset_name(target)
        names=set(report['dataset_names'])
        if target in names or any(n.startswith(target+'/') for n in names):raise ValueError('Ziel existiert bereits; vorhandene Replikate werden nicht überschrieben')
        source_pool=next((p for p in report['pools'] if p['name']==source.split('/')[0]),None)
        if not source_pool or source_pool['health']!='ONLINE':raise ValueError('Quellpool nicht ONLINE')
        if source.split('/')[0]==pool:raise ValueError('Dieser erste Test verlangt getrennte Quell- und Zielpools')
        target_pool=next((p for p in report['pools'] if p['name']==pool),None)
        root=next((p for p in report['pool_roots'] if p['name']==pool),None)
        if not target_pool or target_pool['health']!='ONLINE' or not root or root['available'] is None:raise ValueError('Zielpool/Kapazität nicht verfügbar')
        available=min(root['available'],target_pool['free']);quota_bytes=quota*1024**3
        if disk['used']>quota_bytes or quota_bytes>available:raise ValueError('Quota passt nicht zu Quellbelegung/Zielkapazität')
        native=self.guest_root/'replication.cfg'
        if native.is_file() and any(line.strip() and not line.lstrip().startswith('#') for line in native.read_text().splitlines()):
            raise ValueError('Native PVE-Replikationskonfiguration vorhanden; separate Konfliktprüfung erforderlich')
        if self.property(source,'bashclub:zsync')!='-':raise ValueError('Quelle wird bereits über das Bashclub-Standardtag ausgewählt')
        if self.property(source,'encryption')!='off':raise ValueError('Verschlüsselte Quelle benötigt separaten geprüften Ablauf')
        # Fail closed if source metadata now identifies this as another replica.
        if self.property(source,'bashclub:zsync-target')!='-':raise ValueError('Quelle ist bereits ein Replikationsziel')
        for other in managed_status(self.state)['jobs']:
            if other['guest']==guestid and other['phase'] is not None:raise ValueError('Gast hat bereits einen verwalteten Testauftrag')
        prefix=pool
        for part in parent.split('/'):
            prefix+='/'+part
            if prefix in names and self.property(prefix,OWNER)!='manager':raise ValueError('Vorhandenes fremdes Parent-Dataset wird nicht übernommen')
        config_path=self.guest_root/'lxc'/(str(guest['vmid'])+'.conf')
        from inventory import bounded_text
        raw=bounded_text(config_path)
        return {'request':request,'guest':guestid,'vmid':guest['vmid'],'source':source,'source_guid':disk['guid'],
                'fingerprint':guest['fingerprint'],'config_sha256':hashlib.sha256(raw.encode()).hexdigest(),
                'target':target,'target_pool_guid':root['guid'],'quota':quota_bytes,'used':disk['used'],
                'consistency':'crash-consistent; kein Samba-AD-/Anwendungskonsistenznachweis',
                'changes':['Eigener Replikations-Snapshot und eigenes Tag auf der Quelle','Neue isolierte Ziel-Datasets mit Quota und mountpoint=none',
                           'Bashclub verwendet receive -F nur im neuen, exklusiven Zielbereich; keine vorhandenen Replikate werden übernommen',
                           'Kein Timer, kein automatischer Zweitlauf, kein Snapshot-Retention-Löschen in diesem Test']}
    def job_plan(self,request,actor):
        if len(list((self.state/'managed').glob('*.json')))>=100:raise ValueError('Limit von 100 Testaufträgen erreicht')
        data=self.validate_job(request);data['id']='zrm-'+secrets.token_hex(6)
        return self.new_plan('job',actor,data)
    def run(self,token,actor):
        with locked(self.state):
            plan=self.consume(token,'job',actor)
            fresh=self.validate_job(plan['request'])
            for key in ('source_guid','fingerprint','config_sha256','target_pool_guid','target','quota'):
                if fresh[key]!=plan[key]:raise ValueError('Vorprüfung veraltet: '+key)
            jobid=plan['id'];label=jobid.replace('-','');tag='org.bumavory:'+jobid
            path=self.state/'managed'/(jobid+'.json')
            row=dict(id=jobid,guest=plan['guest'],target=plan['target'],phase='preparing',started=int(time.time()),verified=False,error=None)
            save(path,row)
            try:
                if self.property(plan['source'],'guid')!=plan['source_guid'] or self.property(plan['request']['pool'],'guid')!=plan['target_pool_guid']:
                    raise ValueError('ZFS-Identität unmittelbar vor Ausführung verändert')
                raw=(self.guest_root/'lxc'/(str(plan['vmid'])+'.conf')).read_text()
                save(self.state/'guest-configs'/(jobid+'.json'),{'guest':plan['guest'],'config':raw,'fingerprint':plan['fingerprint']})
                target=plan['target'];prefix=plan['request']['pool'];known=set(self.inventory()['dataset_names'])
                for part in (plan['request']['parent']+'/lxc-'+str(plan['vmid'])).split('/'):
                    prefix+='/'+part
                    if prefix in known:
                        if self.property(prefix,OWNER)!='manager':raise ValueError('Parent-Besitz hat sich geändert')
                        continue
                    owner=jobid if prefix==target else 'manager'
                    opts=['-o','mountpoint=none','-o','canmount=off','-o','com.sun:auto-snapshot=false','-o',OWNER+'='+owner]
                    if prefix==target:opts+=['-o','quota='+str(plan['quota'])]
                    self.command(['/usr/sbin/zfs','create',*opts,prefix])
                # No default tag is touched. A unique per-job property selects exactly the source.
                if self.property(plan['source'],tag)!='-':raise ValueError('Job-Tag existiert unerwartet')
                self.command(['/usr/sbin/zfs','set',tag+'=all',plan['source']])
                selected=self.reader(['/usr/sbin/zfs','get','-H','-o','name,value,source','-t','filesystem,volume',tag])
                selected_names=[]
                for line in selected.splitlines():
                    name,value,origin=line.split('\t')
                    if value in ('all','subvols'):selected_names.append(name)
                if selected_names!=[plan['source']]:raise ValueError('Engine-Auswahl enthält unerwartete Quellen')
                snap=label+'-'+datetime.now(timezone.utc).strftime('%Y-%m-%d-%H%M')
                self.command(['/usr/sbin/zfs','snapshot',plan['source']+'@'+snap])
                row.update(snapshot=snap,phase='replicating');save(path,row)
                config=self.state/'engine-configs'/(jobid+'.conf');safe_file(config);config.parent.mkdir(mode=0o700,exist_ok=True)
                text='\n'.join(['source=local','target='+target,'tag='+tag,'snapshot_filter="'+label+'='+str(MAX_KEEP)+'"',
                    'zfs_auto_snapshot_keep=0','zfs_auto_snapshot_engine=internal','zfs_auto_snapshot_label_match=strict',
                    'monitor_engine=internal','checkzfs_disabled=1','checkzfs_prefix='+jobid,'trigger=external',
                    'source_bookmark=0','source_hold=1','transfer_resume=0','broken_rename=0','key_change=block',''])
                fd=os.open(config,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'w') as f:f.write(text)
                engine=engine_status(self.state)
                if not engine['ready']:raise ValueError('Engine-Prüfsumme hat sich geändert')
                engine_path=self.state/'engine'/engine['commit']/'bashclub-zsync'
                logfile=self.state/'logs'/(jobid+'.log');safe_file(logfile);logfile.parent.mkdir(mode=0o700,exist_ok=True)
                print('Bashclub-Transfer startet: '+plan['source']+' → '+target+'/'+plan['source'],flush=True)
                self.execute_engine(engine_path,config,logfile)
                # Verify the exact new source snapshot GUID on the exact intended target.
                source_guid=self.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',plan['source']+'@'+snap]).strip()
                target_guid=self.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',target+'/'+plan['source']+'@'+snap]).strip()
                if not source_guid.isdigit() or source_guid!=target_guid:raise ValueError('Snapshot-GUID am Ziel nicht bestätigt')
                if self.property(target+'/'+plan['source'],'receive_resume_token')!='-':raise ValueError('Transfer unvollständig: Resume-Token vorhanden')
                if self.property(target,OWNER)!=jobid:raise ValueError('Ziel-Besitz nach Transfer verändert')
                if self.property(plan['source'],'guid')!=plan['source_guid']:raise ValueError('Quellidentität nach Transfer verändert')
                target_dataset_guid=self.property(target+'/'+plan['source'],'guid')
                if not target_dataset_guid.isdigit():raise ValueError('Ziel-Dataset-GUID nicht verfügbar')
                row.update(phase='verified',verified=True,ended=int(time.time()),snapshot_guid=target_guid,source_dataset_guid=plan['source_guid'],target_dataset_guid=target_dataset_guid);save(path,row)
                from operations import initial_definition
                save(self.state/'definitions'/(jobid+'.json'),initial_definition(plan,row))
                save(self.state/'runs'/jobid/'000-initial.json',{'id':jobid,'run':'initial','result':'verified','config_sha256':plan['config_sha256'],**{key:row[key] for key in ('started','ended','snapshot','snapshot_guid','source_dataset_guid','target_dataset_guid')}})
                self.audit('initial-transfer-verified',actor,jobid)
                print('PASS: Neuer Snapshot am Ziel per GUID bestätigt. Kein Gast-Restore getestet.',flush=True)
                return row
            except Exception as exc:
                row.update(phase='failed',error=str(exc)[:300],ended=int(time.time()));save(path,row)
                self.audit('initial-transfer-failed',actor,jobid)
                # Preserve all created datasets, snapshots and partial transfer evidence.
                raise
    def execute_engine(self,engine,config,logfile):
        fd=os.open(logfile,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        def interrupted(_sig,_frame):raise RuntimeError('Transfer abgebrochen; Teilbestand bleibt erhalten')
        old=signal.signal(signal.SIGTERM,interrupted)
        proc=None
        try:
            with os.fdopen(fd,'wb') as log:
                proc=subprocess.Popen(['/bin/bash',str(engine),'-c',str(config)],stdout=log,stderr=subprocess.STDOUT,
                    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','ZSYNC_HOOKS_DIR':str(self.state/'disabled-hooks')},start_new_session=True)
                try:code=proc.wait(timeout=1800)
                except subprocess.TimeoutExpired:raise ValueError('Engine-Zeitlimit überschritten; Teilbestand bleibt erhalten')
                with logfile.open('rb') as output:
                    output.seek(max(0,logfile.stat().st_size-6000))
                    tail=output.read(6000).decode('utf-8',errors='replace')
                    print(tail,flush=True)
                if code:raise ValueError('Engine-Lauf fehlgeschlagen (Exitcode '+str(code)+'); Details im lokalen geschützten Transferlog')
        finally:
            if proc is not None and proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL);proc.wait()
            signal.signal(signal.SIGTERM,old)

def dispatch(op,data,actor,state=STATE):
    if op=='onboarding-seen':
        if actor!='root@pam':raise ValueError('Einrichtung erfordert root@pam ohne API-Token')
        return onboarding_seen(state)
    if op=='job-details':
        if actor!='root@pam':raise ValueError('Protokolldetails erfordern root@pam')
        from monitoring import job_details
        return job_details(state,data)
    if actor!='root@pam':raise ValueError('Verwaltung erfordert root@pam ohne API-Token')
    if op in ('ack-alarm','alarm-rule'):
        from alarms import AlarmStore
        return (AlarmStore(state).acknowledge if op=='ack-alarm' else AlarmStore(state).configure)(data,actor)
    if state==STATE:raise ValueError('Produktionshost für Schreibfunktionen gesperrt')
    if op in ('plan-guest-set-schedule', 'run-guest-set-schedule'):
        from guest_sets import GuestSets
        from guest_set_schedule import apply, plan
        sets = GuestSets(state)
        if op == 'plan-guest-set-schedule':
            with locked(state):
                return plan(sets, data, actor)
        if data.get('confirm') is not True:
            raise ValueError('Ausdrückliche Bestätigung fehlt')
        return apply(sets, data.get('plan'), actor)
    if op in ('guest-set-catalog', 'plan-guest-set', 'run-guest-set',
              'plan-guest-set-restore', 'run-guest-set-restore',
              'plan-guest-set-retire', 'run-guest-set-retire', 'pin-guest-set'):
        from guest_sets import GuestSets
        sets = GuestSets(state)
        if op == 'guest-set-catalog':
            from guest_set_schedule import policy
            return {'schedule': policy(sets, data.get('guest')), 'points': sets.catalog(data.get('guest')), 'restores': sets.restores(data.get('guest'))}
        previews = {'plan-guest-set': sets.plan, 'plan-guest-set-restore': sets.restore_plan,
                    'plan-guest-set-retire': sets.retention_plan}
        if op in previews:
            with locked(state):
                return previews[op](data, actor)
        if data.get('confirm') is not True:
            raise ValueError('Ausdrückliche Bestätigung fehlt')
        if op == 'pin-guest-set':
            return sets.pin(data, actor)
        apply = {'run-guest-set': sets.apply, 'run-guest-set-restore': sets.restore_apply,
                 'run-guest-set-retire': sets.retire}
        return apply[op](data.get('plan'), actor)
    if op in ('checkpoint-catalog','pin-checkpoint','plan-retention','apply-retention'):
        from operations import Service
        from retention import Retention
        keeper=Retention(Service(state))
        if op=='checkpoint-catalog':return keeper.catalog(data)
        if op=='pin-checkpoint':return keeper.pin(data,actor)
        if op=='plan-retention':
            with locked(state):return keeper.plan(data,actor)
        if data.get('confirm') is not True:raise ValueError('Ausdrückliche Bestätigung fehlt')
        return keeper.apply(data.get('plan'),actor)
    if op in ('restore-catalog','plan-restore','run-restore'):
        from restore import Restore
        manager=Restore(state)
        if op=='restore-catalog':return manager.catalog(data)
        if op=='plan-restore':
            with locked(state):return manager.plan(data,actor)
        if data.get('confirm') is not True:raise ValueError('Ausdrückliche Bestätigung fehlt')
        return manager.apply(data.get('plan'),actor)
    from operations import Service
    manager=Service(state)
    if op=='plan-engine':
        with locked(state):return manager.install_plan(actor)
    if op=='plan-job':
        with locked(state):return manager.job_plan(data,actor)
    if op=='plan-repeat':
        with locked(state):return manager.repeat_plan(data,actor)
    if op=='plan-schedule':
        from scheduler import Scheduler,control_lock
        with control_lock(state):return Scheduler(manager).plan(data,actor)
    if op=='start-scheduled':
        if not isinstance(data,dict) or set(data)!={'job'}:raise ValueError('Ungültiger Timer-Aufruf')
        return manager.scheduled(data['job'],actor)
    if data.get('confirm') is not True:raise ValueError('Ausdrückliche Bestätigung fehlt')
    if op=='install-engine':return manager.install(data.get('plan'),actor)
    if op=='run-job':return manager.run(data.get('plan'),actor)
    if op=='repeat-job':return manager.repeat(data.get('plan'),actor)
    if op=='apply-schedule':
        from scheduler import Scheduler
        return Scheduler(manager).apply(data.get('plan'),actor)
    raise ValueError('Unbekannte Operation')
