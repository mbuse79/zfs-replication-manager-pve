"""Own systemd timers only. Policy separate from run state; pause never kills a run."""
import contextlib
import subprocess
import fcntl
import hashlib
import os
from pathlib import Path
from management import safe_file,read_json,save,encoded
from operations import job_id,encoded_definition

DISPATCH_WINDOW = 120
DISPATCH_INTERVAL = 10

CALENDARS={15:'*-*-* *:00/15:00 UTC',30:'*-*-* *:00/30:00 UTC',60:'hourly UTC',
           180:'*-*-* 00/3:00:00 UTC',360:'*-*-* 00/6:00:00 UTC',720:'*-*-* 00/12:00:00 UTC',1440:'daily UTC'}

def read_policy(state,jid):
    path=state/'schedules'/(job_id(jid)+'.json')
    return read_json(path) if path.exists() else {'enabled':False,'interval_minutes':None,'reason':'not_configured'}

@contextlib.contextmanager
def control_lock(state):
    path=state/'schedule-control.lock';safe_file(path);state.mkdir(mode=0o700,exist_ok=True,parents=True)
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'r+') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);yield

def units(jid,interval):
    job_id(jid)
    if interval not in CALENDARS:raise ValueError('Nicht unterstütztes Intervall')
    service=f'''[Unit]
Description=ZFS RM scheduled replication {jid}
After=pve-cluster.service pvedaemon.service zfs.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/lib/pve-zfs-replication-manager/scheduled_entry.py {jid} --bounded
TimeoutStartSec=infinity
UMask=0077
'''
    timer=f'''[Unit]
Description=ZFS RM schedule {jid}

[Timer]
OnCalendar={CALENDARS[interval]}
Persistent=false
AccuracySec=1s
Unit=pve-zrm-{jid}.service

[Install]
WantedBy=timers.target
'''
    return {'service':service.encode(),'timer':timer.encode()}

class Scheduler:
    def __init__(self,manager,unit_root=Path('/etc/systemd/system')):
        self.manager=manager;self.state=manager.state;self.unit_root=unit_root
    def path(self,jid,kind):return self.unit_root/('pve-zrm-'+job_id(jid)+'.'+kind)
    def assert_owned(self,jid,old):
        for kind in ('service','timer'):
            p=self.path(jid,kind);safe_file(p)
            if p.exists():
                expected=old.get('unit_sha256',{}).get(kind)
                if not expected or hashlib.sha256(p.read_bytes()).hexdigest()!=expected:raise ValueError('Geänderte oder fremde systemd-Unit: '+p.name)
            elif old.get('enabled'):raise ValueError('Aktive Timer-Registrierung unvollständig; zuerst Zustand prüfen')
    def plan(self,request,actor):
        if not isinstance(request,dict) or set(request)!={'job','action','interval_minutes'}:raise ValueError('Ungültige Zeitplananfrage')
        jid=job_id(request['job']);action=request['action'];interval=request['interval_minutes']
        if action not in ('set','pause','resume'):raise ValueError('Ungültige Zeitplanaktion')
        old=read_policy(self.state,jid);self.assert_owned(jid,old)
        definition,row=self.manager.definition(jid)
        if action=='pause':
            if old.get('interval_minutes') not in CALENDARS:raise ValueError('Kein Zeitplan eingerichtet')
            interval=old['interval_minutes']
        else:
            if action=='resume':interval=old.get('interval_minutes')
            if type(interval) is not int or interval not in CALENDARS:raise ValueError('Intervall wählen: 15/30/60/180/360/720/1440 Minuten')
            fresh=self.manager.validate_existing(jid,scheduled=True)
            if not row.get('verified') or row.get('phase')!='verified':raise ValueError('Vor Zeitplanfreigabe einen manuellen Lauf erfolgreich bestätigen')
            definition=fresh['definition']
        return self.manager.new_plan('schedule',actor,{'job':jid,'action':action,'interval_minutes':interval,
            'definition':definition,'old_policy_sha256':hashlib.sha256(encoded(old)).hexdigest(),
            'dispatch':'bounded-no-catchup'})
    def apply(self,token,actor):
        with control_lock(self.state):
            plan=self.manager.consume(token,'schedule',actor);jid=plan['job'];old=read_policy(self.state,jid)
            if hashlib.sha256(encoded(old)).hexdigest()!=plan['old_policy_sha256']:raise ValueError('Zeitplanvorschau veraltet')
            self.assert_owned(jid,old)
            if plan['action']=='pause':return self.pause(jid,'manual',actor,already_locked=True)
            fresh=self.manager.validate_existing(jid,scheduled=True)
            if fresh['definition']!=plan['definition']:raise ValueError('Auftragsdefinition nach Zeitplanvorschau verändert')
            texts=units(jid,plan['interval_minutes']);self.unit_root.mkdir(parents=True,exist_ok=True)
            policy={'enabled':False,'interval_minutes':plan['interval_minutes'],'reason':'activation_pending','dispatch':'bounded-no-catchup',
                'definition_sha256':hashlib.sha256(encoded_definition(fresh['definition'])).hexdigest(),
                'unit_sha256':{k:hashlib.sha256(v).hexdigest() for k,v in texts.items()},'authorized_by':actor}
            try:
                for kind,raw in texts.items():
                    p=self.path(jid,kind);safe_file(p)
                    tmp=p.with_name('.'+p.name+'.tmp')
                    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
                    try:
                        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
                        os.replace(tmp,p)
                    finally:tmp.unlink(missing_ok=True)
                save(self.state/'definitions'/(jid+'.json'),fresh['definition'])
                save(self.state/'schedules'/(jid+'.json'),policy)
                self.manager.command(['/usr/bin/systemctl','daemon-reload'])
                self.manager.command(['/usr/bin/systemctl','enable','--now','pve-zrm-'+jid+'.timer'])
                self.manager.command(['/usr/bin/systemctl','is-active','--quiet','pve-zrm-'+jid+'.timer'])
                policy.update(enabled=True,reason='active');save(self.state/'schedules'/(jid+'.json'),policy)
                self.manager.audit('schedule-'+plan['action'],actor,jid)
                return {'job':jid,'enabled':True,'interval_minutes':plan['interval_minutes']}
            except Exception:
                policy.update(enabled=False,reason='activation_failed');save(self.state/'schedules'/(jid+'.json'),policy)
                # Fail closed even if enable partially succeeded; the API refuses disabled policies.
                try:self.manager.command(['/usr/bin/systemctl','disable','--now','pve-zrm-'+jid+'.timer'])
                except Exception:pass
                raise
    def pause(self,jid,reason,actor,already_locked=False):
        if not already_locked:
            with control_lock(self.state):return self.pause(jid,reason,actor,True)
        policy=read_policy(self.state,jid);old=dict(policy)
        policy.update(enabled=False,reason=reason);save(self.state/'schedules'/(jid+'.json'),policy)
        self.assert_owned(jid,old)
        if policy.get('interval_minutes') in CALENDARS:
            self.manager.command(['/usr/bin/systemctl','disable','--now','pve-zrm-'+jid+'.timer'])
        self.manager.audit('schedule-paused:'+reason,actor,jid)
        return {'job':jid,'enabled':False,'running_transfer':'not_stopped'}
    def uninstall(self):
        with control_lock(self.state):
            for path in sorted((self.state/'schedules').glob('*.json')):
                jid=job_id(path.stem);policy=read_policy(self.state,jid);self.assert_owned(jid,policy)
                # Installed state can outlive both unit files across remove/install.
                if (policy.get('enabled') is False and policy.get('reason')=='plugin_removed'
                        and not any(self.path(jid,k).exists() for k in ('timer','service'))):
                    for kind in ('timer','service'):
                        name=self.path(jid,kind).name
                        probe=subprocess.run(['/usr/bin/systemctl','show',name,'-p','LoadState','-p','ActiveState'],
                                             capture_output=True,text=True,timeout=10)
                        if (probe.returncode not in (0,4) or sorted(probe.stdout.splitlines())!=
                                ['ActiveState=inactive','LoadState=not-found']):
                            raise ValueError('Ungeklärte systemd-Unit: '+name)
                    continue
                self.pause(jid,'plugin_removed','root@pam',True)
                for kind in ('timer','service'):self.path(jid,kind).unlink(missing_ok=True)
            self.manager.command(['/usr/bin/systemctl','daemon-reload'])
