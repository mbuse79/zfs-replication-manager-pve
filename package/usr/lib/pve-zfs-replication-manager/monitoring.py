"""Pure normalization of managed evidence; never turns missing data into OK."""
import hashlib
import re
from pathlib import Path
import time
import subprocess
from management import read_json,safe_file
from operations import Service,job_id,encoded_definition
from scheduler import read_policy,CALENDARS


def timer_states(rows,runner):
    names=[]
    for row in rows:
        if row['schedule'].get('interval_minutes') in CALENDARS:
            jid=job_id(row['id']);names.extend(['pve-zrm-'+jid+'.timer','pve-zrm-'+jid+'.service'])
    if not names:return {}
    try:
        raw=runner(['/usr/bin/systemctl','show',*names,'--property=Id,LoadState,ActiveState,Result,NextElapseUSecRealtime','--no-pager'])
        states={}
        for block in raw.strip().split('\n\n'):
            values=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
            if values.get('Id') in names:states[values['Id']]=values
        return states
    except (OSError,ValueError,subprocess.SubprocessError):return {}

def normalize(state,report,datasets,snapshots,runner,now=None,unit_root=Path('/etc/systemd/system')):
    now=int(time.time()) if now is None else now;rows=report['management']['jobs'];service=Service(state)
    guests={g['id']:g for g in report.get('guests',[])};out=[]
    for row in rows:
        row=dict(row);row['schedule']=read_policy(state,row['id']);row['source']=None;row['health']='UNKNOWN';row['message']='Identität nicht verifiziert'
        last=row.get('last_success') or {k:row.get(k) for k in ('ended','snapshot','snapshot_guid')}
        row['checkpoint']=last.get('ended');row['last_snapshot_guid']=last.get('snapshot_guid')
        row['checkpoint_verified']=False
        if row['phase'] in ('preparing','replicating'):row['message']='Lauf aktiv; letzter bestätigter Checkpoint bleibt separat sichtbar'
        try:
            d,_=service.definition(row['id']);row['source']=d['source'];target=d['target']+'/'+d['source']
            row['snapshot_created']=next((s['creation'] for s in snapshots.get(target,[]) if s['guid']==last.get('snapshot_guid')),None)
            src=datasets.get(d['source']);dst=datasets.get(target);guest=guests.get(row['guest'])
            if not guest:row['message']='Quelle nicht verfügbar; Replikat wird erhalten'
            elif not src or not dst:row['message']='Quelle oder Ziel unvollständig/nicht lesbar'
            elif src['guid']!=d['source_guid'] or dst['guid']!=d['target_dataset_guid']:row['message']='Dataset-Identität verändert; keine VMID-basierte Übernahme'
            elif not last.get('snapshot_guid') or last['snapshot_guid'] not in {s['guid'] for s in snapshots.get(target,[])}:row['message']='Letzter bestätigter Zielcheckpoint nicht lesbar'
            else:
                row['checkpoint_verified']=True
                if dst['resume']:row['health']='WARNING';row['message']='Unterbrochener Transfer/Resume-Token; keine automatische Reparatur'
                elif row['phase'] in ('failed','blocked'):row['health']='CRITICAL';row['message']=row.get('error') or 'Letzter Lauf fehlgeschlagen'
                elif row['phase']=='verified':row['health']='OK';row['message']='Letzter Checkpoint per GUID am Ziel lesbar; kein Restore-Nachweis'
            if guest and guest['fingerprint']!=d['fingerprint'] and row['health'] in ('OK','WARNING'):
                row['health']='WARNING';row['message']='Gastkonfiguration verändert; manuelle Vorschau erforderlich'
            policy=row['schedule'];interval=policy.get('interval_minutes')
            if policy.get('reason') in ('error','activation_failed','task_dispatch_failed'):
                row['health']='CRITICAL';row['message']='Zeitplan nach Fehler pausiert: '+(row.get('error') or policy['reason'])
            elif interval and not policy.get('enabled') and row['health']=='OK':row['message']='Zeitplan pausiert; letzter bestätigter Checkpoint bleibt erhalten'
            elif policy.get('enabled') and row['checkpoint'] and now-row['checkpoint']>2*interval*60:
                row['health']='WARNING';row['message']='Bestätigter Checkpoint überschreitet zwei geplante Intervalle'
            if row['health']=='OK' and last.get('snapshot_guid') not in {s['guid'] for s in snapshots.get(d['source'],[])}:
                row['health']='WARNING';row['message']='Gemeinsame inkrementelle Basis fehlt; Zielcheckpoint bleibt erhalten'
            if any(p['health']!='ONLINE' for p in report.get('pools',[]) if p['name'] in (d['source'].split('/')[0],d['target'].split('/')[0])):
                row['health']='CRITICAL';row['message']='Quell- oder Zielpool nicht ONLINE'
            parent=datasets.get(d['target'])
            if parent and parent.get('quota'):
                percent=100*parent['used']/parent['quota']
                if percent>=90:row['health']='CRITICAL';row['message']='Zielquota zu mindestens 90 % belegt'
                elif percent>=80 and row['health']=='OK':row['health']='WARNING';row['message']='Zielquota zu mindestens 80 % belegt'
            if policy.get('enabled') and policy.get('definition_sha256')!=hashlib.sha256(encoded_definition(d)).hexdigest() and row['health']!='CRITICAL':
                row['health']='WARNING';row['message']='Zeitplan muss nach Konfigurationsänderung neu freigegeben werden'
            if row.get('hold_warning') and row['health']=='OK':row['health']='WARNING';row['message']='Eigener Replikations-Hold muss geprüft werden'
            skip=state/'skips'/(row['id']+'.json')
            if policy.get('enabled') and skip.exists() and read_json(skip).get('time',0)>(row.get('checkpoint') or 0) and row['health']!='CRITICAL':
                row['health']='WARNING';row['message']='Geplanter Termin wegen laufender anderer Replikation übersprungen'
            if not report['management']['engine']['ready'] and row['health']!='CRITICAL':
                row['health']='UNKNOWN';row['message']='Engine fehlt oder Prüfsumme nicht bestätigt'
            if max(row.get('checkpoint') or 0,row.get('snapshot_created') or 0)>now+300 and row['health']!='CRITICAL':
                row['health']='UNKNOWN';row['message']='Zeitstand liegt in der Zukunft; Systemuhr prüfen'
            row['guest_label']=str(guest['vmid'])+' · '+guest['name'] if guest else row['guest']
        except (OSError,ValueError,KeyError,TypeError):row['health']='UNKNOWN';row['message']='Gespeicherte Auftragsnachweise unvollständig; keine automatische Zuordnung'
        try:
            from retention import status as retention_status
            row['retention']=retention_status(state,row['id'])
        except (OSError,ValueError,KeyError,TypeError):row['retention']={'enabled':False,'error':'Aufbewahrungsnachweise nicht lesbar'}
        out.append(row)
    states=timer_states(out,runner)
    for row in out:
        p=row['schedule'];jid=row['id'];timer=states.get('pve-zrm-'+jid+'.timer',{});svc=states.get('pve-zrm-'+jid+'.service',{})
        next_due=timer.get('NextElapseUSecRealtime')
        row['next_due_display']=next_due if (p.get('enabled') and timer.get('ActiveState')=='active'
                                            and next_due not in (None,'','n/a')) else None
        try:
            progress=schedule_progress(state,jid)
            if progress and progress['state'] in ('waiting','running') and svc.get('ActiveState') not in ('activating','active'):
                progress=dict(progress,state='unknown',next_check=None)
            row['schedule_progress']=progress
        except (OSError,ValueError,TypeError):
            row['schedule_progress']={'state':'unknown'}
        if p.get('enabled') and (row.get('schedule_progress') or {}).get('state')=='deferred' and row['health']=='OK':
            row['health']='WARNING';row['message']='Kollidierender Termin verschoben'
        if p.get('enabled'):
            intact=True
            for kind in ('timer','service'):
                path=unit_root/('pve-zrm-'+jid+'.'+kind)
                try:
                    safe_file(path)
                    if hashlib.sha256(path.read_bytes()).hexdigest()!=p.get('unit_sha256',{}).get(kind):intact=False
                except OSError:intact=False
            if (not intact or timer.get('LoadState')!='loaded' or timer.get('ActiveState')!='active') and row['health']!='CRITICAL':
                row['health']='UNKNOWN';row['message']='Aktiver Zeitplan ist in systemd nicht vollständig bestätigt'
            elif svc.get('Result') not in ('success',None,''):
                row['health']='CRITICAL';row['message']='Geplanter systemd-/PVE-Aufruf fehlgeschlagen'
    report['management']['jobs']=out
    return out

def schedule_progress(state,jid):
    path=state/'schedule-progress'/(job_id(jid)+'.json')
    return read_json(path) if path.exists() else None


def job_details(state,data):
    if not isinstance(data,dict) or set(data)!={'job'}:raise ValueError('Ungültige Detailanfrage')
    jid=job_id(data['job']);row=read_json(state/'managed'/(jid+'.json'))
    history=[]
    for path in sorted((state/'runs'/jid).glob('*.json'),reverse=True)[:50]:history.append(read_json(path))
    candidates=[]
    for path in (state/'logs').glob(jid+'*.log'):
        if re.fullmatch(re.escape(jid)+r'(?:-[0-9]{8}T[0-9]{6}-[a-f0-9]{6})?\.log',path.name):
            safe_file(path);candidates.append(path)
    text='';name=None
    if candidates:
        path=max(candidates,key=lambda p:p.stat().st_mtime_ns);name=path.name
        with path.open('rb') as f:f.seek(max(0,path.stat().st_size-16000));text=f.read(16000).decode('utf-8',errors='replace')
    from retention import status as retention_status,last_progress
    retention_history=[]
    for path in sorted((state/'retention-runs'/jid).glob('retention-*.json'),key=lambda p:p.stat().st_mtime_ns,reverse=True)[:10]:
        item=read_json(path);summary={key:item.get(key) for key in ('id','started','ended','result','error')}
        summary['deleted_snapshots']=len(item.get('deleted',[]));retention_history.append(summary)
    progress=last_progress(state,jid) or {}
    # No saved guest config, plan nonce, environment or credentials are exported.
    return {'job':jid,'phase':row['phase'],'last_success':row.get('last_success') or {k:row.get(k) for k in ('ended','snapshot','snapshot_guid')},
            'retention':retention_status(state,jid),'retention_history':retention_history,'retention_actions':progress.get('deleted',[])[-20:],'schedule':read_policy(state,jid),'history':history,'last_skip':read_json(state/'skips'/(jid+'.json')) if (state/'skips'/(jid+'.json')).exists() else None,'log_name':name,'log_tail':text,'hold_tag':row.get('run_hold_tag') if row.get('hold_warning') else None}
