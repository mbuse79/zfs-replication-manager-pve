#!/usr/bin/env python3
"""ZFS RM test preview: inventory and separately authorized managed initial transfers."""
import sys
sys.dont_write_bytecode = True
import argparse
import socket
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import time
from vendor.zfsm_capacity import parse_pool_lines

from version_identity import identity
VERSION = identity()['version']
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C'}
LIMIT = 8 * 1024 * 1024
DATASET = re.compile(r'[A-Za-z][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_.:-]+)*\Z')
UNIT = re.compile(r'[A-Za-z0-9_.@:-]+\.service\Z')

SNAPSHOT_INVENTORY_COMMAND=['/usr/sbin/zfs','list','-H','-p','-t','snapshot','-o','name,guid,creation']
MAX_SNAPSHOT_ROWS=200_000
def inventory_timeout(argv):return 25 if argv==SNAPSHOT_INVENTORY_COMMAND else 5
def capture(argv, timeout=None):
    """Bound runtime and output while reading; never use a shell or user environment."""
    timeout=inventory_timeout(argv) if timeout is None else timeout
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV) as proc:
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        raw = bytearray()
        deadline = time.monotonic() + timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError('command timed out')
                events = sel.select(min(remaining, .2))
                if not events:
                    continue
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > LIMIT:
                    raise ValueError('inventory output limit exceeded')
            if proc.wait(timeout=max(.01, deadline-time.monotonic())):
                raise ValueError('command failed')
            return raw.decode('utf-8', errors='strict')
        finally:
            sel.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()

def uint(value):
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        raise ValueError('invalid unsigned integer')
    return int(value)

def dataset_name(value):
    if not isinstance(value, str) or len(value)>255 or not DATASET.fullmatch(value) or any(p in ('.','..') for p in value.split('/')):
        raise ValueError('invalid dataset name')
    return value

def parse_datasets(raw):
    out = {}
    for line in raw.splitlines():
        name, guid, used, avail, quota, reservation, token = line.split('\t')
        dataset_name(name)
        if name in out: raise ValueError('duplicate dataset')
        out[name] = dict(name=name, guid=str(uint(guid)), used=uint(used), available=None if avail=='-' else uint(avail),
                         quota=None if quota=='-' else uint(quota), reservation=None if reservation=='-' else uint(reservation), resume=token not in ('-', ''))
    return out

def parse_snapshots(raw):
    out = {}
    seen=set()
    for i,line in enumerate(raw.splitlines(),1):
        if i>MAX_SNAPSHOT_ROWS or len(line)>4096:raise ValueError('snapshot inventory row/line limit')
        name, guid, created = line.split('\t')
        if name in seen:raise ValueError('duplicate snapshot identity')
        seen.add(name)
        dataset, snap = name.split('@', 1)
        dataset_name(dataset)
        if not snap: raise ValueError('invalid snapshot')
        out.setdefault(dataset, []).append(dict(name=snap, guid=str(uint(guid)), creation=uint(created)))
    return out

def load_jobs(path):
    p = Path(path)
    if not p.exists(): return []
    if p.is_symlink() or p.stat().st_size > 262144: raise ValueError('invalid jobs file')
    config = json.loads(p.read_text())
    if set(config) != {'schema_version','jobs'} or config['schema_version'] != 1:
        raise ValueError('unsupported jobs schema')
    jobs = config['jobs']
    if not isinstance(jobs,list) or len(jobs)>100: raise ValueError('invalid jobs list')
    seen=set()
    for j in jobs:
        if set(j)-{'id','name','engine','service','max_age_seconds','disks'}: raise ValueError('unknown job field')
        if not re.fullmatch('[a-z0-9][a-z0-9-]{0,63}',j['id']) or j['id'] in seen: raise ValueError('invalid job id')
        seen.add(j['id'])
        if not isinstance(j['name'],str) or len(j['name'])>120: raise ValueError('invalid job name')
        if j['engine']!='bashclub-zsync': raise ValueError('unsupported engine')
        if not UNIT.fullmatch(j['service']) or j['service'].startswith('-'): raise ValueError('invalid service')
        if type(j['max_age_seconds']) is not int or not 60<=j['max_age_seconds']<=31536000: raise ValueError('invalid maximum age')
        if not isinstance(j['disks'],list) or not 1<=len(j['disks'])<=100: raise ValueError('invalid disks')
        targets=set()
        for d in j['disks']:
            if set(d)!={'guest','source','target','source_guid','target_guid'}: raise ValueError('invalid disk fields')
            if not isinstance(d['guest'],str) or len(d['guest'])>120: raise ValueError('invalid guest label')
            dataset_name(d['source']);dataset_name(d['target'])
            if d['source']==d['target'] or d['target'] in targets: raise ValueError('conflicting target')
            targets.add(d['target'])
            for k in ('source_guid','target_guid'):
                if d[k] is not None: uint(d[k])
    return jobs

def service_status(unit, runner=capture):
    raw=runner(['/usr/bin/systemctl','show',unit,'--property=LoadState,ActiveState,Result,ExecMainStatus','--no-pager'])
    values=dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
    # Never serialize arbitrary unit environment, ExecStart, or credentials.
    return {k:values.get(k) for k in ('LoadState','ActiveState','Result','ExecMainStatus')}


RANK={'OK':0,'UNKNOWN':1,'WARNING':2,'CRITICAL':3}
def evaluate(jobs, datasets, snapshots, pools, services, errors, now):
    events=[]; rows=[]; disks=[]
    pools=[dict(p,level='CRITICAL' if p['capacity_percent']>=90 else 'WARNING' if p['capacity_percent']>=80 else 'OK') for p in pools]
    def alert(kind, entity, severity, detail):
        events.append(dict(id=kind+':'+entity,kind=kind,entity=entity,severity=severity,detail=detail))
    for error in errors: alert('discovery',error,'UNKNOWN','Prüfbasis nicht verfügbar: '+error)
    for p in pools:
        if p['health']!='ONLINE': alert('pool-health',p['name'],'CRITICAL','Poolzustand: '+p['health'])
        percent=p['capacity_percent']
        if percent>=80: alert('pool-capacity',p['name'],'CRITICAL' if percent>=90 else 'WARNING',f'Poolbelegung {percent}%')
    for j in jobs:
        first=len(events); checkpoints=[]
        service=services.get(j['service'],{})
        if service.get('LoadState')!='loaded': alert('service-unavailable',j['id'],'UNKNOWN','Dienst nicht eindeutig geladen')
        elif service.get('Result') not in ('success',None) or service.get('ExecMainStatus') not in ('0',None):
            alert('service-failed',j['id'],'CRITICAL','Letzter Dienstlauf fehlgeschlagen')
        # Exit 0 does not prove a completed replication or current scheduler coverage.
        alert('run-unverified',j['id'],'UNKNOWN','Bestätigter Engine-Lauf und Zeitplan noch nicht verifiziert')
        for n,d in enumerate(j['disks']):
            entity=j['id']+'/'+str(n); state='OK'; point=None
            src=datasets.get(d['source']); dst=datasets.get(d['target'])
            if not src or not dst:
                state='UNKNOWN';alert('dataset-missing',entity,state,'Quelle/Ziel nicht lesbar; Löschung oder Migration nicht belegt')
            elif d['source_guid']!=src['guid'] or d['target_guid']!=dst['guid']:
                state='UNKNOWN';alert('identity-unverified',entity,state,'Dataset-Identität fehlt oder hat sich geändert; keine Zuordnung nur anhand VMID')
            else:
                common={s['guid'] for s in snapshots.get(d['source'],[])}
                points=[s for s in snapshots.get(d['target'],[]) if s['guid'] in common]
                if not points:
                    state='UNKNOWN';alert('chain-unverified',entity,state,'Keine gemeinsame Snapshot-GUID; Retention oder Kettenfehler muss geprüft werden')
                else:
                    point=max(points,key=lambda s:s['creation']);checkpoints.append(point['creation'])
                    if point['creation']>now+300:
                        state='UNKNOWN';alert('clock-skew',entity,state,'Snapshot-Zeit liegt in der Zukunft')
                    elif now-point['creation']>j['max_age_seconds']:
                        state='WARNING';alert('checkpoint-age',entity,state,'Gemeinsamer Snapshot älter als die konfigurierte Altersgrenze; Engine-Läufe separat prüfen')
                if dst['resume']:
                    state='WARNING';alert('resume-present',entity,state,'Receive-Resume-Token vorhanden; laufenden oder unterbrochenen Transfer prüfen')
                if dst['quota']:
                    percent=100*dst['used']/dst['quota']
                    if percent>=80:
                        severity='CRITICAL' if percent>=90 else 'WARNING'
                        if RANK[severity]>RANK[state]: state=severity
                        alert('quota',entity,severity,f'Zielquota zu {percent:.1f}% belegt')
                if d['source'].split('/')[0]==d['target'].split('/')[0]:
                    alert('same-pool',entity,'WARNING','Quelle und Ziel auf demselben Pool: kein Schutz vor Poolausfall')
            disks.append(dict(restore_verified=None,job=j['id'],guest=d['guest'],source=d['source'],target=d['target'],
                              status=state,checkpoint=point,identity_verified=bool(src and dst and d['source_guid']==src['guid'] and d['target_guid']==dst['guid'])))
        severity=max((e['severity'] for e in events[first:]),key=lambda s:RANK[s],default='UNKNOWN')
        rows.append(dict(id=j['id'],name=j['name'],engine=j['engine'],mode='observe',status=severity,
                         service=j['service'],checkpoint=min(checkpoints) if len(checkpoints)==len(j['disks']) else None,
                         disks=len(j['disks']),source=j['disks'][0]['source'],target=j['disks'][0]['target']))
    for name in datasets:
        if '.zsync-branch' in name:
            alert('branch',name,'WARNING','Abgetrennter Replikationszweig vorhanden; Bestand bleibt erhalten')
    targets=sorted({d['target'] for j in jobs for d in j['disks']})
    # Only topmost selected targets: avoid double-counting descendants.
    roots=[p for p in targets if not any(p.startswith(q+'/') for q in targets if p!=q)]
    known=[datasets[p] for p in roots if p in datasets]
    return dict(schema_version=1,version=VERSION,observed_at=datetime.fromtimestamp(now,timezone.utc).isoformat(),
                mode='observe',status=max((e['severity'] for e in events),key=lambda s:RANK[s],default='UNKNOWN'),
                jobs=rows,disks=disks,events=events,pools=pools,targets=known,
                summary=dict(jobs=len(rows),guests=len({d['guest'] for j in jobs for d in j['disks']}),disks=len(disks),
                             warnings=len(events),used=sum(d['used'] for d in known) if len(known)==len(roots) and roots else None),
                capabilities=dict(discovery='PARTIAL',manage_jobs='UNSUPPORTED',restore='UNSUPPORTED',
                                  guest_config_backup='UNSUPPORTED',engine_install='UNSUPPORTED',alert_ack='UNSUPPORTED'))

def collect(config='/etc/pve-zfs-replication-manager/jobs.json',runner=capture,alarm_background=False,static_state=None):
    observation_id=time.time_ns()
    errors=[]
    def read(label,argv,parser,default):
        try:return parser(runner(argv))
        except (OSError,ValueError,subprocess.SubprocessError):errors.append(label);return default
    datasets=read('datasets',['/usr/sbin/zfs','list','-H','-p','-t','filesystem,volume','-o','name,guid,used,available,quota,reservation,receive_resume_token'],parse_datasets,{})
    snapshots=read('snapshots',SNAPSHOT_INVENTORY_COMMAND,parse_snapshots,{})
    pools=read('pools',['/usr/sbin/zpool','list','-H','-p','-o','name,size,allocated,free,health'],lambda s:parse_pool_lines(s.splitlines()),[])
    try:jobs=load_jobs(config)
    except (OSError,ValueError,KeyError,TypeError):errors.append('jobs-config');jobs=[]
    services={}
    deadline=time.monotonic()+25
    for unit in sorted({j['service'] for j in jobs}):
        if time.monotonic()>deadline:
            errors.append('systemd-budget');break
        try:services[unit]=service_status(unit,runner)
        except (OSError,ValueError,subprocess.SubprocessError):errors.append('systemd:'+unit)
    from inventory import discover_guests
    guests,guest_errors=discover_guests(datasets,runner)
    errors.extend(guest_errors)
    report=evaluate(jobs,datasets,snapshots,pools,services,errors,int(time.time()))
    report['node']=socket.gethostname().split('.')[0]
    report['inventory_errors']=errors
    report['guests']=guests
    report['dataset_names']=sorted(datasets)
    report['pool_roots']=[datasets[p['name']] for p in pools if p['name'] in datasets]
    report['inventory_summary']={'guests':len(guests),'eligible_guests':sum(g['eligible'] for g in guests)}
    from management import managed_status
    report['management']=managed_status()
    report['onboarding']=report['management'].pop('onboarding')
    from monitoring import normalize
    normalize(__import__('management').STATE,report,datasets,snapshots,runner)
    for job in report['management']['jobs']:
        if job.get('health') not in ('OK',None):
            report['events'].append({'id':'managed-failed:'+job['id'],'kind':'managed-failed','entity':job['id'],'severity':job['health'],'detail':job.get('message') or job.get('error') or 'Auftrag nicht verifiziert'})
            report['status']=max((report['status'],job['health']),key=lambda value:RANK[value])
        if job['target'] in datasets and all(t['name']!=job['target'] for t in report['targets']):report['targets'].append(datasets[job['target']])
    roots=[t for t in report['targets'] if not any(t['name'].startswith(other['name']+'/') for other in report['targets'] if t is not other)]
    if roots:report['summary']['used']=sum(t['used'] for t in roots)
    report['summary']['warnings']=len(report['events'])
    if report['management']['jobs'] and not report['events'] and all(j.get('health')=='OK' for j in report['management']['jobs']):report['status']='OK'
    for job in report['management']['jobs']:
        retention=job.get('retention',{});last=retention.get('last_result') or {}
        if retention.get('reason')=='error' or retention.get('error') or retention.get('incomplete'):
            report['events'].append({'id':'retention-failed:'+job['id'],'kind':'retention-failed','entity':job['id'],'severity':'WARNING','detail':retention.get('error') or last.get('error') or ('Unvollständiger Bereinigungslauf muss geprüft werden' if retention.get('incomplete') else 'Automatische Aufbewahrung nach Fehler pausiert')})
            if report['status'] in ('OK','UNKNOWN'):report['status']='WARNING'
    report['capabilities']['retention']='EXPLICIT_OWN_VERIFIED_SNAPSHOTS'
    report['capabilities']['checkpoint_protection']='ROOT_ONLY_REPLICA_ZFS_HOLDS'
    report['capabilities']['engine_install']='ROOT_ONLY_ISOLATED_DEVELOPMENT'
    report['capabilities']['manage_jobs']='ROOT_ONLY_LOCAL_LXC'
    report['capabilities']['incremental']='GUID_VALIDATED_EXISTING_JOB'
    report['capabilities']['schedules']='OWN_SYSTEMD_TIMERS'

    report['capabilities']['alert_ack']='PERSISTENT_ROOT_ONLY'
    report['capabilities']['guest_config_backup']='VERIFIED_SINGLE_ROOT_LXC_CHECKPOINT_CONFIG'
    report['capabilities']['restore']='NEW_ISOLATED_UNPRIVILEGED_AMD64_SINGLE_ROOT_LXC'
    from restore import restore_status
    report['restores']=restore_status(__import__('management').STATE)
    for restore in report['restores']:
        if restore['phase']=='failed' or restore.get('hold_warning'):
            report['events'].append({'id':'restore-failed:'+restore['id'],'kind':'restore-failed','entity':restore['id'],'severity':'WARNING' if restore.get('hold_warning') and restore['phase']!='failed' else 'CRITICAL','detail':restore.get('error') or 'Restore-Hold muss geprüft werden'})
            if report['status']!='CRITICAL':report['status']='WARNING' if restore['phase']!='failed' else 'CRITICAL'
    report['setup']={'mode':'initial-local-lxc-test','apply':'ROOT_ONLY','engine_install':'ISOLATED_DEVELOPMENT_OPT_IN'}
    from external_inventory import discover
    rows, engines, external_errors = discover(runner, report['node'], guests, datasets,
                                              report['jobs'], report['disks'], static_state=static_state)
    report['external_jobs']=rows
    report['external_inventory_errors']=external_errors
    if errors or external_errors:
        if report['status']=='OK':
            report['status']='UNKNOWN'
    report['engines']=engines
    report['configuration_present']=Path(config).is_file()
    from alarms import AlarmStore
    try:
        report['alarms']=AlarmStore().observe(report['events'],complete=not errors and not external_errors and not any(e['severity']=='UNKNOWN' for e in report['events']),background=alarm_background,observation_id=observation_id)
        if report['alarms'].get('overflow'):raise ValueError('Mehr als 200 aktive Alarme; keine automatische Entwarnung')
    except Exception as exc:
        report['alarms']={'available':False,'error':str(exc)[:300],'incidents':[],'history':[]}
        report['events'].append({'id':'alarm-store:node','kind':'alarm-store','entity':'node','severity':'UNKNOWN','detail':'Alarmspeicher nicht verfügbar: '+str(exc)[:300]})
        if report['status']=='OK':report['status']='UNKNOWN'
    if report['alarms'].get('available') and not report['alarms'].get('background_fresh'):
        report['events'].append({'id':'alarm-monitor:node','kind':'alarm-monitor','entity':'node','severity':'UNKNOWN','detail':'Hintergrundprüfung nicht frisch bestätigt; Timer/Service prüfen'})
        if report['status']=='OK':report['status']='UNKNOWN'
    report['summary']['warnings']=len(report['events'])
    from reconcile import status as integration_status
    report["integration_monitor"] = integration_status()
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['status'])
    parser.add_argument('--config',default='/etc/pve-zfs-replication-manager/jobs.json')
    args=parser.parse_args()
    print(json.dumps(collect(args.config),ensure_ascii=False))
