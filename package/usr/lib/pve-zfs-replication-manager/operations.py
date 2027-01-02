"""Existing-job identity, GUID-chain validation and incremental run orchestration."""
import contextlib
from datetime import datetime,timezone
import hashlib
import os
from pathlib import Path
import re
import secrets
import time
from management import Manager,STATE,OWNER,MAX_KEEP,read_json,save,locked,engine_status,safe_file
from management import external_replication_present
from zrm import dataset_name,parse_snapshots
from inventory import bounded_text


def job_id(value):
    if not isinstance(value,str) or not re.fullmatch('zrm-[a-f0-9]{12}',value):raise ValueError('Ungültige Auftrags-ID')
    return value

def initial_definition(plan,row):
    return {'schema_version':1,'id':row['id'],'guest':plan['guest'],'vmid':plan['vmid'],'source':plan['source'],
        'source_guid':row['source_dataset_guid'],'target':plan['target'],'target_dataset_guid':row['target_dataset_guid'],
        'target_pool_guid':plan['target_pool_guid'],'quota':plan['quota'],'request':plan['request'],
        'fingerprint':plan['fingerprint'],'config_sha256':plan['config_sha256']}

def config_text(definition):
    jid=job_id(definition['id']);label=jid.replace('-','');tag='org.bumavory:'+jid
    return '\n'.join(['source=local','target='+definition['target'],'tag='+tag,'snapshot_filter="'+label+'='+str(MAX_KEEP)+'"',
        'zfs_auto_snapshot_keep=0','zfs_auto_snapshot_engine=internal','zfs_auto_snapshot_label_match=strict',
        'monitor_engine=internal','checkzfs_disabled=1','checkzfs_prefix='+jid,'trigger=external',
        'source_bookmark=0','source_hold=1','transfer_resume=0','broken_rename=0','key_change=block',''])

class Service(Manager):
    def definition(self,jid):
        jid=job_id(jid);row=read_json(self.state/'managed'/(jid+'.json'))
        path=self.state/'definitions'/(jid+'.json')
        if path.exists():definition=read_json(path)
        else:
            # Exact legacy 0.3.x evidence is reused, never names/VMID alone.
            definition=None
            for path in sorted((self.state/'plans').glob('*.consumed'))[:1000]:
                old=read_json(path)
                if old.get('kind')=='job' and old.get('actor')=='root@pam' and old.get('data',{}).get('id')==jid:
                    definition=initial_definition(old['data'],row);break
            if definition is None:raise ValueError('Gespeicherte Identitätsnachweise fehlen; keine automatische Übernahme')
        if definition['id']!=jid or definition['guest']!=row['guest'] or definition['target']!=row['target']:
            raise ValueError('Auftragsmetadaten widersprechen sich')
        dataset_name(definition['source']);dataset_name(definition['target'])
        return definition,row
    def numeric_property(self,name,prop):
        dataset_name(name)
        try:return self.reader(['/usr/sbin/zfs','get','-H','-p','-o','value',prop,name]).strip()
        except (OSError,ValueError) as exc:raise ValueError('Numerische ZFS-Abfrage fehlgeschlagen: '+name+' / '+prop) from exc
    def chain(self,source,target):
        def snapshots(dataset):
            raw=self.reader(['/usr/sbin/zfs','list','-H','-p','-r','-t','snapshot','-s','createtxg','-o','name,guid,creation',dataset])
            return parse_snapshots(raw).get(dataset,[])
        return snapshots(source),snapshots(target)
    def validate_existing(self,jid,report=None,scheduled=False,retention=False):
        d,row=self.definition(jid);report=report if report is not None else self.inventory()
        if not engine_status(self.state)['ready']:raise ValueError('Engine fehlt oder Prüfsumme verändert')
        if external_replication_present(report):raise ValueError('Externe Engine erkannt; Konfliktprüfung erforderlich')
        guest=next((g for g in report['guests'] if g['id']==d['guest']),None)
        if not guest:raise ValueError('Quelle nicht verfügbar: gelöscht, verschoben oder offline ist noch zu klären; Replikat bleibt erhalten')
        if not guest['eligible'] or len(guest['disks'])!=1 or guest['disks'][0]['dataset']!=d['source'] or guest['disks'][0]['guid']!=d['source_guid']:
            raise ValueError('Gast-/Datenträgeridentität oder Umfang verändert; keine Zuordnung allein anhand VMID')
        names=set(report['dataset_names']);source=d['source'];target=d['target']+'/'+source
        if any(n.startswith(source+'/') for n in names):raise ValueError('Zusätzliche Quell-Child-Datasets erkannt')
        expected={d['target']};prefix=d['target']
        for part in source.split('/'):
            prefix+='/'+part;expected.add(prefix)
        if {n for n in names if n==d['target'] or n.startswith(d['target']+'/')}!=expected:
            raise ValueError('Zielumfang verändert, unvollständig oder Branch vorhanden; keine automatische Reparatur')
        for pool in (source.split('/')[0],d['target'].split('/')[0]):
            p=next((p for p in report['pools'] if p['name']==pool),None)
            if not p or p['health']!='ONLINE':raise ValueError('Pool nicht ONLINE: '+pool)
            if not retention and p['free']<64*1024**2:raise ValueError('Zu wenig freier Poolspeicher: '+pool)
        checks=[(source,'guid',d['source_guid']),(target,'guid',d['target_dataset_guid']),
                (d['target'].split('/')[0],'guid',d['target_pool_guid']),(d['target'],OWNER,jid),
                (source,'encryption','off'),(source,'bashclub:zsync','-'),(source,'bashclub:zsync-target','-'),
                (target,'receive_resume_token','-')]
        for dataset,prop,wanted in checks:
            if self.property(dataset,prop)!=wanted:raise ValueError('Identität/Zustand verändert: '+dataset+' / '+prop)
        if self.numeric_property(d['target'],'quota')!=str(d['quota']):raise ValueError('Zielquota verändert; neue Ressourcenplanung erforderlich')
        if not retention and int(self.numeric_property(d['target'],'available'))<64*1024**2:raise ValueError('Zielquota/Platz reicht nicht aus')
        native=self.guest_root/'replication.cfg'
        if native.is_file() and any(l.strip() and not l.lstrip().startswith('#') for l in bounded_text(native).splitlines()):
            raise ValueError('Native PVE-Replikation erkannt; Konfliktprüfung erforderlich')
        selected=self.reader(['/usr/sbin/zfs','get','-H','-o','name,value,source','-t','filesystem,volume','org.bumavory:'+jid])
        chosen=[tuple(line.split('\t')) for line in selected.splitlines() if line.split('\t')[1] in ('all','subvols')]
        if chosen!=[(source,'all','local')]:raise ValueError('Job-Tag selektiert nicht mehr exakt die freigegebene Quelle')
        cfg=self.state/'engine-configs'/(jid+'.conf');safe_file(cfg)
        if cfg.read_text()!=config_text(d):raise ValueError('Engine-Konfiguration geändert; kein stilles Überschreiben')
        source_snaps,target_snaps=self.chain(source,target)
        label=jid.replace('-','')+'-'
        if not target_snaps or any(not s['name'].startswith(label) for s in target_snaps):raise ValueError('Ziel-Snapshots fehlen oder fremde Snapshots vorhanden')
        source_guids={s['guid'] for s in source_snaps};latest=target_snaps[-1]
        if latest['creation']>time.time()+300:raise ValueError('Basiszeitstand liegt in der Zukunft; Systemuhr prüfen')
        if latest['guid'] not in source_guids:raise ValueError('Neueste Zielbasis fehlt auf der Quelle; Retention/History prüfen, kein belegter Rollback')
        if self.property(target,'mounted')!='no' or self.property(target,'mountpoint')!='none':raise ValueError('Replikat ist gemountet oder Mountpoint verändert; kein automatischer receive -F')
        if self.numeric_property(target,'written@'+latest['name'])!='0':raise ValueError('Ziel seit dem Basissnapshot verändert; keine automatische Verwerfung von Daten')
        base_source=next(s['name'] for s in source_snaps if s['guid']==latest['guid'])
        previous=row.get('last_success') or {k:row.get(k) for k in ('snapshot','snapshot_guid','ended','source_dataset_guid','target_dataset_guid')}
        if previous.get('snapshot_guid') not in {s['guid'] for s in target_snaps}:raise ValueError('Letzter bestätigter Zielcheckpoint fehlt')
        if scheduled and latest['guid']!=previous.get('snapshot_guid'):raise ValueError('Unbestätigter fortgeschrittener Zielstand; manuelle Vorschau erforderlich')
        if not retention and (sum(s['name'].startswith(label) for s in source_snaps)>=1000 or len(target_snaps)>=1000):raise ValueError('1000 Snapshotpunkte erreicht; Aufbewahrung, Schutz und ungeklärte Punkte prüfen, keine automatische Freigabe')
        raw=bounded_text(self.guest_root/'lxc'/(str(d['vmid'])+'.conf'))
        current_sha=hashlib.sha256(raw.encode()).hexdigest()
        changed=guest['fingerprint']!=d['fingerprint'] or current_sha!=d['config_sha256']
        if scheduled and changed:raise ValueError('Gastkonfiguration geändert; neue manuelle Vorschau bestätigen')
        return {'definition':d,'row':row,'guest':d['guest'],'source':source,'target':target,'quota':d['quota'],
            'base_guid':latest['guid'],'base_snapshot':latest['name'],'base_source_snapshot':base_source,'fingerprint':guest['fingerprint'],'config_sha256':current_sha,
            'config_changed':changed,'changes':['Neuer eigener Replikations-Snapshot; nur inkrementeller Bashclub-Lauf',
                'receive -F nur innerhalb des eigenen überprüften Replikats; keine Branch-Bereinigung oder Neuinitialisierung',
                'Crash-Konsistenz, kein Anwendungs-/Samba-AD-Restore-Nachweis; keine Retention-Löschung']}
    def repeat_plan(self,request,actor):
        if set(request)!={'job'}:raise ValueError('Ungültige Wiederholungsanfrage')
        fresh=self.validate_existing(request['job'])
        data={k:v for k,v in fresh.items() if k!='row'}
        return self.new_plan('repeat',actor,data)
    def repeat(self,token,actor):
        with locked(self.state):
            plan=self.consume(token,'repeat',actor);jid=plan['definition']['id'];fresh=self.validate_existing(jid)
            for key in ('base_guid','fingerprint','config_sha256'):
                if fresh[key]!=plan[key]:raise ValueError('Vorschau veraltet: '+key)
            return self.transfer_existing(fresh,actor)
    def scheduled(self,jid,actor):
        from scheduler import read_policy
        with contextlib.ExitStack() as stack:
            try:stack.enter_context(locked(self.state))
            except BlockingIOError:
                save(self.state/'skips'/(job_id(jid)+'.json'),{'time':int(time.time()),'reason':'another_run_active'})
                self.audit('scheduled-tick-skipped-busy',actor,jid)
                print('SKIP: Andere Replikation aktiv; letzter Erfolg wird nicht verändert.',flush=True)
                return {'skipped':True,'reason':'another_run_active'}
            policy=read_policy(self.state,job_id(jid))
            if not policy.get('enabled'):return {'skipped':True,'reason':'paused'}
            try:
                fresh=self.validate_existing(jid,scheduled=True)
                # Existing user authorization is bound to the exact persisted definition.
                if policy.get('definition_sha256')!=hashlib.sha256(encoded_definition(fresh['definition'])).hexdigest():
                    raise ValueError('Zeitplanfreigabe passt nicht mehr zur Auftragsdefinition')
                result=self.transfer_existing(fresh,actor+' (timer)')
                if result.get('hold_warning'):
                    from scheduler import Scheduler
                    Scheduler(self).pause(jid,'hold_warning',actor)
                return result
            except Exception as exc:
                self.record_preflight_failure(jid,str(exc),actor)
                from scheduler import Scheduler
                Scheduler(self).pause(jid,'error',actor)
                raise
    def record_preflight_failure(self,jid,error,actor):
        path=self.state/'managed'/(job_id(jid)+'.json');row=read_json(path)
        if row.get('verified'):
            row['last_success']={k:row.get(k) for k in ('snapshot','snapshot_guid','ended','source_dataset_guid','target_dataset_guid')}
        row.update(phase='blocked',error=error[:300],last_attempt=int(time.time()),verified=False)
        save(path,row);self.audit('repeat-preflight-blocked',actor,jid)
    def transfer_existing(self,fresh,actor):
        d=fresh['definition'];row=fresh['row'];jid=d['id'];path=self.state/'managed'/(jid+'.json')
        runid=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+secrets.token_hex(3)
        history=self.state/'runs'/jid/(runid+'.json')
        snapshot=jid.replace('-','')+'-'+datetime.now(timezone.utc).strftime('%Y-%m-%d-%H%M%S')+'-'+secrets.token_hex(3)
        previous=row.get('last_success') or {k:row.get(k) for k in ('snapshot','snapshot_guid','ended','source_dataset_guid','target_dataset_guid')}
        first=self.state/'runs'/jid/'000-initial.json'
        if not first.exists() and previous.get('snapshot_guid'):
            save(first,{'id':jid,'run':'legacy-initial','result':'verified',**previous})
        started=int(time.time());row.update(phase='preparing',started=started,last_attempt=started,verified=False,error=None,last_success=previous)
        hold_tag=jid+'-'+runid;row['run_hold_tag']=hold_tag
        save(path,row)
        held=[]
        try:
            for snap in (d['source']+'@'+fresh['base_source_snapshot'],fresh['target']+'@'+fresh['base_snapshot']):
                if self.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',snap]).strip()!=fresh['base_guid']:raise ValueError('Basis vor Hold verändert')
                self.command(['/usr/sbin/zfs','hold',hold_tag,snap]);held.append(snap)
            raw=bounded_text(self.guest_root/'lxc'/(str(d['vmid'])+'.conf'))
            if hashlib.sha256(raw.encode()).hexdigest()!=fresh['config_sha256']:raise ValueError('Konfiguration nach Vorschau verändert')
            save(self.state/'guest-configs'/jid/(runid+'.json'),{'guest':d['guest'],'config':raw,'fingerprint':fresh['fingerprint'],'snapshot':snapshot})
            self.command(['/usr/sbin/zfs','snapshot',d['source']+'@'+snapshot])
            self.command(['/usr/sbin/zfs','hold',hold_tag,d['source']+'@'+snapshot]);held.append(d['source']+'@'+snapshot)
            row.update(phase='replicating',snapshot=snapshot);save(path,row)
            engine=engine_status(self.state)
            if not engine['ready']:raise ValueError('Engine-Prüfsumme verändert')
            logfile=self.state/'logs'/(jid+'-'+runid+'.log');logfile.parent.mkdir(mode=0o700,exist_ok=True)
            print('Inkrementeller Transfer: '+d['source']+' -> '+fresh['target']+'; Basis-GUID '+fresh['base_guid'],flush=True)
            self.execute_engine(self.state/'engine'/engine['commit']/'bashclub-zsync',self.state/'engine-configs'/(jid+'.conf'),logfile)
            src_guid=self.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',d['source']+'@'+snapshot]).strip()
            dst_guid=self.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',fresh['target']+'@'+snapshot]).strip()
            for name,prop,wanted in [(d['source'],'guid',d['source_guid']),(fresh['target'],'guid',d['target_dataset_guid']),
                                     (fresh['target'],'receive_resume_token','-'),(d['target'],OWNER,jid)]:
                if self.property(name,prop)!=wanted:raise ValueError('Nachprüfung fehlgeschlagen: '+name+' / '+prop)
            if not src_guid.isdigit() or src_guid!=dst_guid:raise ValueError('Neuer Snapshot nicht am Ziel per GUID bestätigt')
            ended=int(time.time());checkpoint={'snapshot':snapshot,'snapshot_guid':dst_guid,'ended':ended,
                'source_dataset_guid':d['source_guid'],'target_dataset_guid':d['target_dataset_guid']}
            row.update(checkpoint,phase='verified',verified=True,error=None,last_success=checkpoint,run_count=row.get('run_count',1)+1)
            d.update(fingerprint=fresh['fingerprint'],config_sha256=fresh['config_sha256'])
            save(self.state/'definitions'/(jid+'.json'),d);save(path,row)
            save(history,{'id':jid,'run':runid,'started':started,'ended':ended,'result':'verified','base_guid':fresh['base_guid'],'config_sha256':fresh['config_sha256'],**checkpoint})
            self.audit('incremental-transfer-verified',actor,jid)
            if fresh['config_changed']:
                from scheduler import Scheduler,read_policy
                if read_policy(self.state,jid).get('enabled'):
                    try:Scheduler(self).pause(jid,'config_changed',actor)
                    except Exception:print('WARN: Zeitplan nach Konfigurationsänderung neu freigeben.',flush=True)
            print('PASS: Inkrementeller Checkpoint per GUID bestätigt; kein Restore-Nachweis.',flush=True)
            return row
        except Exception as exc:
            ended=int(time.time());row.update(phase='failed',verified=False,error=str(exc)[:300],ended=ended)
            save(path,row);save(history,{'id':jid,'run':runid,'started':started,'ended':ended,'result':'failed','error':str(exc)[:300]})
            self.audit('incremental-transfer-failed',actor,jid)
            raise
        finally:
            for snap in reversed(held):
                try:self.command(['/usr/sbin/zfs','release',hold_tag,snap])
                except Exception:
                    row['hold_warning']=True;save(path,row)
                    print('WARN: Eigener Hold bleibt zu prüfen: '+hold_tag+' '+snap,flush=True)
            if row.get('phase')=='verified' and not row.get('hold_warning'):
                try:
                    from retention import Retention
                    Retention(self).after_verified(jid,actor)
                except Exception as exc:
                    print('WARN: Aufbewahrungsnachprüfung fehlgeschlagen; Replikationscheckpoint bleibt bestätigt: '+str(exc)[:300],flush=True)

def encoded_definition(d):
    from management import encoded
    return encoded(d)
