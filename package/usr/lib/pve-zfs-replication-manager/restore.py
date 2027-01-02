"""Restore a verified local LXC checkpoint into a fresh, network-isolated CT."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time
from inventory import bounded_text
from management import OWNER,read_json,save,safe_file,locked
from operations import Service,job_id
from vendor.guest_policy import live_guest_config,get_volid
from zrm import dataset_name,parse_snapshots


def vmid(value):
    if type(value)!=int or not 100<=value<=999999999:raise ValueError('Neue VMID muss eine Zahl von 100 bis 999999999 sein')
    return value


def restore_config(raw,old_id,new_id,storage):
    if '\0' in raw:raise ValueError('Ungültige gesicherte Konfiguration')
    opts,_=live_guest_config(raw)
    allowed={'arch','cores','memory','swap','ostype','unprivileged','features','hostname','rootfs','onboot','startup','description','tags','nameserver','searchdomain','protection','cmode','console','tty','cpuunits','cpulimit'}
    for key in opts:
        if key not in allowed and not re.fullmatch(r'net\d+',key):raise ValueError('Gesicherte Sonderkonfiguration nicht unterstützt: '+key)
    if opts.get('unprivileged')!='1' or opts.get('arch')!='amd64':raise ValueError('Restore unterstützt unprivilegierte amd64-LXC ohne benutzerdefinierte ID-Mappings')
    volume=get_volid(opts.get('rootfs',''))
    if not volume or not volume[1].startswith('subvol-'+str(old_id)+'-disk-'):raise ValueError('Gesicherte Root-Disk passt nicht zur ursprünglichen Gastidentität')
    fields={}
    for option in opts['rootfs'].split(',')[1:]:
        if '=' not in option:raise ValueError('Unbekannte Root-Diskoption')
        key,value=option.split('=',1)
        if key not in ('size','acl','quota','ro','replicate','backup','shared','mountoptions'):raise ValueError('Root-Diskoption nicht unterstützt: '+key)
        fields[key]=value
    if set(fields)!={'size'}:raise ValueError('Zusätzliche Root-Disk-Mountoptionen benötigen gesonderten Restore')
    size=fields.get('size','')
    if not re.fullmatch(r'[1-9][0-9]{0,3}G',size) or int(size[:-1])>1024:raise ValueError('Gesicherte Root-Disk benötigt eindeutige Größe 1 bis 1024 GiB')
    if opts.get('features') and any(not re.fullmatch(r'(nesting|keyctl)=[01]',v) for v in opts['features'].split(',')):
        raise ValueError('Containerfeatures benötigen gesonderten Restore')
    conf={key:opts[key] for key in ('arch','cores','memory','swap','ostype','unprivileged','features','cpuunits','cpulimit','cmode','console','tty') if key in opts}
    if 'ostype' not in conf or 'memory' not in conf:raise ValueError('Gesicherte Gastparameter unvollständig')
    for key in ('cores','memory','swap'):
        if key in conf and not re.fullmatch(r'[0-9]{1,8}',conf[key]):raise ValueError('Ungültiger Gastparameter: '+key)
    conf.update(hostname='zrm-restore-'+str(new_id),onboot='0',rootfs=storage+':subvol-'+str(new_id)+'-disk-0,size='+size)
    return '\n'.join(key+': '+value for key,value in sorted(conf.items()))+'\n',int(size[:-1])*1024**3

class Restore(Service):
    def native(self,action,payload):
        helper=Path(__file__).resolve().parent/'restore_native.pl'
        # No shell. The fixed helper reserves the VMID through native cluster config APIs.
        proc=subprocess.Popen(['/usr/bin/perl',str(helper),action],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},start_new_session=True)
        def interrupted(_sig,_frame):
            proc.send_signal(signal.SIGTERM)
            raise ValueError('Restore abgebrochen; neuer CT/Teilbestand bleiben gesperrt erhalten')
        old=signal.signal(signal.SIGTERM,interrupted)
        try:
            out,err=proc.communicate(json.dumps(payload).encode(),timeout=1700 if action=='apply' else 40)
            if len(out)>100000:raise ValueError('Restore-Helferantwort zu groß')
            if proc.returncode:raise ValueError(err.decode('utf-8',errors='replace')[-1500:] or 'Nativer Restore-Helfer fehlgeschlagen')
            return json.loads(out)
        finally:
            signal.signal(signal.SIGTERM,old)
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
    def checkpoints(self,jid):
        definition,row=self.definition(jid);target=definition['target']+'/'+definition['source']
        checks=[(target,'guid',definition['target_dataset_guid']),(definition['target'].split('/')[0],'guid',definition['target_pool_guid']),
            (definition['target'],OWNER,jid),(target,'receive_resume_token','-'),(target,'encryption','off'),(target,'mounted','no')]
        for name,prop,wanted in checks:
            if self.property(name,prop)!=wanted:raise ValueError('Replikatidentität/Zustand unklar: '+prop)
        dataset_name(target)
        points=parse_snapshots(self.reader(['/usr/sbin/zfs','list','-H','-p','-r','-t','snapshot','-o','name,guid,creation',target])).get(target,[])
        by_guid={point['guid']:point for point in points};result=[]
        for path in sorted((self.state/'runs'/jid).glob('*.json'))[-1000:]:
            run=read_json(path)
            if run.get('result')!='verified' or run.get('target_dataset_guid')!=definition['target_dataset_guid'] or run.get('source_dataset_guid')!=definition['source_guid']:continue
            point=by_guid.get(run.get('snapshot_guid'))
            if not point or point['name']!=run.get('snapshot') or not re.fullmatch(jid.replace('-','')+r'-[A-Za-z0-9-]+',point['name']):continue
            config=self.state/'guest-configs'/jid/(run['run']+'.json')
            if run['run'] in ('initial','legacy-initial'):config=self.state/'guest-configs'/(jid+'.json')
            if not config.is_file():continue
            saved=read_json(config)
            if saved.get('guest')!=definition['guest'] or (run['run'] not in ('initial','legacy-initial') and saved.get('snapshot')!=point['name']):continue
            raw=saved.get('config','')
            opts,_=live_guest_config(raw);volume=get_volid(opts.get('rootfs',''))
            if not volume or volume[1]!=definition['source'].split('/')[-1]:continue
            if run.get('config_sha256') and hashlib.sha256(raw.encode()).hexdigest()!=run['config_sha256']:continue
            # Validate saved scope without needing the live source guest to exist.
            try:restore_config(raw,definition['vmid'],999999998,'validation')
            except ValueError:continue
            result.append({'job':jid,'guest':definition['guest'],'snapshot':point['name'],'snapshot_guid':point['guid'],
                'created':point['creation'],'replica':target,'config_sha256':hashlib.sha256(raw.encode()).hexdigest(),
                '_config':raw,'replica_guid':definition['target_dataset_guid'],'replica_pool_guid':definition['target_pool_guid'],
                'source_dataset_guid':definition['source_guid'],'parent':definition['target'],'original_vmid':definition['vmid']})
        # Legacy pre-0.5 jobs are archived by the first repeat; don't guess missing config/point links.
        return sorted({r['snapshot_guid']:r for r in result}.values(),key=lambda r:r['created'],reverse=True)[:50]
    def catalog(self,request):
        if not isinstance(request,dict) or set(request)!={'job'}:raise ValueError('Auftrag fehlt')
        return {'checkpoints':[{k:v for k,v in point.items() if not k.startswith('_')} for point in self.checkpoints(job_id(request['job']))]}
    def validate(self,request):
        if not isinstance(request,dict) or set(request)!={'job','snapshot_guid','vmid','storage','workload'}:raise ValueError('Ungültige Restore-Felder')
        jid=job_id(request['job']);new_id=vmid(request['vmid']);storage=request['storage']
        if not isinstance(storage,str) or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,63}',storage):raise ValueError('Ungültiger Storage')
        if request['workload']!='ordinary-lxc':raise ValueError('AD-DC-/Spezialworkloads benötigen eigenen geprüften Restoreablauf')
        point=next((point for point in self.checkpoints(jid) if point['snapshot_guid']==request['snapshot_guid']),None)
        if not point:raise ValueError('Bestätigter Snapshot mit zugehöriger gesicherter Konfiguration nicht verfügbar')
        if new_id==point['original_vmid']:raise ValueError('Neue VMID muss sich vom Ursprung unterscheiden')
        dest=self.native('inspect',{'vmid':new_id,'storage':storage})
        raw,size=restore_config(point['_config'],point['original_vmid'],new_id,storage)
        if dest['pool'].split('/')[0]==point['replica'].split('/')[0]:raise ValueError('Restore-Storage muss auf einem anderen Pool als das Replikat liegen')
        if dest['available']<size+64*1024**2:raise ValueError('Zielkapazität reicht für die vollständige Root-Disk-Quota nicht aus')
        plan={k:v for k,v in point.items() if k!='_config'}
        plan.update(request=request,destination=dest,size_bytes=size,restored_config=raw,
            changes=['Neuer unabhängiger CT '+str(new_id)+' auf '+storage+'; keine vorhandenen Gäste überschreiben',
                     'Keine Netzwerkkarten, kein Autostart, kein automatischer Gaststart',
                     'Vollständiger Send des gewählten Einzel-Snapshots in ein neues Dataset; kein receive -F, kein Rollback',
                     'Ressourcen und unterstützte Features/Konsolenoptionen bleiben erhalten; Netzwerk/DNS, Tags, Schutz- und Startparameter werden für den isolierten Test nicht übernommen',
                     'Crash-Konsistenz; kein Anwendungs-/AD-DC-Konsistenznachweis',
                     'Bei Fehler bleibt der neue CT mit create-Lock und möglichem Teilbestand zur Prüfung erhalten'])
        return plan
    def plan(self,request,actor):
        if len(list((self.state/'restores').glob('*.json')))>=200:raise ValueError('200 Restore-Versuche erreicht; explizite Archivierung erforderlich')
        fresh=self.validate(request)
        # Private plan includes config; API preview deliberately excludes its contents.
        result=self.new_plan('restore',actor,fresh)
        result['preview']={k:v for k,v in fresh.items() if k not in ('restored_config','request')}
        result['preview']['vmid']=fresh['request']['vmid']
        return result
    def apply(self,token,actor):
        with locked(self.state):
            plan=self.consume(token,'restore',actor);fresh=self.validate(plan['request'])
            for key in ('snapshot','snapshot_guid','replica_guid','replica_pool_guid','config_sha256','size_bytes','restored_config'):
                if fresh[key]!=plan[key]:raise ValueError('Restore-Vorschau veraltet: '+key)
            for key in ('storage','pool','dataset','mountpoint','pool_guid','storage_sha'):
                if fresh['destination'][key]!=plan['destination'][key]:raise ValueError('Restore-Ziel verändert: '+key)
            rid='restore-'+secrets.token_hex(8);path=self.state/'restores'/(rid+'.json')
            row={'id':rid,'job':plan['job'],'vmid':plan['request']['vmid'],'storage':plan['request']['storage'],
                'snapshot':plan['snapshot'],'snapshot_guid':plan['snapshot_guid'],'destination':plan['destination']['dataset'],
                'started':int(time.time()),'phase':'preparing','verified':False}
            save(path,row);hold='zrm-'+rid;snap=plan['replica']+'@'+plan['snapshot'];held=False
            try:
                self.command(['/usr/sbin/zfs','hold',hold,snap]);held=True
                if self.reader(['/usr/sbin/zfs','get','-H','-o','value','guid',snap]).strip()!=plan['snapshot_guid']:raise ValueError('Snapshot nach Hold verändert')
                self.audit('restore-started',actor,rid)
                payload={**plan,'id':rid}
                print('Restore CT '+str(row['vmid'])+': '+snap+' -> '+row['destination']+'; isoliert, ausgeschaltet',flush=True)
                proof=self.native('apply',payload)
                if proof.get('snapshot_guid')!=plan['snapshot_guid'] or proof.get('dataset')!=row['destination'] or proof.get('vmid')!=row['vmid'] or proof.get('stopped') is not True or proof.get('network_isolated') is not True:
                    raise ValueError('Restore-Nachprüfung des nativen Helfers nicht vollständig')
                if not str(proof.get('dataset_guid','')).isdigit() or str(proof['dataset_guid'])==plan['replica_guid']:raise ValueError('Neue Dataset-GUID nicht bestätigt')
                row.update(phase='verified',verified=True,ended=int(time.time()),dataset_guid=proof['dataset_guid'])
                save(path,row);self.audit('restore-verified',actor,rid)
                print('PASS: Restore-Snapshot-GUID und neue CT-Konfiguration geprüft. CT bleibt ausgeschaltet ohne Netzwerk. Gaststart/Inhalt noch nicht getestet.',flush=True)
                return row
            except Exception as exc:
                row.update(phase='failed',error=str(exc)[:500],ended=int(time.time()));save(path,row);self.audit('restore-failed',actor,rid)
                raise
            finally:
                if held:
                    try:self.command(['/usr/sbin/zfs','release',hold,snap])
                    except Exception:
                        row['hold_warning']=hold;save(path,row);print('WARN: Eigener Restore-Hold bleibt erhalten: '+hold,flush=True)


def restore_status(state):
    rows=[]
    for path in sorted((Path(state)/'restores').glob('*.json'),key=lambda path:path.stat().st_mtime_ns,reverse=True)[:200]:
        data=read_json(path)
        rows.append({key:data.get(key) for key in ('id','job','vmid','storage','snapshot','snapshot_guid','destination','started','ended','phase','verified','error','hold_warning','dataset_guid')})
    return rows
