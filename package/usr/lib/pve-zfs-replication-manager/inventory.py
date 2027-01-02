"""Read-only guest inventory. Reuses ZFSM's Proxmox config/volume parsers."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
from vendor import guest_policy as policy


def bounded_text(path):
    with path.open(encoding='utf-8') as f:raw=f.read(512001)
    if len(raw)>512000 or '\0' in raw:raise ValueError('invalid config')
    return raw


def discover_guests(datasets, runner, root=Path('/etc/pve')):
    errors=[];guests=[]
    try:storage=bounded_text(root/'storage.cfg');pools=policy.storage_pools(storage)
    except (OSError,ValueError,policy.PolicyError):return [],['guest-storage-config']
    folders = [('lxc','lxc',policy.KEYS_LXC),('qemu','qemu-server',policy.KEYS_VM)]
    try:
        candidates = []
        for kind, directory, keys in folders:
            try:
                paths = sorted((root/directory).iterdir())
            except FileNotFoundError:
                continue
            candidates.extend((kind,keys,path) for path in paths
                              if re.fullmatch(r'[1-9][0-9]{1,8}\.conf',path.name))
    except OSError:
        return [], ['guest-config-directory']
    if not candidates:
        return [], errors
    try:
        resources=json.loads(runner(['/usr/bin/pvesh','get','/cluster/resources','--type','vm','--output-format','json']))
        if not isinstance(resources,list):raise ValueError('invalid resources')
        states={(r.get('type'),r.get('vmid')):r.get('status','unknown') for r in resources if isinstance(r,dict)}
    except (OSError,ValueError,subprocess.SubprocessError):states={};errors.append('guest-runtime-status')
    seen=set();total=0
    for kind,keys,path in candidates:
        total+=1
        if total>500:
            errors.append('guest-count-limit')
            for guest in guests:guest['eligible']=False;guest['issues'].append('INVENTORY_INCOMPLETE')
            return guests,errors
        try:
            raw=bounded_text(path);opts,_=policy.live_guest_config(raw);vmid=int(path.stem)
            disks=[];issues=[]
            for key,value in opts.items():
                if not keys.fullmatch(key):continue
                if kind=='qemu' and (value.startswith('none') or 'media=cdrom' in value):continue
                if len(disks)>=64:raise ValueError('disk-count-limit')
                disk={'drive':key,'dataset':None,'guid':None,'used':None,'supported':False,'reason':'NON_ZFS_OR_UNRESOLVED'}
                volid=policy.get_volid(value)
                if volid and volid[0] in pools:
                    store,volume=volid;match=policy.DISK.fullmatch(volume)
                    if not match or int(match.group(1))!=vmid:raise ValueError('guest-volume-identity')
                    if not volume.startswith('subvol-' if kind=='lxc' else 'vm-'):raise ValueError('guest-volume-kind')
                    dataset=pools[store]+'/'+volume
                    if any(p in ('.','..') for p in dataset.split('/')):raise ValueError('guest-volume-path')
                    if dataset in seen:raise ValueError('guest-volume-conflict')
                    seen.add(dataset)
                    ds=datasets.get(dataset)
                    disk.update(dataset=dataset,guid=ds['guid'] if ds else None,used=ds['used'] if ds else None,
                                supported=bool(ds),reason=None if ds else 'DATASET_NOT_READABLE')
                disks.append(disk)
            if not disks:issues.append('NO_SUPPORTED_DISKS')
            if any(not d['supported'] for d in disks):issues.append('INCOMPLETE_DISK_SCOPE')
            if opts.get('lock') or opts.get('template')=='1':issues.append('GUEST_LOCKED_OR_TEMPLATE')
            guests.append(dict(id=kind+'/'+str(vmid),kind=kind,vmid=vmid,
                name=opts.get('hostname' if kind=='lxc' else 'name','')[:100],arch=opts.get('arch'),
                state=states.get((kind,vmid),'unknown'),disks=disks,issues=issues,
                fingerprint=hashlib.sha256((raw+'\0'+storage).encode()).hexdigest(),
                eligible=bool(disks) and all(d['supported'] for d in disks) and not issues))
        except (OSError,ValueError,policy.PolicyError):errors.append('guest-config:'+kind+'/'+path.stem)
    # A collision invalidates the whole set; never let an earlier owner remain eligible.
    if any(e.startswith('guest-config:') for e in errors):
        for guest in guests:
            guest['eligible']=False;guest['issues'].append('INVENTORY_INCOMPLETE')
    return guests,errors
