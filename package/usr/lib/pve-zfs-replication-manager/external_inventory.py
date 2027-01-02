"""Read-only evidence from PVE, engine records and statically recognized schedules."""

import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import time

NODE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}')
DATASET = re.compile(r'[A-Za-z][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_.:-]+)*')
SCHEDULE = re.compile(r'[A-Za-z0-9 @*/:.,~+_-]{1,100}')
DEFAULT_ZSYNC = '/etc/bashclub/zsync.conf'


def read(path, limit=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('unsupported evidence file')
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('evidence limit exceeded')
    return raw.decode()


def fields(path):
    return dict(line.strip().split('=', 1) for line in read(path).splitlines()
                if re.fullmatch(r'[A-Za-z_]+=[^\x00-\x1F]*', line.strip()))


def matches(value, pattern):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def dataset(value):
    path = matches(value, DATASET)
    return path if path and len(path)<=255 and not {'.','..'}.intersection(path.split('/')) else None


def epoch(value, future=False):
    try:
        stamp = int(value)
    except (ValueError, TypeError):
        return None
    return stamp if 0 < stamp <= (4102444800 if future else time.time()+300) else None


def zfs_endpoint(value, node):
    if '@' in value:
        # Never export the SSH user or arbitrary URI fragments.
        host, split, path = value.rsplit('@', 1)[1].partition(':')
        return (matches(host, NODE), dataset(path)) if split else (None, None)
    return node, dataset(value)


def executable_paths(root):
    paths = [root / directory / name
             for name in ('pvesr','bashclub-zsync','syncoid','sanoid','zrepl','zfs-autobackup','znapzend','pyznap')
             for directory in ('usr/bin','usr/sbin','usr/local/bin','usr/local/sbin')]
    paths.extend(Path(p) for p in sorted(glob.glob(str(root/'opt/bashclub-zsync*/bashclub-zsync')))[:20])
    return paths


def software(root):
    paths = executable_paths(root)
    return [dict(engine=p.name,path='/'+str(p.relative_to(root)),version=None,mode='observe',
                 trust='snapshot-management' if p.name=='sanoid' else 'file-detected')
            for p in paths if p.is_file()]


# PVE::ReplicationState::job_status (also used by pvesr status and the REST
# route) may rewrite replication.cfg when a source is missing or has moved.
# Read the two stores independently and reuse only the pure state helpers.
PVE_REPLICATION = r"""
PVE::Cluster::cfs_update(1);
my $local = PVE::INotify::nodename();
my $jobs = PVE::ReplicationConfig->new()->{ids};
my $states = PVE::ReplicationState::read_state();
my $guests = PVE::Cluster::get_vmlist()->{ids};
my @rows;
for my $id (sort keys %$jobs) {
    my $cfg = $jobs->{$id};
    my $vm = $guests->{$cfg->{guest}};
    next unless $cfg->{type} eq 'local' && $vm && $vm->{node} eq $local;
    my $source = $cfg->{source} // $local;
    my $state = $source eq $local ? PVE::ReplicationState::extract_job_state($states,$cfg) : {};
    my $pid = $state->{pid};
    my $running = $pid && $state->{ptime} && PVE::ProcFSTools::check_process_running($pid,$state->{ptime});
    my $calendar = $cfg->{schedule} || '*/15';
    my $next;
    if (!$cfg->{disable} && !$cfg->{remove_job} && $source eq $local &&
        $cfg->{target} ne $local && !$state->{fail_count}) {
        $next = eval {
            PVE::CalendarEvent::compute_next_event(PVE::CalendarEvent::parse_calendar_event($calendar),
                                                 $state->{last_try} || 0);
        };
    }
    push @rows, { id=>$id, type=>'local', guest=>$cfg->{guest}, source=>$local,
                  target=>($source eq $local ? $cfg->{target} : undef),
                  last_sync=>$state->{last_sync}, fail_count=>$state->{fail_count},
                  pid=>($running ? $pid : undef), schedule=>$calendar, next_sync=>$next,
                  disable=>($cfg->{disable} || $cfg->{remove_job}),
                  status_unknown=>($source ne $local || $cfg->{target} eq $local) };
}
print JSON::PP::encode_json(\@rows);
"""


def native(runner, node, guests):
    raw = json.loads(runner(['/usr/bin/perl','-MPVE::ReplicationConfig','-MPVE::ReplicationState',
                             '-MJSON::PP','-e',PVE_REPLICATION]))
    if not isinstance(raw, list) or len(raw)>500:
        raise ValueError('invalid PVE replication records')
    result = []
    for row in raw:
        if row.get('type') != 'local' or not isinstance(row.get('id'), str) or not re.fullmatch(r'[0-9]+-[0-9]+',row['id']):
            continue
        vmid = int(row['id'].split('-')[0])
        if str(row.get('guest', vmid)) != str(vmid):
            raise ValueError('native job identity mismatch')
        source = matches(row.get('source'), NODE)
        # The native node-scoped list is normally source-scoped. Where a source
        # field is missing, only bind a guest when its config is local.
        guest = next((g['id'] for g in guests if g['vmid']==vmid), None)
        if source and source != node:
            guest = None
        last = epoch(row.get('last_sync'))
        result.append(dict(id='pvesr/'+row['id'],engine='pvesr',origin='native-pve',
            source_node=source or (node if guest else None),target_node=matches(row.get('target'),NODE),
            guest=guest, vmid=vmid, schedule=matches(row.get('schedule','*/15'),SCHEDULE),
            next_run=None if row.get('disable') else epoch(row.get('next_sync'),future=True),
            state='running' if row.get('pid') else 'failed' if row.get('fail_count') or row.get('error')
                  else 'disabled' if row.get('disable') else None if row.get('status_unknown') else 'idle',
            last_success=last, success_evidence='native-last-sync' if last else None,
            verified_guest=guest if last else None))
    return result


def unit_commands(root, unit, text):
    variants = {}
    unit_stem = unit.removesuffix('.service')
    template = unit_stem.partition('@')[0] + '@.service.d' if '@' in unit_stem else None
    scopes = ['service.d', *(unit_stem[:index+1]+'.service.d'
                            for index,char in enumerate(unit_stem) if char=='-')]
    if template:
        scopes.append(template)
    scopes.append(unit+'.d')
    for scope in dict.fromkeys(scopes):
        for directory in ('usr/lib/systemd/system','run/systemd/system','etc/systemd/system'):
            folder = root/directory/scope
            try:
                files = list(folder.iterdir())
            except FileNotFoundError:
                continue
            for fragment in files:
                if fragment.suffix=='.conf':
                    variants[fragment.name] = fragment
    parts = [text]
    for name in sorted(variants):
        path = variants[name]
        if path.is_symlink() and path.resolve() == Path('/dev/null'):
            continue
        parts.append(read(path))
    commands = []
    section = None
    for part in parts:
        for raw in part.splitlines():
            line = raw.strip()
            if line.startswith('[') and line.endswith(']'):
                section = line
            if section in (None, '[Service]') and line.startswith('ExecStart='):
                command = line.partition('=')[2].strip()
                if command:
                    commands.append(command)
                else:
                    commands.clear()
    return commands


def scheduled(root, errors=None):
    """Yield literal direct commands. Environment expansion and shell wrappers stay unknown."""
    paths = [('etc/crontab','system-cron'),('var/spool/cron/crontabs/root','root-cron')]
    for directory, kind in (('etc/cron.d','system-cron'),('etc/systemd/system','systemd'),
                            ('run/systemd/system','systemd'),('usr/lib/systemd/system','systemd'),('etc/cron.hourly','@hourly'),
                            ('etc/cron.daily','@daily'),('etc/cron.weekly','@weekly'),
                            ('etc/cron.monthly','@monthly')):
        paths.extend((str(p.relative_to(root)),kind) for p in sorted((root/directory).glob('*'))[:700]
                     if p.is_file() and (kind!='systemd' or p.suffix=='.service'))
    unit_names = set()
    for name, origin in paths:
        if origin=='systemd' and Path(name).name in unit_names:
            continue
        try:
            path = root/name
            if name=='etc/cron.d/vzdump' and path.is_symlink() and os.readlink(path)=='/etc/pve/vzdump.cron':
                # Native PVE backup calendar, not an external ZFS engine.
                continue
            if origin=='systemd' and path.is_symlink():
                target = path.resolve(strict=True)
                if target == root/'dev/null' or target == Path('/dev/null'):
                    unit_names.add(path.name)
                    continue
                if not any(target.is_relative_to(root/base) for base in
                           ('etc/systemd/system','run/systemd/system','usr/lib/systemd/system')):
                    raise ValueError('Unrecognized service symlink')
                path = target
            text = read(path)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            if errors is not None:
                errors.append('external-schedule-unreadable')
            continue
        if origin=='systemd':
            unit = Path(name).name
            unit_names.add(unit)
            try:
                if unit=='bashclub-zsync@.service':
                    for timer in sorted((root/'etc/systemd/system/timers.target.wants').glob('bashclub-zsync@*.timer'))[:100]:
                        instance=timer.name[len('bashclub-zsync@'):-len('.timer')]
                        if re.fullmatch(r'[A-Za-z0-9_-]+',instance):
                            service=timer.name[:-6]+'.service'
                            for command in unit_commands(root, service, text):
                                yield command.replace('%i',instance), origin, service, None
                else:
                    for command in unit_commands(root, unit, text):
                        yield command, origin, unit, None
            except (OSError, ValueError):
                if errors is not None:
                    errors.append('external-drop-in-unreadable')
        elif origin.startswith('@'):
            for line in text.splitlines():
                yield line.strip(), 'periodic-cron', None, origin
        else:
            for line in text.splitlines():
                if not line.strip() or line.lstrip().startswith('#'):
                    continue
                split = line.split(None, 6 if origin=='system-cron' else 5)
                if split[0].startswith('@') and not split[0]=='@reboot':
                    parts = line.split(None, 2 if origin=='system-cron' else 1)
                    if len(parts)==(3 if origin=='system-cron' else 2):
                        yield parts[-1], origin, None, matches(parts[0],SCHEDULE)
                elif len(split)==(7 if origin=='system-cron' else 6):
                    when = ' '.join(split[:5])
                    if re.fullmatch(r'[0-9*/,-]+(?: [0-9*/,-]+){4}', when):
                        yield split[-1], origin, None, when


def direct_command(command, node):
    try:
        args = shlex.split(command, comments=True)
    except ValueError:
        return None
    if not args or any(arg in ('&&','||',';','&') or '`' in arg or '$' in arg for arg in args):
        return None
    engine = Path(args[0]).name
    if engine=='bashclub-zsync':
        if len(args)>2 and args[1]=='-c' and (len(args)==3 or re.fullmatch(r'\d*>>?',args[3])):
            path=args[2]
        elif len(args)==1 or re.fullmatch(r'\d*>>?',args[1]):
            path=DEFAULT_ZSYNC
        else:
            return None
        if re.fullmatch(r'/(?:etc|opt|root|srv)/[A-Za-z0-9_./-]+\.conf',path) and '..' not in Path(path).parts:
            return engine, path
    if engine=='syncoid':
        args = args[1:]
        idx = next((i for i,arg in enumerate(args) if re.fullmatch(r'\d*>>?',arg)),len(args))
        args=args[:idx]
        if len(args)>=2:
            src,dst = (zfs_endpoint(arg,node) for arg in args[-2:])
            if all(src) and all(dst):
                return engine, (src,dst)
    if engine=='zfs' and '|' in args:
        i=args.index('|')
        if i>=3 and len(args)>i+3 and args[1]=='send' and Path(args[i+1]).name=='zfs' and args[i+2] in ('receive','recv'):
            source, sep, snapshot = args[i-1].partition('@')
            dest=args[-1]
            if sep and re.fullmatch(r'[A-Za-z0-9_.:-]+',snapshot) and dataset(source) and dataset(dest):
                return 'zfs-send/receive', ((node,source),(node,dest))
    return None


def guest_for_source(guests, source):
    owners = [g for g in guests if any(d.get('dataset')==source for d in g.get('disks',[]))]
    return owners[0]['id'] if len(owners)==1 else None


def zsync(root, path, node, guests, datasets, evidence=None):
    cfg_path = root/path.lstrip('/')
    try:
        conf, mtime = evidence if evidence is not None else (fields(cfg_path), cfg_path.stat().st_mtime)
    except (OSError, ValueError):
        return None
    source = conf.get('source','').strip('"\'')
    host = node if source=='local' else matches(source.rsplit('@',1)[-1],NODE)
    target = dataset(conf.get('target','').strip('"\''))
    if not host or not target:
        return None
    user = matches(conf.get('run_as') or 'root',re.compile(r'[A-Za-z0-9_-]+'))
    ident = path.replace('/','_')
    state_path = root/'var/lib/bashclub-zsync'/(user or 'root')/ident
    last = None
    state = None
    verified = []
    try:
        record = fields(Path(str(state_path)+'.last'))
        if record.get('config')==path and (epoch(record.get('end')) or 0)>=mtime:
            state='failed' if record.get('rc','0')!='0' else 'idle'
            checkpoints = []
            for line in read(Path(str(state_path)+'.replicated')).splitlines():
                src, sep, raw = line.partition('\t')
                stamp=epoch(raw)
                if sep and dataset(src) and stamp and stamp>=mtime and target+'/'+src in datasets:
                    checkpoints.append((src,stamp))
            last=max((stamp for _, stamp in checkpoints),default=None)
            if host==node:
                proved={src for src,_ in checkpoints}
                for guest in guests:
                    disks = guest.get('disks',[])
                    if disks and all(d.get('dataset') in proved for d in disks):
                        verified.append(guest['id'])
    except (OSError, ValueError):
        pass
    return dict(engine='bashclub-zsync',origin='zsync-config',source_node=host,target_node=node,
                target=target,schedule=matches(conf.get('schedule','').strip('"\''),SCHEDULE),
                state=state,last_success=last,success_evidence='zsync-replicated' if last else None,
                verified_guests=verified,guest=verified[0] if len(verified)==1 else None)


def running_commands(root, node):
    commands=set()
    for proc in sorted((root/'proc').glob('[0-9]*'))[:4096]:
        if not proc.name.isdigit():
            continue
        try:
            # procfs reports size zero. Read bounded without exporting arguments.
            args=read(proc/'cmdline',4096).strip('\x00').split('\x00')
        except (OSError, ValueError):
            continue
        if args and Path(args[0]).name in ('bash','perl','sh') and len(args)>1:
            args=args[1:]
        detected=direct_command(shlex.join(args),node)
        if detected:
            commands.add(detected)
    return commands


def unit_evidence(runner, units):
    if not units:
        return {}
    names = sorted(set(units))[:100]
    timers = [unit[:-8]+'.timer' for unit in names]
    try:
        text = runner(['/usr/bin/systemctl','show','--no-pager',
                       '--property=Id,LoadState,ActiveState,SubState,Result,TimersCalendar,NextElapseUSecRealtime',
                       *names,*timers])
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    values = {}
    for block in text.strip().split('\n\n'):
        fields = dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        values[fields.get('Id')] = fields
    out = {}
    for unit,timer in zip(names,timers):
        service = values.get(unit,{})
        clock = values.get(timer,{})
        calendar = re.search(r'(?:^|[ {])OnCalendar=([^;}]+)',clock.get('TimersCalendar',''))
        schedule = matches(calendar[1].strip(),SCHEDULE) if calendar else None
        next_due = clock.get('NextElapseUSecRealtime','')
        out[unit] = (schedule,
                     next_due if clock.get('ActiveState')=='active' and re.fullmatch(
                         r'[A-Za-z0-9 .:+-]{8,80}',next_due) and next_due!='n/a' else None,
                     'failed' if service.get('Result') not in ('success','',None) else None)
    return out


def external_signature(root, configured=()):
    """Cover membership, identity and access changes, including restored mtimes."""
    entries = [root/name for name in ('etc/crontab','var/spool/cron/crontabs/root')]
    entries.extend(executable_paths(root))
    entries.extend(root/path.lstrip('/') for path in configured)
    directories = ('etc/cron.d','etc/cron.hourly','etc/cron.daily','etc/cron.weekly','etc/cron.monthly',
                   'etc/bashclub','etc/systemd/system','run/systemd/system','usr/lib/systemd/system',
                   'etc/systemd/system/timers.target.wants','opt')
    for name in directories:
        folder = root/name
        entries.append(folder)
        try:
            children = list(folder.iterdir())
        except FileNotFoundError:
            continue
        if name.startswith('opt'):
            entries.extend(p/'bashclub-zsync' for p in children if p.name.startswith('bashclub-zsync'))
        elif name.endswith('/system'):
            entries.extend(p for p in children if p.suffix in ('.service','.timer','.d'))
        else:
            entries.extend(children)
        if name.endswith('/system'):
            for child in children:
                if child.name.endswith('.d'):
                    try:
                        entries.extend(child.iterdir())
                    except FileNotFoundError:
                        continue
    if len(entries) > 16000:
        raise ValueError('external inventory signature limit')
    digest = hashlib.sha256()
    for path in sorted(set(entries)):
        digest.update(os.fsencode(path) + b'\0')
        try:
            entry = path.lstat()
            digest.update(repr((entry.st_ino, entry.st_dev, entry.st_uid, entry.st_gid,
                                entry.st_mode, entry.st_size, entry.st_ctime_ns)).encode())
            if stat.S_ISLNK(entry.st_mode):
                digest.update(os.fsencode(os.readlink(path)))
                try:
                    target = path.stat()
                    digest.update(repr((target.st_ino,target.st_dev,target.st_ctime_ns,
                                        target.st_mode,target.st_uid,target.st_gid)).encode())
                except FileNotFoundError:
                    digest.update(b'dangling')
        except FileNotFoundError:
            digest.update(b'missing')
    return digest.hexdigest()


def valid_static_cache(data):
    try:
        for (engine, target), origin, unit, schedule in data['commands']:
            if not isinstance(engine, str) or not isinstance(origin, str):
                return False
            if engine == 'bashclub-zsync':
                if not isinstance(target, str):
                    return False
            elif (len(target) != 2 or any(len(endpoint) != 2 or
                    not all(isinstance(part, str) for part in endpoint) for endpoint in target)):
                return False
        return (isinstance(data['commands'], list) and isinstance(data['engines'], list)
                and all(isinstance(engine, dict) for engine in data['engines'])
                and all(isinstance(conf, dict) and type(mtime) in (int,float)
                        for conf,mtime in data['configs'].values())
                and not data.get('errors'))
    except (TypeError, ValueError, KeyError, AttributeError):
        return False


def static_evidence(root, node, state):
    from management import save
    from observation import read_cache
    from zrm import VERSION
    path = state/'external-static-cache.json' if state is not None else None
    errors = []
    signature = None
    if path:
        try:
            previous = read_cache(path, limit=1_000_000) or {}
            configured = list(previous.get('configs', {})) if valid_static_cache(previous) else []
            signature = external_signature(root, configured)
            if (previous.get('key') == [VERSION, node, signature]
                    and valid_static_cache(previous)):
                return previous
        except (OSError, ValueError):
            errors.append('external-signature')
    configured = {'/'+str(config.relative_to(root))
                  for config in sorted((root/'etc/bashclub').glob('zsync*.conf'))[:100]}
    commands = []
    for command, origin, unit, schedule in scheduled(root, errors):
        if unit and unit.startswith('pve-zrm-'):
            continue
        if detected := direct_command(command,node):
            commands.append((detected,origin,unit,schedule))
            if detected[0]=='bashclub-zsync':
                configured.add(detected[1])
    configs = {}
    if path and signature:
        try:
            if signature != external_signature(root, list(previous.get('configs', {}))
                                               if valid_static_cache(previous) else []):
                errors.append('external-config-changed')
            signature = external_signature(root, configured)
        except (OSError, ValueError):
            errors.append('external-signature')
    for filename in sorted(configured):
        config = root/filename.lstrip('/')
        try:
            evidence = fields(config)
            configs[filename] = (
                {key:evidence[key] for key in ('source','target','run_as','schedule') if key in evidence},
                config.stat().st_mtime)
        except (OSError, ValueError):
            errors.append('external-config-unreadable')
    result = dict(key=[VERSION,node,signature], commands=commands, configs=configs,
                  engines=software(root), errors=sorted(set(errors)))
    if path and signature and not errors:
        try:
            if signature == external_signature(root, configured):
                save(path,result)
            else:
                result['errors'].append('external-config-changed')
        except (OSError, ValueError):
            result['errors'].append('external-cache-unavailable')
    return result


def no_native_replication(root):
    # Proxmox persists native definitions in pmxcfs. When pmxcfs is not
    # observable, retain the native read path so its failure can be reported.
    try:
        (root/'etc/pve/.members').stat()
    except OSError:
        return False
    try:
        (root/'etc/pve/replication.cfg').stat()
    except FileNotFoundError:
        return True
    except OSError:
        pass
    return False


def discover(runner, node, guests, datasets, legacy=(), legacy_disks=(), root=Path('/'), static_state=None):
    errors=[]
    try:
        rows=[] if static_state is not None and no_native_replication(root) else native(runner,node,guests)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        rows=[];errors.append('native-replication')
    running=running_commands(root,node)
    static = static_evidence(root,node,static_state)
    errors.extend(static.get('errors', []))
    configs = {name:(None,None) for name in static['configs']}
    commands = {}
    for (engine, target), origin, unit, schedule in static['commands']:
        if engine != 'bashclub-zsync':
            target = tuple(tuple(endpoint) for endpoint in target)
        if engine=='bashclub-zsync':
            prior_schedule, prior_unit = configs.get(target,(None,None))
            configs[target]=(schedule or prior_schedule,unit or prior_unit)
        else:
            key=(engine,target)
            row=commands.setdefault(key,dict(engine=engine,origin=origin,source_node=target[0][0],
                source=target[0][1],target_node=target[1][0],target=target[1][1],
                guest=guest_for_source(guests,target[0][1]) if target[0][0]==node else None,
                state='running' if key in running else None, unit=unit))
            if schedule is not None:
                row['schedule']=schedule
    units=unit_evidence(runner,[u for _,u in configs.values() if u]+
                        [row['unit'] for row in commands.values() if row.get('unit')])
    for path,(schedule,unit) in list(configs.items())[:100]:
        if row:=zsync(root,path,node,guests,datasets,static['configs'].get(path)):
            if ('bashclub-zsync',path) in running:
                row['state']='running'
            plan, due, failed=units.get(unit,(None,None,None))
            row['schedule']=schedule or plan or row['schedule']
            row['next_run_display']=due
            row['state']=row['state'] or failed
            rows.append(row)
    for row in list(commands.values())[:100]:
        plan, due, failed=units.get(row.pop('unit'),(None,None,None))
        row['schedule']=row.get('schedule') or plan
        row['next_run_display']=due
        row['state']=row['state'] or failed
        rows.append(row)
    for job in legacy:
        matching=[d for d in legacy_disks if d['job']==job['id']]
        if any(row['engine']==job['engine'] and row.get('target')==job['target'] for row in rows):
            continue
        guest=guest_for_source(guests,job['source']) if len(matching)==1 else None
        rows.append(dict(engine=job['engine'],origin='zrm-observation',source_node=node,target_node=node,
                         source=job['source'],target=job['target'],guest=guest,state=None))
    return rows,static['engines'],errors
