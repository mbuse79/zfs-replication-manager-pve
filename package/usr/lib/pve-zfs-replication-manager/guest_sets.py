"""Local ZFS guest recovery points with an explicit per-volume manifest."""
import hashlib
import re
import secrets
import subprocess
import tempfile
import time

from inventory import bounded_text
from management import Manager, OWNER, external_replication_present, locked, read_json, save
from vendor import guest_policy
from zrm import dataset_name

ZFS = '/usr/sbin/zfs'
ZPOOL = '/usr/sbin/zpool'
MIB = 1024 ** 2


def source_scope(kind, vmid, raw, storage):
    """Resolve each active storage reference or explain why the set is blocked."""
    options, sections = guest_policy.live_guest_config(raw)
    pools = guest_policy.storage_pools(storage)
    issues = []
    volumes = {}
    empty = []
    if sections or any(key in options for key in ('lock', 'hookscript', 'args', 'vmstate')):
        issues.append('CONFIG_SECTIONS_LOCK_OR_CUSTOM_EXECUTION')
    if options.get('template') == '1':
        issues.append('GUEST_TEMPLATE')
    keys = guest_policy.KEYS_VM if kind == 'qemu' else guest_policy.KEYS_LXC
    for key, value in options.items():
        if re.fullmatch(r'unused\d+', key):
            issues.append(key + ': UNUSED_VOLUME')
            continue
        if re.fullmatch(r'(?:hostpci|usb|virtiofs|serial|parallel|dev)\d+|lxc\..*|cicustom|affinity|ivshmem', key):
            issues.append(key + ': HOST_DEPENDENCY')
            continue
        if not keys.fullmatch(key):
            continue
        first, *flags = value.split(',')
        if kind == 'qemu' and 'media=cdrom' in flags:
            if first.removeprefix('file=') == 'none':
                empty.append(key)
            else:
                issues.append(key + (': CLOUD_INIT' if 'cloudinit' in first else ': ATTACHED_MEDIA'))
            continue
        if 'backup=0' in flags or 'shared=1' in flags:
            issues.append(key + ': EXCLUDED_OR_SHARED_VOLUME')
            continue
        volume = guest_policy.get_volid(value)
        prefix = 'vm-' if kind == 'qemu' else 'subvol-'
        if (not volume or volume[0] not in pools
                or not volume[1].startswith(f'{prefix}{vmid}-disk-')):
            issues.append(key + ': BIND_DEVICE_OR_NON_LOCAL_ZFS')
            continue
        dataset = dataset_name(pools[volume[0]] + '/' + volume[1])
        volumes[key] = {'dataset': dataset, 'volid': ':'.join(volume)}
    datasets = [disk['dataset'] for disk in volumes.values()]
    if not datasets or kind == 'lxc' and 'rootfs' not in volumes:
        issues.append('MISSING_REQUIRED_VOLUME')
    if len(datasets) != len(set(datasets)) or len(datasets) > 64:
        issues.append('DUPLICATE_OR_TOO_MANY_VOLUMES')
    if len({name.split('/')[0] for name in datasets}) > 1:
        issues.append('MULTIPLE_SOURCE_POOLS')
    return volumes, empty, issues


class GuestSets(Manager):
    def number(self, name, prop):
        return int(self.reader([ZFS, 'get', '-H', '-p', '-o', 'value', prop, name]).strip())

    def source(self, guest, consistency="stopped_atomic"):
        match = re.fullmatch(r'(qemu|lxc)/([1-9][0-9]{2,8})', guest or '')
        if not match:
            raise ValueError('Ungültiger Gast / Invalid guest')
        kind, vmid = match.groups()
        folder = 'qemu-server' if kind == 'qemu' else 'lxc'
        path = self.guest_root / folder / (vmid + '.conf')
        raw = bounded_text(path)
        storage = bounded_text(self.guest_root / 'storage.cfg')
        disks, empty, issues = source_scope(kind, vmid, raw, storage)
        report = self.inventory()
        if external_replication_present(report) or report.get('inventory_errors') or report.get('external_inventory_errors'):
            issues.append('EXTERNAL_ENGINE_OR_INCOMPLETE_INVENTORY')
        discovered = next((row for row in report['guests'] if row['id'] == guest), {})
        if any(other['guest'] == guest
               for other in report.get('management', {}).get('jobs', [])):
            issues.append('EXISTING_MANAGED_SOURCE')
        state = guest_policy.get_status('vm' if kind == 'qemu' else kind, vmid)
        if consistency == 'stopped_atomic':
            if state != 'stopped':
                issues.append('GUEST_MUST_BE_STOPPED')
        elif consistency == 'qga_filesystems':
            from guest_freeze import RUNTIME, agent
            if kind != 'qemu' or state != 'running':
                issues.append('RUNNING_QEMU_REQUIRED')
            else:
                options, _ = guest_policy.live_guest_config(raw)
                if (any('cache=unsafe' in options[key].split(',') for key in disks)
                        or any(flag in options.get('agent', '').split(',')
                               for flag in ('0', 'enabled=0', 'guest-fsfreeze=0', 'freeze-fs-on-backup=0'))):
                    issues.append('UNSAFE_DISK_CACHE_OR_FREEZE_DISABLED')
                if any(RUNTIME.glob(f'{vmid}-zrm-set-*')):
                    issues.append('QGA_THAW_REQUIRES_REVIEW')
                try:
                    if agent(vmid, 'fsfreeze-status') != 'thawed':
                        issues.append('QGA_MUST_REPORT_THAWED')
                except (OSError, ValueError, subprocess.SubprocessError):
                    issues.append('QGA_UNAVAILABLE')
        else:
            raise ValueError('Unknown consistency mode')
        if not discovered or not discovered.get('eligible'):
            issues.append('GUEST_INVENTORY_INCOMPLETE')
        for disk in disks.values():
            name = disk['dataset']
            disk['guid'] = self.property(name, 'guid')
            disk['type'] = self.property(name, 'type')
            disk['referenced'] = self.number(name, 'referenced')
            expected = 'volume' if kind == 'qemu' else 'filesystem'
            children = self.reader([ZFS, 'list', '-H', '-r', '-o', 'name', name]).splitlines()
            if (disk['type'] != expected or children != [name]
                    or any(self.property(name, prop) != expected_value for prop, expected_value in
                           (('encryption', 'off'), ('bashclub:zsync', '-'), ('bashclub:zsync-target', '-')))):
                issues.append(name + ': UNSUPPORTED_ZFS_DATASET')
        return {'guest': guest, 'disks': disks, 'empty_drives': empty, 'issues': issues,
                'config_sha256': hashlib.sha256(raw.encode()).hexdigest(),
                'consistency': consistency}, raw

    def directory(self, guest):
        if not re.fullmatch(r'(?:qemu|lxc)/[1-9][0-9]{2,8}', guest or ''):
            raise ValueError('Ungültiger Gast / Invalid guest')
        return self.state / 'guest-sets' / guest.replace('/', '-')

    def catalog(self, guest):
        return self.read_catalog(self.directory(guest))

    def restores(self, guest):
        return self.read_catalog(self.directory(guest) / 'restores')

    def read_catalog(self, folder):
        try:
            with locked(self.state):
                active = False
        except BlockingIOError:
            active = True
        rows = []
        for path in sorted(folder.glob('*.json'), reverse=True)[:100]:
            row = read_json(path)
            row.pop('config', None)
            if row['state'] in ('running', 'retiring') and not active:
                row['state'] = 'incomplete'
            rows.append(row)
        return rows

    def preview(self, guest, pool, consistency="stopped_atomic"):
        source, _ = self.source(guest, consistency)
        dataset_name(pool)
        if '/' in pool or pool in {disk['dataset'].split('/')[0] for disk in source['disks'].values()}:
            raise ValueError('Separater Zielpool erforderlich / Separate destination pool required')
        if self.reader([ZPOOL, 'list', '-H', '-o', 'health', pool]).strip() != 'ONLINE':
            source['issues'].append('DESTINATION_NOT_ONLINE')
        root = pool + '/zrm-set-' + guest.replace('/', '-')
        free = self.number(pool, 'available')
        history = self.catalog(guest)
        previous = next((row for row in history if row['state'] == 'complete'), None)
        latest = next((row for row in history if row['state'] != 'retired'), None)
        if latest and (latest['state'] != 'complete' or not previous or previous['target'] != root):
            source['issues'].append('INCOMPLETE_RUN_OR_CHANGED_TARGET')
        if previous:
            if (set(previous['disks']) != set(source['disks'])
                    or any(previous['disks'][slot]['guid'] != disk['guid']
                           for slot, disk in source['disks'].items())):
                source['issues'].append('CHANGED_DISK_SET')
        estimate = sum(disk['referenced'] for disk in source['disks'].values())
        if free < (64 * MIB if previous else estimate + 64 * MIB):
            source['issues'].append('INSUFFICIENT_SPACE')
        return dict(source, target=root, pool_guid=self.property(pool, 'guid'),
                    previous=previous['run'] if previous else None, input_bytes=estimate)

    def plan(self, data, actor):
        return self.new_plan('guest-set', actor, self.preview(data['guest'], data['pool'],
                                                           data.get('consistency', 'stopped_atomic')))

    def snapshot_guid(self, snapshot):
        name, label = snapshot.split('@')
        dataset_name(name)
        if not re.fullmatch(r'zrm-set-[0-9]+-[a-f0-9]{8}', label):
            raise ValueError('Ungültiger Snapshot / Invalid snapshot')
        guid = self.reader([ZFS, 'get', '-H', '-o', 'value', 'guid', snapshot]).strip()
        if not guid.isascii() or not guid.isdigit():
            raise ValueError('Ungültige Snapshot-GUID / Invalid snapshot GUID')
        return guid

    def transfer(self, snapshot, target, base, kind, mountpoint=None):
        send = [ZFS, 'send']
        if base:
            send.extend(['-i', base])
        send.append(snapshot)
        receive = [ZFS, 'receive', '-u']
        if not base and not mountpoint:
            receive.extend(["-o", "com.sun:auto-snapshot=false"])
        if not base and kind == 'filesystem':
            receive.extend(['-o', 'mountpoint=' + (mountpoint or 'none'),
                            '-o', 'canmount=' + ('on' if mountpoint else 'off')])
        receive.append(target)
        with tempfile.TemporaryFile() as errors:
            with subprocess.Popen(send, stdout=subprocess.PIPE, stderr=errors) as sender:
                try:
                    result = subprocess.run(receive, stdin=sender.stdout, stdout=errors,
                                            stderr=errors, timeout=1500)
                    sender.stdout.close()
                    if sender.wait(timeout=30) or result.returncode:
                        errors.seek(0)
                        raise ValueError(errors.read(8192).decode(errors='replace'))
                finally:
                    if sender.poll() is None:
                        sender.kill()

    def apply(self, token, actor):
        with locked(self.state):
            plan = self.consume(token, 'guest-set', actor)
            fresh = self.preview(plan['guest'], plan['target'].split('/')[0], plan['consistency'])
            # Byte estimates may change while the guest is idle; identities may not.
            for view in (plan, fresh):
                view.pop('input_bytes')
                for disk in view['disks'].values():
                    disk.pop('referenced')
            if fresh != plan or fresh['issues']:
                raise ValueError('Vorschau blockiert oder veraltet / Preview blocked or stale: '
                                 + ', '.join(fresh['issues']))
            return self.capture_set(fresh)

    def capture_set(self, plan):
        guest = plan['guest']
        consistency = plan["consistency"]
        current, config = self.source(guest, consistency)
        if current['issues'] or current['config_sha256'] != plan['config_sha256']:
            raise ValueError('Gastzustand geändert / Guest state changed')
        with self.native_lock(guest, online=consistency == "qga_filesystems"):
            source, config = self.source(guest, consistency)
            if source['issues'] or source['config_sha256'] != plan['config_sha256']:
                raise ValueError('Gastzustand geändert / Guest state changed')
            for slot, disk in source['disks'].items():
                if disk['guid'] != plan['disks'][slot]['guid']:
                    raise ValueError('Dataset-Identität geändert / Dataset identity changed')
            return self.capture_locked(plan, config)

    def native_lock(self, guest, online=False):
        from native_guest_lock import config_lock
        return config_lock(guest, online=online)

    def capture_locked(self, plan, config):
        guest, target = plan['guest'], plan['target']
        run = f'zrm-set-{time.time_ns()}-{secrets.token_hex(4)}'
        folder = self.directory(guest)
        record = folder / (run + '.json')
        previous = read_json(folder / (plan['previous'] + '.json')) if plan['previous'] else None
        row = dict(plan, run=run, state='running', config=config, started=int(time.time()))
        if len(config.encode()) > 64000:
            raise ValueError('Gastkonfiguration zu groß / Guest configuration too large')
        base = {}
        if previous:
            if self.property(target, OWNER) != guest or self.property(target, 'guid') != previous['target_guid']:
                raise ValueError('Zielidentität geändert / Destination identity changed')
            for slot, disk in previous['disks'].items():
                current = plan['disks'][slot]
                replica = target + '/' + slot
                source_snap = current['dataset'] + '@' + previous['run']
                target_snap = replica + '@' + previous['run']
                snapshots = self.reader([ZFS, 'list', '-H', '-r', '-t', 'snapshot',
                                         '-s', 'createtxg', '-o', 'name', replica]).splitlines()
                if (self.property(replica, 'guid') != disk['target_guid'] or not snapshots
                        or snapshots[-1] != target_snap
                        or self.number(replica, 'written@' + previous['run']) != 0
                        or self.snapshot_guid(source_snap) != disk['snapshot_guid']
                        or self.snapshot_guid(target_snap) != disk['snapshot_guid']):
                    raise ValueError('Gemeinsame Basis fehlt oder wurde verändert / Invalid shared base')
                base[slot] = source_snap
        save(record, row)
        try:
            if not previous:
                self.command([ZFS, 'create', '-o', 'mountpoint=none', '-o', 'canmount=off',
                              '-o', 'com.sun:auto-snapshot=false', '-o', OWNER + '=' + guest, target])
            row['target_guid'] = self.property(target, 'guid')
            snaps = {slot: disk['dataset'] + '@' + run for slot, disk in row['disks'].items()}
            if plan['consistency'] == 'qga_filesystems':
                from guest_freeze import service
                service(guest.split('/')[1], run, list(snaps.values()))
            else:
                self.command([ZFS, 'snapshot', *snaps.values()])
            for slot, disk in row['disks'].items():
                self.command([ZFS, 'hold', run, snaps[slot]])
                disk['snapshot_guid'] = self.snapshot_guid(snaps[slot])
            save(record, row)
            for slot, disk in row['disks'].items():
                replica = target + '/' + slot
                self.transfer(snaps[slot], replica, base.get(slot), disk['type'])
                if self.snapshot_guid(replica + '@' + run) != disk['snapshot_guid']:
                    raise ValueError('Snapshot-GUID stimmt nicht / Snapshot GUID mismatch')
                disk['target_guid'] = self.property(replica, 'guid')
                self.command([ZFS, 'hold', run, replica + '@' + run])
                save(record, row)
            for slot, disk in row['disks'].items():
                if (self.snapshot_guid(snaps[slot]) != disk['snapshot_guid']
                        or self.snapshot_guid(target + '/' + slot + '@' + run) != disk['snapshot_guid']):
                    raise ValueError('Snapshot-Gruppe unvollständig / Snapshot group incomplete')
            row['state'] = 'complete'
        except Exception as exc:
            row.update(state='incomplete', error=str(exc)[:1000])
            raise
        finally:
            row['ended'] = int(time.time())
            save(record, row)
        return {key: value for key, value in row.items() if key != 'config'}

    def restore_preview(self, guest, checkpoint, vmid, storage):
        if not isinstance(checkpoint, str) or not re.fullmatch(r'zrm-set-[0-9]+-[a-f0-9]{8}', checkpoint):
            raise ValueError('Ungültiger Sicherungsstand / Invalid recovery point')
        if not re.fullmatch(r'[1-9][0-9]{2,8}', str(vmid)) or not guest_policy.STORAGE_ID.fullmatch(storage):
            raise ValueError('Ungültige VMID oder Storage-ID / Invalid VMID or storage ID')
        row = read_json(self.directory(guest) / (checkpoint + '.json'))
        if row['state'] != 'complete' or self.property(row['target'], OWNER) != guest:
            raise ValueError('Stand unvollständig / Incomplete recovery point')
        if self.property(row['target'], 'guid') != row['target_guid']:
            raise ValueError('Replikatidentität geändert / Replica identity changed')
        if hashlib.sha256(row['config'].encode()).hexdigest() != row['config_sha256']:
            raise ValueError('Gesicherte Konfiguration verändert / Saved config changed')
        if external_replication_present(self.inventory()):
            raise ValueError('Externe Engine erkannt / External engine detected')
        self.reader(['/usr/bin/pvesh', 'get', '/cluster/nextid', '--vmid', str(vmid)])
        content = 'images' if guest.startswith('qemu/') else 'rootdir'
        storage_status = self.reader(['/usr/sbin/pvesm', 'status', '--storage', storage, '--content', content])
        if not any(line.split()[:3] == [storage, 'zfspool', 'active'] for line in storage_status.splitlines()):
            raise ValueError('ZFS-Storage auf diesem Knoten nicht aktiv / Local ZFS storage is inactive')
        storage_config = bounded_text(self.guest_root / 'storage.cfg')
        destinations = guest_policy.storage_pools(storage_config)
        pool = destinations.get(storage)
        if not pool or pool.split('/')[0] == row['target'].split('/')[0]:
            raise ValueError('Separater lokaler ZFS-Storage erforderlich / Separate local ZFS storage required')
        if self.reader([ZPOOL, 'list', '-H', '-o', 'health', pool.split('/')[0]]).strip() != 'ONLINE':
            raise ValueError('Zielpool nicht ONLINE / Destination pool not ONLINE')
        if self.property(pool, 'encryption') != 'off' or self.property(pool, 'bashclub:zsync') != '-':
            raise ValueError('Verschlüsseltes oder extern verwaltetes Ziel / Encrypted or externally managed destination')
        available = self.number(pool, 'available')
        options, _ = guest_policy.live_guest_config(row['config'])
        allow = set('arch cores memory swap ostype unprivileged features cpuunits cpulimit cmode console tty hostname '
                    'name sockets vcpus cpu machine bios boot bootdisk scsihw agent numa vga balloon tablet '
                    'kvm acpi hotplug'.split())
        config = {key: value for key, value in options.items() if key in allow}
        config['onboot'] = '0'
        disks = {}
        required = 64 * MIB
        for index, (slot, disk) in enumerate(row['disks'].items()):
            replica = row['target'] + '/' + slot
            snapshot = replica + '@' + checkpoint
            if (self.property(replica, 'guid') != disk['target_guid']
                    or self.snapshot_guid(snapshot) != disk['snapshot_guid']):
                raise ValueError('Replikatstand fehlt oder verändert / Replica point missing or changed')
            prefix = 'vm' if disk['type'] == 'volume' else 'subvol'
            leaf = f'{prefix}-{vmid}-disk-{index}'
            target = pool + '/' + leaf
            volid = storage + ':' + leaf
            if target in self.reader([ZFS, 'list', '-H', '-r', '-o', 'name', pool]).splitlines():
                raise ValueError('Zielvolume vorhanden / Destination volume exists')
            mountpoint = None
            if prefix == 'subvol':
                from pathlib import Path
                mountpoint = self.reader(['/usr/sbin/pvesm', 'path', volid]).strip()
                path = Path(mountpoint)
                if (not path.is_absolute() or '..' in path.parts or path.exists()
                        or any(item.is_symlink() for item in (path, *path.parents))):
                    raise ValueError('Zielpfad belegt oder ungültig / Occupied or invalid destination path')
            required += self.number(snapshot, 'referenced')
            flags = options[slot].partition(',')[2]
            config[slot] = volid + (',' + flags if flags else '')
            disks[slot] = dict(source=snapshot, target=target, type=disk['type'],
                               mountpoint=mountpoint, guid=disk['snapshot_guid'])
        if available < required:
            raise ValueError('Zielkapazität unzureichend / Insufficient destination capacity')
        return dict(guest=guest, checkpoint=checkpoint, vmid=str(vmid), storage=storage,
                    disks=disks, config=config, required_bytes=required,
                    pool_guid=self.property(pool.split('/')[0], 'guid'))

    def restore_plan(self, data, actor):
        full = self.restore_preview(data['guest'], data['checkpoint'], data['vmid'], data['storage'])
        config = full.pop('config')
        from management import encoded
        return self.new_plan('guest-set-restore', actor,
                             dict(full, config_sha256=hashlib.sha256(encoded(config)).hexdigest()))

    def restore_apply(self, token, actor):
        from management import encoded
        from native_guest_lock import config_lock
        with locked(self.state):
            plan = self.consume(token, 'guest-set-restore', actor)
            fresh = self.restore_preview(plan['guest'], plan['checkpoint'], plan['vmid'], plan['storage'])
            config = fresh.pop('config')
            if dict(fresh, config_sha256=hashlib.sha256(encoded(config)).hexdigest()) != plan:
                raise ValueError('Restore-Vorschau veraltet / Restore preview stale')
            kind = plan['guest'].split('/')[0]
            destination = kind + '/' + plan['vmid']
            run = 'restore-' + secrets.token_hex(12)
            record = self.directory(plan['guest']) / 'restores' / (run + '.json')
            row = dict(plan, restore=run, state='running')
            save(record, row)
            try:
                with config_lock(destination, restore=True) as configure:
                    for disk in row['disks'].values():
                        self.transfer(disk['source'], disk['target'], None, disk['type'], disk['mountpoint'])
                        snapshot = disk['target'] + '@' + plan['checkpoint']
                        if self.snapshot_guid(snapshot) != disk['guid']:
                            raise ValueError('Restore-GUID abweichend / Restored GUID mismatch')
                        disk['restored'] = True
                        save(record, row)
                    configure(config)
                row['state'] = 'complete'
            except Exception as exc:
                row.update(state='incomplete', error=str(exc)[:1000])
                raise
            finally:
                save(record, row)
            return row

    def retention_preview(self, guest, checkpoint):
        rows = [row for row in self.catalog(guest) if row['state'] != 'retired']
        row = next((row for row in rows if row['run'] == checkpoint), None)
        if not row or row['state'] != 'complete' or row in rows[:3] or row.get('pinned'):
            raise ValueError('Stand geschützt oder ungeeignet / Recovery point protected or ineligible')
        if any(item['state'] != 'complete' for item in rows):
            raise ValueError('Unvollständige Läufe prüfen / Review incomplete runs first')
        if external_replication_present(self.inventory()):
            raise ValueError('Externe Engine erkannt / External engine detected')
        if self.property(row['target'], OWNER) != guest or self.property(row['target'], 'guid') != row['target_guid']:
            raise ValueError('Zielidentität geändert / Destination identity changed')
        snaps = {}
        for slot, disk in row['disks'].items():
            replica = row['target'] + '/' + slot
            for dataset, guid in ((disk['dataset'], disk['guid']), (replica, disk['target_guid'])):
                snap = dataset + '@' + checkpoint
                if (self.property(dataset, 'guid') != guid
                        or self.snapshot_guid(snap) != disk['snapshot_guid']):
                    raise ValueError('Snapshot-Identität geändert / Snapshot identity changed')
                holds = self.reader([ZFS, 'holds', '-H', snap]).splitlines()
                if [line.split('	')[1] for line in holds] != [checkpoint]:
                    raise ValueError('Fremde oder fehlende Holds / External or missing holds')
                if self.reader([ZFS, 'get', '-H', '-o', 'value', 'clones', snap]).strip() != '-':
                    raise ValueError('Snapshot hat Klone / Snapshot has clones')
                snaps[snap] = disk['snapshot_guid']
        return dict(guest=guest, checkpoint=checkpoint, snapshots=snaps)

    def retention_plan(self, data, actor):
        return self.new_plan('guest-set-retire', actor, self.retention_preview(data['guest'], data['checkpoint']))

    def retire(self, token, actor):
        with locked(self.state):
            plan = self.consume(token, 'guest-set-retire', actor)
            guest, checkpoint = plan['guest'], plan['checkpoint']
            if plan != self.retention_preview(guest, checkpoint):
                raise ValueError('Vorschau veraltet / Preview stale')
            record = self.directory(guest) / (checkpoint + '.json')
            row = read_json(record)
            row.update(state='retiring', deleted=[])
            save(record, row)
            try:
                for snap, guid in plan['snapshots'].items():
                    if self.snapshot_guid(snap) != guid:
                        raise ValueError('Snapshot-Identität geändert / Snapshot identity changed')
                    self.command([ZFS, 'release', checkpoint, snap])
                    try:
                        self.command([ZFS, 'destroy', snap])
                    except Exception:
                        self.command([ZFS, 'hold', checkpoint, snap])
                        raise
                    row['deleted'].append(snap)
                    save(record, row)
                row['state'] = 'retired'
            except Exception as exc:
                row.update(state='incomplete', error=str(exc)[:1000])
                raise
            finally:
                save(record, row)
            return {'state': row['state'], 'deleted': row['deleted']}

    def pin(self, data, actor):
        guest, checkpoint = data.get('guest'), data.get('checkpoint')
        if (not isinstance(checkpoint, str) or not re.fullmatch(r'zrm-set-[0-9]+-[a-f0-9]{8}', checkpoint)
                or type(data.get('pinned')) is not bool):
            raise ValueError('Ungültige Schutzanfrage / Invalid protection request')
        with locked(self.state):
            record = self.directory(guest) / (checkpoint + '.json')
            row = read_json(record)
            if row['state'] != 'complete':
                raise ValueError('Stand unvollständig / Incomplete recovery point')
            row['pinned'] = data['pinned']
            save(record, row)
            self.audit('guest-set-protection', actor, checkpoint)
            return {'pinned': row['pinned']}
