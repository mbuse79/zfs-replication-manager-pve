# SPDX-License-Identifier: AGPL-3.0-only
"""Adapted from BuMaVory ZFS Manager universal.py (5751a957d376285285303b3dcbfb1aff69d7bd31)."""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import ssl
import subprocess
from urllib.parse import quote

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
STATE = Path('/var/lib/pve-zfs-replication-manager/integration-status.json')
UNITS = ('pve-zrm-reconcile.path', 'pve-zrm-reconcile.timer')
PACKAGES = ('pve-manager', 'pve-zfs-replication-manager')
LOCKS = ('/var/lib/dpkg/lock-frontend', '/var/lib/dpkg/lock')
INSTALLER_LOCK = '/run/lock/zfs-rm-installer.lock'
INTEGRATION_LOCK = '/run/lock/pve-zrm-integration.lock'


class Deferred(Exception):
    pass


@contextmanager
def package_guard():
    # Debian uses POSIX record locks. Retain ownership until writes and
    # activation finish, closing the race between probe and transaction.
    with ExitStack() as locks:
        try:
            fd = os.open(INSTALLER_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            locks.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise Deferred('installer_busy') from exc
        try:
            for name in LOCKS:
                fd = os.open(name, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
                locks.callback(os.close, fd)
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${Package}\t${Status}\n', *PACKAGES],
                                    capture_output=True, text=True, env=ENV, timeout=10)
            expected = sorted(p + '\tinstall ok installed' for p in PACKAGES)
            if result.returncode or sorted(result.stdout.splitlines()) != expected:
                raise Deferred('package_unconfigured')
        except (OSError, subprocess.SubprocessError) as exc:
            raise Deferred('package_busy') from exc
        yield


def request(endpoint):
    """Run the installer-style authenticated probe without exposing the ticket."""
    node = socket.gethostname().split('.')[0]
    cert = Path('/etc/pve/local/pveproxy-ssl.pem')
    if not cert.is_file():
        cert = Path('/etc/pve/local/pve-ssl.pem')
    pem = cert.read_text().split('-----END CERTIFICATE-----', 1)[0] + '-----END CERTIFICATE-----'
    expected = ssl.PEM_cert_to_DER_cert(pem)
    ticket = subprocess.run(['/usr/bin/perl', '-MPVE::AccessControl', '-e',
                             'print PVE::AccessControl::assemble_ticket(q(root@pam))'],
                            env=ENV, check=True, capture_output=True, text=True, timeout=10).stdout
    if not re.fullmatch(r'PVE:[A-Za-z0-9@.:+/=_-]+', ticket):
        raise ValueError('Invalid local PVE ticket')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with_connection = http.client.HTTPSConnection('127.0.0.1', 8006, context=context, timeout=15)
    try:
        with_connection.connect()
        if with_connection.sock.getpeercert(binary_form=True) != expected:
            raise ValueError('Local PVE TLS certificate differs')
        with_connection.request('GET', f'/api2/json/nodes/{node}/zfs-replication/{endpoint}',
                                headers={'Cookie': 'PVEAuthCookie=' + quote(ticket, safe='')})
        response = with_connection.getresponse()
        return response.status, response.reason, response.read(9_000_000)
    finally:
        with_connection.close()


def activation_ready():
    def active_state(service):
        result = subprocess.run(['/usr/bin/systemctl', 'show', '-p', 'ActiveState',
                                 '--value', service], check=True, capture_output=True,
                                text=True, timeout=5, env=ENV)
        return result.stdout.strip()

    # ZFSM probes Debian's locks and then releases them before repairing. We
    # already hold those locks, so defer if its service could have passed the
    # probe before us. A later ZFSM run will see our Debian locks.
    if active_state('pve-zfs-manager-reconcile.service') in ('activating', 'active', 'deactivating', 'reloading'):
        raise Deferred('zfsm_busy')
    if any(active_state(service) != 'active' for service in ('pvedaemon.service', 'pveproxy.service')):
        raise Deferred('pve_services_pending')


def activate(installer, verify=True):
    for path in (installer.api, installer.nodes):
        subprocess.run(['/usr/bin/perl', '-c', str(path)], env=ENV, check=True, timeout=15)
    for service in ('pvedaemon', 'pveproxy'):
        supported = subprocess.run(['/usr/bin/systemctl', 'show', '-p', 'CanReload', '--value', service],
                                   capture_output=True, text=True, timeout=5, check=True)
        operation = 'reload' if supported.stdout.strip() == 'yes' else 'restart'
        subprocess.run(['/usr/bin/systemctl', operation, service], check=True, timeout=25)
    if verify:
        from zrm import VERSION
        import time
        for attempt in range(4):
            code, _, raw = request('activation')
            if code == 200 and json.loads(raw).get('data') == {
                'node': socket.gethostname().split('.')[0], 'version': VERSION,
            }:
                return
            if attempt < 3:
                time.sleep(2)
        raise ValueError(f'Authenticated activation check failed (HTTP {code})')


def status(path=STATE, include_units=True):
    try:
        from management import read_json
        result = read_json(path)
        if not isinstance(result, dict):
            raise ValueError('Invalid reconciliation status')
    except FileNotFoundError:
        result = {'state': 'not_checked'}
    except (OSError, ValueError):
        result = {'state': 'status_unreadable'}
    if include_units:
        units = {}
        for unit in UNITS:
            try:
                result_unit = subprocess.run(['/usr/bin/systemctl', 'is-active', unit],
                                             capture_output=True, text=True, timeout=2)
                units[unit] = result_unit.stdout.strip() if result_unit.returncode == 0 else 'inactive'
            except (OSError, subprocess.SubprocessError):
                units[unit] = 'unknown'
        result['units'] = units
        from suite_versions import versions
        result['suite_versions'] = versions()
    return result


def verified_fingerprint(installer):
    """Fingerprint current bytes and metadata, not markers or mtimes alone."""
    anchor = ['/proc/sys/kernel/random/boot_id', '/var/lib/dpkg/status']
    paths = [Path(name) for name in anchor]
    paths.extend(sorted(p for p in installer.source.rglob('*')
                        if '__pycache__' not in p.parts and p.is_file()))
    paths.extend((installer.gui, installer.nodes, installer.api, installer.state,
                  installer.onboarding))
    fingerprint = hashlib.sha256()
    for path in paths:
        installer.validate(path)
        fingerprint.update(os.fsencode(path) + b'\0')
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            fingerprint.update(b'missing\0')
            continue
        with os.fdopen(fd, 'rb') as stream:
            def identity(meta):
                return (meta.st_dev, meta.st_ino, meta.st_uid, meta.st_gid, meta.st_mode,
                        meta.st_size, meta.st_ctime_ns, meta.st_mtime_ns)

            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError('Unsupported integration fingerprint file')
            fingerprint.update(repr(identity(before)).encode() + b'\0')
            fingerprint.update(hashlib.file_digest(stream, 'sha256').digest())
            if identity(path.lstat()) != identity(before):
                raise ValueError('Concurrent integration change during validation')
    return fingerprint.hexdigest()


def reconcile(installer, precheck, retry=False):
    from management import save
    path = installer.state.with_name(STATE.name)
    report = status(path, include_units=False)
    now = datetime.now(timezone.utc).isoformat()
    report['last_attempt'] = now
    repairing = False

    def fingerprint():
        hashes = []
        for item in (installer.gui, installer.nodes, installer.api, installer.state):
            installer.validate(item)
            hashes.append(hashlib.sha256(item.read_bytes()).hexdigest() if item.exists() else '-')
        return hashes
    try:
        with package_guard(), open(INTEGRATION_LOCK, 'a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            installer.validate(installer.state)
            owner = json.loads(installer.state.read_text())
            if owner.get('installed') is not True or not re.fullmatch(
                r'[a-f0-9]{64}', owner.get('api_sha256') or '',
            ):
                raise ValueError('Missing registered ZFS RM ownership')
            if not retry and report.get('failed_fingerprint') and report['failed_fingerprint'] == fingerprint():
                return report
            checked = verified_fingerprint(installer)
            if not retry and report.get('verified_fingerprint') == checked:
                action_lock = installer.state.parent / 'management.lock'
                installer.validate(action_lock)
                with ExitStack() as guard:
                    if action_lock.exists():
                        fd = os.open(action_lock, os.O_RDONLY | os.O_NOFOLLOW)
                        guard.callback(os.close, fd)
                        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    report.update(state='ok', last_check=now, error_code=None)
                save(path, report)
                return report
            report.pop('verified_fingerprint', None)
            precheck()
            old, new = installer.plan()
            repairing = any(old[p] != new[p] for p in old)
            if checked != verified_fingerprint(installer):
                raise ValueError('Concurrent integration change before application')
            if repairing:
                activation_ready()
            try:
                result = installer.apply(activate=activate, planned=(old, new))
            except BlockingIOError:
                raise
            except Exception:
                report['failed_fingerprint'] = fingerprint()
                raise
            if not repairing:
                if checked != verified_fingerprint(installer):
                    raise ValueError('Concurrent integration change after validation')
                report['verified_fingerprint'] = checked
            report.pop('failed_fingerprint', None)
            report.update(state='ok', last_check=now, error_code=None)
            if result['changed']:
                report.update(last_repair=now, repair_result='ok', backup=result['backup'])
            save(path, report)
        return report
    except (Deferred, BlockingIOError) as exc:
        report['state'] = str(exc) if isinstance(exc, Deferred) else 'integration_busy'
        save(path, report)
        return report
    except Exception:
        report.pop('verified_fingerprint', None)
        report['error_code'] = 'activation_or_write_failed' if repairing else 'compatibility_or_ownership_failed'
        report['state'] = 'repair_failed' if repairing else 'check_failed'
        if repairing:
            report.update(last_repair=now, repair_result='failed')
        save(path, report)
        raise
