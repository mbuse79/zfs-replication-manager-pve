"""One private observation producer shared by the API and monitor."""
import fcntl
import json
import os
from pathlib import Path
import socket
import time

from management import STATE, safe_file, save

MAX_BYTES = 8_000_000
GUI_MAX_AGE = 90


def read_cache(path, limit=MAX_BYTES):
    try:
        safe_file(path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            meta = os.fstat(stream.fileno())
            if meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
                return None
            raw = stream.read(limit + 1)
        if len(raw) <= limit:
            value = json.loads(raw)
            if isinstance(value, dict):
                return value
    except (OSError, ValueError):
        pass
    return None


# The UI never infers write availability from an installed engine, a plan, or
# stale inventory. Re-evaluate the release-authority capability on every response,
# including cached inventory. This is informational; mutation handlers still
# enforce their own, potentially stronger, feature and resource authorization.
_RELEASE_FEATURES = {'engine', 'local-jobs', 'schedule', 'retention',
                     'restore', 'guest-sets', 'alarms'}


def _with_write_capabilities(report):
    report.pop('write_capabilities', None)
    empty = {'schema': 1, 'active': False, 'features': [],
             'reason': 'not-release-authorized'}
    try:
        from writer_authority import capabilities
        c = capabilities()
        if (isinstance(c, dict) and type(c.get('schema')) is int
                and c['schema'] == 1 and c.get('active') is True
                and isinstance(c.get('features'), list)
                and all(isinstance(x, str) and x in _RELEASE_FEATURES
                        for x in c['features'])):
            report['write_capabilities'] = {'schema': 1, 'active': True,
                    'features': sorted(set(c['features'])), 'reason': 'release-authorized'}
            return report
    except Exception:
        # Missing optional authority module, invalid proof or unavailable state
        # does not break the existing read-only status endpoint.
        pass
    report['write_capabilities'] = empty
    return report


def collect_status(background=False, state=STATE, collector=None):
    from alarms import AlarmStore
    from zrm import VERSION, collect

    collector = collector or collect
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = state / 'observation-cache.json'
    lock = state / 'observation.lock'
    safe_file(lock)
    node = socket.gethostname().split('.')[0]
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()

    def cached():
        entry = read_cache(path) or {}
        report = entry.get('report')
        if (entry.get('boot') != boot or not isinstance(report, dict)
                or report.get('node') != node or report.get('version') != VERSION
                or report.get('schema_version') != 1
                or report.get('status') not in ('OK','UNKNOWN','WARNING','CRITICAL')
                or not isinstance(report.get('inventory_errors'), list)
                or not isinstance(report.get('events'), list)
                or not isinstance(report.get('summary'), dict)
                or type(entry.get('sampled')) not in (int, float)):
            return None, None
        return report, time.time() - entry['sampled']

    def serve(report, age, busy=False):
        if report is None:
            raise ValueError('Observation not yet available')
        stale = age < 0 or age > GUI_MAX_AGE
        report['observation'] = {'cached': True, 'age_seconds': max(0, int(age)),
                                 'stale': stale, 'busy': busy}
        try:
            alarms = AlarmStore(state)
            with alarms.transaction(write=False) as data:
                report['alarms'] = alarms.view(data)
                report['alarms']['overflow'] = data.get('overflow',False)
        except (OSError, ValueError):
            report['alarms'] = {'available': False}
        failed = any(row.get('active') and row.get('kind') == 'collector'
                     for row in report['alarms'].get('incidents', []))
        if failed:
            report['inventory_errors'].append('collector-failed')
        if stale or failed or report['alarms'].get('overflow') or not report['alarms'].get('background_fresh'):
            if report['status'] == 'OK':
                report['status'] = 'UNKNOWN'
            if stale:
                report['inventory_errors'].append('observation-stale')
        return _with_write_capabilities(report)

    with os.fdopen(os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'r+') as stream:
        if not background:
            report, age = cached()
            if report is not None and 0 <= age <= GUI_MAX_AGE:
                return serve(report, age)
        # A cold API request has no fallback. Leave time within the Perl
        # handler's 55-second budget to serve the in-flight observation.
        deadline = time.monotonic() + (45 if background else 43 if report is None else 2)
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    if background:
                        raise ValueError('Observation lock timeout')
                    return serve(*cached(), busy=True)
                time.sleep(.15)
        if not background:
            report, age = cached()
            if report is not None and 0 <= age <= GUI_MAX_AGE:
                return serve(report, age)
        sampled = time.time()
        report = collector(alarm_background=background, static_state=state)
        report['observation'] = {'cached': False, 'age_seconds': max(0, int(time.time() - sampled)),
                                 'stale': False, 'busy': False}
        if not report.get('alarms', {}).get('available'):
            return _with_write_capabilities(report)
        try:
            if len(json.dumps(report, ensure_ascii=False).encode()) < MAX_BYTES - 1024:
                save(path, {'boot': boot, 'sampled': sampled, 'report': report})
        except (OSError, ValueError):
            pass
        return _with_write_capabilities(report)
