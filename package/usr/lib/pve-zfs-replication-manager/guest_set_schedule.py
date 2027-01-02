"""Explicit schedules for already-verified local guest backup sets."""
import time
from management import locked, read_json, save
from scheduler import CALENDARS

TIMER = 'pve-zrm-guest-sets.timer'


def policy_path(sets, guest):
    return sets.directory(guest) / 'schedule' / 'policy.json'


def policy(sets, guest):
    path = policy_path(sets, guest)
    return read_json(path) if path.exists() else {'enabled': False}


def scope(preview):
    return {key: preview[key] for key in ('guest', 'config_sha256', 'target', 'pool_guid')} | {
        'disks': {key: disk['guid'] for key, disk in preview['disks'].items()}
    }


def review(sets, data):
    guest = data['guest']
    previous = policy(sets, guest)
    minutes = data['minutes']
    if type(minutes) is not int or minutes not in {0, *CALENDARS}:
        raise ValueError('Intervall 0/15/30/60/180/360/720/1440 erforderlich / Select a supported interval')
    if not minutes:
        return dict(guest=guest, minutes=minutes, old=previous)
    preview = sets.preview(guest, data['pool'])
    if not preview['previous'] or preview['issues']:
        raise ValueError('Vollständigen manuellen Lauf bestätigen / Verify a manual run first')
    return dict(guest=guest, minutes=minutes, pool=data['pool'], old=previous, scope=scope(preview))


def plan(sets, data, actor):
    return sets.new_plan('guest-set-schedule', actor, review(sets, data))


def apply(sets, token, actor):
    with locked(sets.state):
        proposal = sets.consume(token, 'guest-set-schedule', actor)
        if proposal != review(sets, proposal):
            raise ValueError('Zeitplanvorschau veraltet / Schedule preview stale')
        guest = proposal['guest']
        minutes = proposal['minutes']
        path = policy_path(sets, guest)
        result = dict(proposal.get('old', {}), enabled=False)
        save(path, result)
        if minutes:
            sets.command(['/usr/bin/systemctl', 'enable', '--now', TIMER])
            result = dict(enabled=True, interval=minutes, pool=proposal['pool'], scope=proposal['scope'],
                          due=int(time.time()) + minutes * 60)
            save(path, result)
        sets.audit('guest-set-schedule', actor, guest)
        return result


def tick(sets):
    for path in sorted((sets.state / 'guest-sets').glob('*/schedule/policy.json')):
        try:
            with locked(sets.state):
                current = read_json(path)
                if not current['enabled'] or current['due'] > time.time():
                    continue
                guest = current['scope']['guest']
                try:
                    preview = sets.preview(guest, current['pool'])
                    if preview['issues'] or not preview['previous'] or scope(preview) != current['scope']:
                        raise ValueError('Autorisierter Umfang oder gemeinsame Basis verändert / Scheduled scope or base changed')
                    sets.capture_set(preview)
                    current['due'] = int(time.time()) + current['interval'] * 60
                except Exception as exc:
                    current.update(enabled=False, error=str(exc)[:1000])
                    print(current['error'], flush=True)
                save(path, current)
        except BlockingIOError:
            return


def pause_all(sets):
    # The package integration holds the management lock.
    for path in (sets.state / 'guest-sets').glob('*/schedule/policy.json'):
        current = read_json(path)
        if current.get('enabled'):
            save(path, dict(current, enabled=False, reason='package_remove'))
