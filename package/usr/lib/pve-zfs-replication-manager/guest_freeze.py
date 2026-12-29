"""Run a short QGA snapshot transaction with an independent systemd thaw hook."""
from pathlib import Path
import os
import re
import subprocess
import sys
import time

PYTHON = '/usr/bin/python3'
HELPER = str(Path(__file__).resolve())
RUNTIME = Path('/run/zrm-qga')
MONITOR = r'''
use JSON::PP;
my ($id, $command) = @ARGV;
my $res = PVE::QemuServer::Monitor::mon_cmd($id, "guest-$command", timeout => 10);
print JSON::PP->new->allow_nonref->encode($res);
'''


def agent(vmid, command):
    import json
    result = subprocess.run(['/usr/bin/perl', '-MPVE::QemuServer::Monitor', '-e',
                             MONITOR, vmid, command], capture_output=True, text=True,
                            check=True, timeout=20)
    return json.loads(result.stdout)


def identity(vmid):
    try:
        pid = int(Path(f'/run/qemu-server/{vmid}.pid').read_text())
        if pid < 2:
            raise ValueError('Invalid QEMU PID')
        stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return f'{pid}:{stat[19]}'
    except FileNotFoundError:
        return None


def service(vmid, run, snapshots):
    cleanup = f'{PYTHON} -I {HELPER} thaw {vmid} {run}'
    subprocess.run(['/usr/bin/systemd-run', '--wait', '--collect', '--pipe',
                    '--unit=zrm-qga-' + run, '--property=Type=exec',
                    '--property=RuntimeMaxSec=90', '--property=TimeoutStopSec=180',
                    '--property=ExecStopPost=' + cleanup,
                    PYTHON, '-I', HELPER, 'capture', vmid, run, *snapshots],
                   check=True, stdin=subprocess.DEVNULL)


def capture(vmid, marker, snapshots):
    process = identity(vmid)
    if not process or agent(vmid, 'fsfreeze-status') != 'thawed':
        raise ValueError('QGA unavailable or filesystem already frozen')
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    with marker.open('x') as stream:
        stream.write(process)
    count = agent(vmid, 'fsfreeze-freeze')
    if type(count) is not int or count < 1 or agent(vmid, 'fsfreeze-status') != 'frozen':
        raise ValueError('QGA did not confirm a filesystem freeze')
    if identity(vmid) != process:
        raise ValueError('QEMU instance changed before snapshot')
    subprocess.run(['/usr/sbin/zfs', 'snapshot', *snapshots], check=True, timeout=20)
    if identity(vmid) != process or agent(vmid, 'fsfreeze-status') != 'frozen':
        raise ValueError('QGA freeze did not cover the snapshot transaction')


def thaw(vmid, marker):
    if not marker.exists():
        return
    process = marker.read_text()
    for _ in range(4):
        if identity(vmid) != process:
            marker.unlink()
            return
        try:
            # Always issue thaw after an attempted freeze, even if its reply was lost.
            agent(vmid, 'fsfreeze-thaw')
            if agent(vmid, 'fsfreeze-status') == 'thawed':
                marker.unlink()
                return
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f'QGA thaw VM {vmid}: {exc}', file=sys.stderr, flush=True)
        time.sleep(1)
    raise RuntimeError(f'QGA thaw unconfirmed for VM {vmid}. Recovery marker: {marker}')


def main(args):
    operation, vmid, run, *snapshots = args
    if (os.geteuid() != 0 or not re.fullmatch(r'[1-9][0-9]{2,8}', vmid)
            or not re.fullmatch(r'zrm-set-[0-9]+-[a-f0-9]{8}', run)):
        raise ValueError('Invalid QGA helper invocation')
    marker = RUNTIME / f'{vmid}-{run}'
    if operation == 'capture' and snapshots and all(
            re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:/-]*@' + re.escape(run), name)
            for name in snapshots):
        capture(vmid, marker, snapshots)
    elif operation == 'thaw' and not snapshots:
        thaw(vmid, marker)
    else:
        raise ValueError('Invalid QGA helper operation')


if __name__ == '__main__':
    main(sys.argv[1:])
