"""Keep the native PVE config lock held across a Python operation."""
from contextlib import contextmanager
import json
from pathlib import Path
from select import select
import subprocess


@contextmanager
def config_lock(guest, restore=False, online=False):
    helper = Path(__file__).with_suffix('.pl')
    mode = 'restore' if restore else 'online' if online else 'capture'
    with subprocess.Popen(['/usr/bin/perl', str(helper), guest, mode], text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        failed = False
        try:
            if not select([process.stdout], [], [], 20)[0] or process.stdout.readline() != 'locked\n':
                raise ValueError('Native Gast-Sperre fehlt / Native guest lock unavailable')
            def configure(options):
                process.stdin.write(json.dumps(options) + '\n')
                process.stdin.flush()
                if not select([process.stdout], [], [], 20)[0] or process.stdout.readline() != 'configured\n':
                    raise ValueError('Native Gastkonfiguration ungeprüft / Native guest configuration unverified')

            yield configure
        except BaseException:
            failed = True
            raise
        finally:
            process.stdin.close()
            try:
                status = process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if status and not failed:
                raise ValueError('Native Gast-Sperre fehlgeschlagen / Native guest lock failed')
