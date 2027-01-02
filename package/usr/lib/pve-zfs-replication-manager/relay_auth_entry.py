# SPDX-License-Identifier: AGPL-3.0-only
"""Line protocol for an isolated verifier. Private key provisioning is out of scope."""
import json
import signal
import subprocess
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import relay_auth as a
import relay_observer as o
from retention_contract import require
def timed(_signal,_frame):raise ValueError('local protocol timeout')
def line():
    b=sys.stdin.buffer.readline(a.MAX_BYTES+2)
    require(b.endswith(b'\n') and len(b)<=a.MAX_BYTES+1,'invalid local protocol line')
    return b[:-1]
def emit(obj):
    sys.stdout.buffer.write(a.canonical(obj)+b'\n');sys.stdout.buffer.flush()
def main(args):
    if args==['version']:
        emit({'schema':a.SCHEMA,'network':False,'write_authority':False,'signature_algorithm':'Ed25519'});return 0
    require(args==['enrollment'] or args==['session'],'usage: zrm relay-auth version|enrollment|session')
    signal.signal(signal.SIGALRM,timed);signal.alarm(165)
    d=a.decode(line())
    c=d['enrollment'];h=d['enrollment_sha256'];expected,_=a.enrollment(c,h)
    if args==['enrollment']:
        emit({'enrollment_sha256':expected,'pin_source':'caller','write_authority':False});return 0
    require(o.exact(d,('enrollment','enrollment_sha256','source_boot','receiver_boot')),'session scope')
    i=o.native_identity();book=a.ChallengeBook(i['boot_id'])
    # Caller's pin/boot information must originate from a trusted deployment
    # workflow; this process does not turn a supplied pin into approval.
    source=book.mint(c,expected,'source',d['source_boot'])
    receiver=book.mint(c,expected,'receiver',d['receiver_boot'])
    emit({'source':source,'receiver':receiver,'write_authority':False,'pin_source':'caller'})
    result=a.verify_pair(c,expected,book,line(),line())
    result['pin_source']='caller';result['write_authority']=False
    emit(result);return 0
if __name__=='__main__':
    try:sys.exit(main(sys.argv[1:]))
    except (ValueError,TypeError,KeyError,OSError,OverflowError,subprocess.SubprocessError) as exc:
        print(json.dumps({'status':'blocked','reason':str(exc)[:160],'write_authority':False}),file=sys.stderr);sys.exit(2)
