"""Fixed API entry point. Python -I ignores caller-controlled import paths."""
import sys
sys.dont_write_bytecode = True
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import json
if sys.argv[1:]==['--identity']:
    from version_identity import identity
    print(json.dumps(identity(),sort_keys=True))
    raise SystemExit(0)
from observation import collect_status
if len(sys.argv)==1:
    print(json.dumps(collect_status(),ensure_ascii=False))
else:
    from management import dispatch
    op=sys.argv[1]
    raw=sys.stdin.buffer.read(8193)
    if len(raw)>8192:raise ValueError('Request too large')
    request=json.loads(raw)
    try:
        result=dispatch(op,request['data'],request['actor'])
        print(json.dumps(result,ensure_ascii=False))
    except Exception as exc:
        if op in ('guest-set-catalog','plan-guest-set-schedule','plan-guest-set','plan-guest-set-restore','plan-guest-set-retire','pin-guest-set','plan-engine','plan-job','plan-repeat','plan-schedule','job-details','onboarding-seen','ack-alarm','alarm-rule','restore-catalog','plan-restore','checkpoint-catalog','pin-checkpoint','plan-retention'):
            print(json.dumps({'error':str(exc)[:1000]},ensure_ascii=False))
        else:
            print('FEHLER: '+str(exc)[:1000],flush=True)
            sys.exit(1)
