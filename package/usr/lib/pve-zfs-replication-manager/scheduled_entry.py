"""systemd launches native PVE tasks and waits for their result; no alternate engine path."""
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from operations import job_id
from management import STATE, save, safe_file, locked
from scheduler import DISPATCH_INTERVAL, DISPATCH_WINDOW, read_policy

def pvesh(args):
    cp=subprocess.run(['/usr/bin/pvesh',*args,'--output-format','json'],capture_output=True,text=True,timeout=60,check=True)
    if len(cp.stdout)>100000:raise ValueError('Task response too large')
    return json.loads(cp.stdout)

def run_scheduled(jid,node,invoke=pvesh,state=STATE,sleeper=time.sleep):
    jid=job_id(jid)
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,62}',node):raise ValueError('Invalid node')
    print('RC6 preview: scheduled replication disabled; no write authority',flush=True)
    return 0
    if not read_policy(state,jid).get('enabled'):return 0
    try:
        result=invoke(['create','/nodes/'+node+'/zfs-replication/start-scheduled','--request',json.dumps({'job':jid})])
        upid=result['upid']
        if not isinstance(upid,str) or not re.fullmatch(r'UPID:[A-Za-z0-9_:@.!-]+:',upid):raise ValueError('Invalid task ID')
        print('PVE task: '+upid,flush=True)
        deadline=time.monotonic()+2000
        while time.monotonic()<deadline:
            status=invoke(['get','/nodes/'+node+'/tasks/'+upid+'/status'])
            if status.get('status')=='stopped':
                print('PVE task result: '+str(status.get('exitstatus')),flush=True)
                if status.get('exitstatus')!='OK':raise ValueError('Native PVE task failed: '+str(status.get('exitstatus')))
                return 0
            sleeper(5)
        raise ValueError('Task monitoring timeout; inspect native PVE task')
    except Exception:
        if read_policy(state,jid).get('enabled'):
            from operations import Service
            from scheduler import Scheduler
            Scheduler(Service(state)).pause(jid,'task_dispatch_failed','systemd:root')
        raise

def run_bounded(jid, node, state=STATE, invoke=pvesh, sleeper=time.sleep):
    jid=job_id(jid)
    dispatch=state/'scheduled-dispatch.lock'
    progress=state/'schedule-progress'/(jid+'.json')
    safe_file(dispatch)
    with os.fdopen(os.open(dispatch,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),'r+') as lock:
        started=time.monotonic()
        while read_policy(state,jid).get('enabled'):
            reason='dispatcher'
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                reason='management'
                # The native task obtains the same management lock for its
                # entire run. This probe avoids dispatching into known work.
                with locked(state):
                    pass
            except BlockingIOError:
                fcntl.flock(lock,fcntl.LOCK_UN)
                remaining=DISPATCH_WINDOW-(time.monotonic()-started)
                if remaining<=0:
                    save(progress,{'state':'deferred','reason':reason,'time':int(time.time()),'next_check':None})
                    return 0
                delay=min(remaining,DISPATCH_INTERVAL)
                save(progress,{'state':'waiting','reason':reason,'time':int(time.time()),'next_check':int(time.time()+delay)})
                sleeper(delay)
                continue
            save(progress,{'state':'running','time':int(time.time())})
            try:
                result=run_scheduled(jid,node,invoke=invoke,state=state,sleeper=sleeper)
            except Exception:
                save(progress,{'state':'failed','time':int(time.time())})
                raise
            save(progress,{'state':'finished','time':int(time.time())})
            return result
        save(progress,{'state':'paused','time':int(time.time())})
        return 0


if __name__=='__main__':
    if os.geteuid()!=0 or sys.argv[2:] not in ([],['--bounded']) or len(sys.argv)<2:raise SystemExit('Scheduled entry requires root and one job ID')
    entry=run_bounded if sys.argv[2:] else run_scheduled
    raise SystemExit(entry(sys.argv[1],socket.gethostname().split('.')[0]))
