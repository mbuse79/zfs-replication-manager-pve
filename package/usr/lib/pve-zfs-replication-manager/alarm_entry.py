"""Read-only host inspection; only the manager's private alarm state is written."""
import sys
sys.dont_write_bytecode = True
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import json
import os
from alarms import AlarmStore
from observation import collect_status
if __name__=='__main__':
    if os.geteuid()!=0:raise SystemExit('Alarm collector requires root')
    try:
        report=collect_status(background=True)
        if not report['alarms'].get('available'):raise ValueError(report['alarms'].get('error','Alarm store unavailable'))
        print(json.dumps({'status':report['status'],'active':report['alarms']['active']}))
    except Exception as exc:
        try:AlarmStore().observe([{'kind':'collector','entity':'node','severity':'UNKNOWN','detail':str(exc)[:700]}],complete=False,background=False)
        except Exception:pass
        raise
