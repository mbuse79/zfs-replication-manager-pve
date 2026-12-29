# SPDX-License-Identifier: AGPL-3.0-only
"""Read only projection, never used by transfer, scheduler or retention."""
import json,os,re,stat,time
from pathlib import Path
DEFAULT=Path('/etc/pve/priv/zfsm-control/fleet-status.json')
def versions(path=DEFAULT,now=None):
    try:
        now=int(time.time()) if now is None else now
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:return None
            raw=f.read(2000001)
        if len(raw)>2000000:return None
        obj=json.loads(raw)
        stamp=obj['polled_at']
        if type(stamp)!=int or not 0<=now-stamp<540:return None
        nodes={}
        for r in obj['nodes']:
            n=r['node']
            if n in nodes or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9-]{0,62}',n):return None
            if r.get('reachable') is not True or 'zrm_version' not in r:return None
            v=[r.get('version'),r['zrm_version']]
            if any(x is not None and not re.fullmatch('[0-9][a-zA-Z0-9.+~:-]{0,80}',x) for x in v):return None
            nodes[n]={'zfsm':v[0],'zfsmr':v[1]}
        if not nodes or set(nodes)!={r['name'] for r in obj['cluster']['nodes']}:return None
        return {'observed_at':stamp,'nodes':nodes}
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):return None
