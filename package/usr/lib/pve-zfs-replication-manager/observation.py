"""One background observation producer; GUI GET is cache-only and read-only.
Freshness is measured against the actual admitted monitor cadence and runtime
margin, never a 90-second cap on a five-minute producer.
"""
import fcntl,json,math,os,re,socket,stat,subprocess,time
from decimal import Decimal,ROUND_CEILING
from pathlib import Path
from management import STATE,safe_file,save
MAX_BYTES=8_000_000
GUI_MAX_AGE=420 # packaged 300s interval + 30s accuracy + 90s service timeout

def duration_seconds(raw):
 if raw=='0':return 0
 if not isinstance(raw,str) or not re.fullmatch(r'(?:[0-9]+(?:\.[0-9]+)?(?:us|ms|min|s|h|d)\s*)+',raw):raise ValueError('unknown systemd duration')
 factors={'us':Decimal('0.000001'),'ms':Decimal('0.001'),'s':Decimal(1),'min':Decimal(60),'h':Decimal(3600),'d':Decimal(86400)}
 t=sum((Decimal(n)*factors[u] for n,u in re.findall(r'([0-9]+(?:\.[0-9]+)?)(us|ms|min|s|h|d)',raw)),Decimal(0));return int(t.to_integral_value(rounding=ROUND_CEILING))
def monitor_cadence(runner=subprocess.run):
 unknown=dict(status='unknown',interval_seconds=None,accuracy_seconds=None,random_delay_seconds=None,service_timeout_seconds=None,freshness_limit_seconds=None)
 def show(unit,props,monotonic=False):
  x=runner(['/usr/bin/systemctl','show','--property='+','.join(props),'--',unit],capture_output=True,text=True,timeout=5,check=True,env={'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C'})
  if x.returncode!=0:raise ValueError('monitor property query failed')
  out={};entries=[]
  for line in x.stdout.splitlines():
   key,sep,value=line.partition('=')
   if not sep or key not in props:raise ValueError('unknown monitor property')
   if monotonic and key=='TimersMonotonic':
    if not value.strip():raise ValueError('empty monotonic timer entry')
    entries.append(value);continue
   if key in out:raise ValueError('duplicate monitor property')
   out[key]=value
  if monotonic:
   if not entries:raise ValueError('monitor timers missing')
   out['TimersMonotonic']=' '.join(entries)
   if 'TimersCalendar' not in out:
    # Native systemd suppresses empty calendar properties even with --all.
    # Confirm the specific queried property has no value before accepting omission.
    c=runner(['/usr/bin/systemctl','show','--property=TimersCalendar','--value','--',unit],capture_output=True,text=True,timeout=5,check=True,env={'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C'})
    if c.returncode!=0 or c.stdout.strip():raise ValueError('calendar not proven empty')
    out['TimersCalendar']=''
  if set(out)!=set(props):raise ValueError('monitor policy properties missing')
  return out
 try:
  t=show('pve-zrm-monitor.timer',('ActiveState','TimersMonotonic','TimersCalendar','AccuracyUSec','RandomizedDelayUSec'),monotonic=True)
  s=show('pve-zrm-monitor.service',('TimeoutStartUSec',))
  if t['ActiveState']!='active' or t['TimersCalendar']:return unknown
  # Each native timer entry is an independent structured record, possibly printed
  # on separate repeated-property lines. Reject duplicate kinds, unknown fields,
  # garbage suffixes and any schedule other than one OnUnitActive plus optional boot.
  raw=t['TimersMonotonic'].strip();records={}
  entry=re.compile(r'\{\s*(On[A-Za-z]+USec)=([^;{}]+?)\s*;\s*next_elapse=([^;{}]+?)\s*\}')
  while raw:
   m=entry.match(raw)
   if not m:raise ValueError('malformed monitor timer entry')
   kind,period,next_due=m.groups()
   if kind not in ('OnUnitActiveUSec','OnBootUSec') or kind in records:raise ValueError('unknown or duplicate monitor timer')
   records[kind]=duration_seconds(period.strip());duration_seconds(next_due.strip())
   raw=raw[m.end():].strip()
  if 'OnUnitActiveUSec' not in records:return unknown
  interval=records['OnUnitActiveUSec'];accuracy=duration_seconds(t['AccuracyUSec']);random=duration_seconds(t['RandomizedDelayUSec']);service=duration_seconds(s['TimeoutStartUSec'])
  if not (60<=interval<=3600 and 0<=accuracy<=120 and 0<=random<=120 and 1<=service<=180):return unknown
  return dict(status='verified',interval_seconds=interval,accuracy_seconds=accuracy,random_delay_seconds=random,service_timeout_seconds=service,freshness_limit_seconds=interval+accuracy+random+service)
 except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):return unknown

def checked_policy(p):
 keys={'status','interval_seconds','accuracy_seconds','random_delay_seconds','service_timeout_seconds','freshness_limit_seconds'}
 if not isinstance(p,dict) or set(p)!=keys:return None
 if p['status']!='verified' or any(type(p[k]) is not int for k in keys-{'status'}):return None
 i,a,r,s=(p[k] for k in ('interval_seconds','accuracy_seconds','random_delay_seconds','service_timeout_seconds'))
 return p if 60<=i<=3600 and 0<=a<=120 and 0<=r<=120 and 1<=s<=180 and p['freshness_limit_seconds']==i+a+r+s else None

def read_cache(path,limit=MAX_BYTES):
 try:
  safe_file(path);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
  with os.fdopen(fd,'rb') as stream:
   meta=os.fstat(stream.fileno())
   if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.geteuid() or meta.st_mode&0o077:return None
   raw=stream.read(limit+1)
   if len(raw)<=limit:
    value=json.loads(raw)
    if isinstance(value,dict):return value
 except (OSError,ValueError):pass
 return None

def busy_readonly(path):
 try:
  safe_file(path);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
  try:
   st=os.fstat(fd)
   if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:return False
   try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB);return False
   except BlockingIOError:return True
  finally:os.close(fd)
 except (OSError,ValueError):return False

def collect_status(background=False,state=STATE,collector=None,cadence_reader=monitor_cadence):
 from alarms import AlarmStore
 from zrm import VERSION,collect
 state=Path(state);collector=collector or collect;path=state/'observation-cache.json';lock=state/'observation.lock';node=socket.gethostname().split('.')[0];boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 def cached():
  entry=read_cache(path) or {};report=entry.get('report')
  if (entry.get('boot')!=boot or not isinstance(report,dict) or report.get('node')!=node or report.get('version')!=VERSION or report.get('schema_version')!=1 or report.get('status') not in ('OK','UNKNOWN','WARNING','CRITICAL') or not isinstance(report.get('inventory_errors'),list) or not isinstance(report.get('events'),list) or not isinstance(report.get('summary'),dict) or type(entry.get('sampled')) not in (int,float) or not -10**12 < entry['sampled'] < 10**12):return None,None,None
  age=time.time()-entry['sampled'];return report,age,checked_policy(entry.get('monitor_policy'))
 def serve(report,age,policy,busy=False):
  if report is None:raise ValueError('Observation not yet available; waiting for background monitor')
  limit=policy['freshness_limit_seconds'] if policy else None;stale=limit is None or not math.isfinite(age) or age<0 or age>limit
  report['observation']=dict(cached=True,age_seconds=max(0,int(age)) if age==age and abs(age)<10**12 else None,stale=stale,busy=busy,interval_seconds=policy['interval_seconds'] if policy else None,freshness_limit_seconds=limit,cadence_verified=bool(policy))
  try:
   data=read_cache(state/'alarms.json',limit=2_000_000)
   if not isinstance(data,dict) or data.get('schema_version')!=1:raise ValueError('alarm cache unavailable')
   report['alarms']=AlarmStore(state).view(data);report['alarms']['overflow']=data.get('overflow',False);last=data.get('last_background');report['alarms']['background_fresh']=bool(limit is not None and type(last) is int and last>0 and 0<=time.time()-last<=limit)
  except (OSError,ValueError,TypeError,KeyError):report['alarms']={'available':False,'background_fresh':False}
  failed=any(isinstance(row,dict) and row.get('active') and row.get('kind')=='collector' for row in report['alarms'].get('incidents',[]))
  def mark(reason):
   if reason not in report['inventory_errors']:report['inventory_errors'].append(reason)
  if failed:mark('collector-failed')
  if stale or failed or report['alarms'].get('overflow') or not report['alarms'].get('background_fresh'):
   if report['status']=='OK':report['status']='UNKNOWN'
   if stale:mark('observation-cadence-unknown' if limit is None else 'observation-stale')
  return report
 # GUI never creates a directory/lock, runs collector/systemctl, or writes cache.
 # Producer writes cache atomically, so a descriptor read is a consistent old/new file.
 if not background:return serve(*cached(),busy=busy_readonly(lock))
 state.mkdir(mode=0o700,parents=True,exist_ok=True);safe_file(lock)
 with os.fdopen(os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+') as stream:
  deadline=time.monotonic()+45
  while True:
   try:fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB);break
   except BlockingIOError:
    if time.monotonic()>=deadline:raise ValueError('Observation lock timeout')
    time.sleep(.15)
  policy=checked_policy(cadence_reader());sampled=time.time();report=collector(alarm_background=True,static_state=state)
  report['observation']=dict(cached=False,age_seconds=max(0,int(time.time()-sampled)),stale=policy is None,busy=False,interval_seconds=policy['interval_seconds'] if policy else None,freshness_limit_seconds=policy['freshness_limit_seconds'] if policy else None,cadence_verified=bool(policy))
  if policy is None and report.get('status')=='OK':report['status']='UNKNOWN'
  if not report.get('alarms',{}).get('available'):return report
  try:
   if len(json.dumps(report,ensure_ascii=False).encode())<MAX_BYTES-1024:save(path,dict(boot=boot,sampled=sampled,report=report,monitor_policy=policy))
  except (OSError,ValueError):pass
  return report
