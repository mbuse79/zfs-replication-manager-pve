#!/usr/bin/python3 -IB
# SPDX-License-Identifier: AGPL-3.0-only
"""Private offline candidate. Live mutations deliberately disabled."""
import argparse,fcntl,hashlib,io,json,os,re,subprocess as sp,sys,tarfile,time,tempfile
from pathlib import Path as P
PKG='pve-zfs-replication-manager'
REPO='mbuse79/zfs-replication-manager-pve'
M='pve-zfs-manager'
def need(x,msg):
 if not x:raise ValueError(msg)
def unique(pairs):
 d=dict(pairs);need(len(d)==len(pairs),'duplicate-key');return d
def sha(data):return hashlib.sha256(data).hexdigest()
def run(*a):
 return sp.check_output(a,stderr=sp.PIPE,timeout=25,env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
def read(f,limit):
 need(f.resolve()==f and f.is_file() and f.stat().st_size<=limit and f.stat().st_uid==0 and not f.stat().st_mode&0o022,'untrusted-or-missing-input')
 return f.read_bytes()
def installed(root,p):
 r=sp.run(['dpkg-query','--admindir='+str(root/'var/lib/dpkg'),'-W','-f=${Status}|${Version}',p],capture_output=True,text=True,timeout=5,env={'LC_ALL':'C','PATH':'/usr/bin'})
 if p==M and r.returncode==1 and not r.stdout and 'no packages found matching' in r.stderr:return None
 need(r.returncode==0 and r.stdout.startswith('install ok installed|'),'package-state')
 return r.stdout.split('|')[1]
def contents(deb):
 out={}
 with tarfile.open(fileobj=io.BytesIO(run('dpkg-deb','--fsys-tarfile',deb))) as t:
  for m in t:
   if not m.isfile():continue
   name=m.name.removeprefix('./')
   need(m.uid==m.gid==0 and m.mode&0o022==0 and name not in out,'payload-permissions')
   out[name]=(sha(t.extractfile(m).read()),m.mode)
 return out
def intact(root,expected):
 db=root/'var/lib/dpkg/info'
 owned=(db/(PKG+'.list')).read_text().splitlines()
 need(all(p.startswith('/') and '..' not in p.split('/') for p in owned),'ownership-path')
 need({k[1:] for k in owned if not (root/k[1:]).is_dir()}==set(expected),'ownership-drift')
 for k,want in expected.items():
  f=root/k
  need((sha(read(f,16<<20)),f.stat().st_mode&0o7777)==want,'payload-drift')
def policy_digest(root):
 out={}
 for name in ('etc/pve','lab-config/pve','etc/cron.d','etc/zsync','etc/bashclub','etc/systemd/system','var/lib/pve-zfs-replication-manager','var/lib/pve-zfs-manager','etc/pve-zfs-replication-manager','etc/pve-zfs-manager','usr/lib/systemd/system','usr/share/pve-manager','usr/share/perl5/PVE'):
  folder=root/name
  need(folder.resolve()==folder,'policy-path')
  if not folder.exists():continue
  for f in folder.rglob('*'):
   s=f.lstat();v=[s.st_mode,s.st_uid,s.st_gid]
   if f.is_symlink():v.append(os.readlink(f))
   elif f.is_file():v.append(sha(f.read_bytes()))
   else:need(f.is_dir(),'policy-type')
   out[str(f.relative_to(root))]=v
 return sha(json.dumps(out,sort_keys=True).encode())
def compare_payloads(tmp,root,d):
 old=contents(tmp/'old.deb');new=contents(tmp/'new.deb')
 stub='usr/lib/'+PKG+'/lab-version'
 if set(old)==set(new)=={stub}:return
 allowed={'usr/lib/'+PKG+'/'+x for x in ('dashboard.js','PVE/API2/ZFSReplicationManager.pm','zrm.py','mr_update.py')}
 changed={k for k in set(old)|set(new) if old.get(k)!=new.get(k)}
 need(changed==allowed and set(new)-set(old)=={'usr/lib/'+PKG+'/mr_update.py'} and not set(old)-set(new),'unexpected-payload-change')
 need(d['previous']=='0.9.0~preview6' and d['version']=='0.9.1~preview7','unreviewed-route')
 if d['installed']==d['previous']:
  extra=root/'usr/lib'/PKG/'mr_update.py'
  need(not extra.exists() and not extra.is_symlink(),'file-collision')
 intact(root,old if d['installed']==d['previous'] else new)
def validate(deb,v,lab):
 fields=run('dpkg-deb','-f',deb,'Package','Version','Architecture').decode().splitlines()
 need(fields==['Package: '+PKG,'Version: '+v,'Architecture: all'],'wrong-deb')
 for flag in ['--ctrl-tarfile','--fsys-tarfile']:
  with tarfile.open(fileobj=io.BytesIO(run('dpkg-deb',flag,deb))) as t:
   files=set()
   for member in t:
    k=member.name.removeprefix('./')
    need(not k.startswith('/') and '..' not in k.split('/') and not member.mode&0o6000,'unsafe-path')
    if member.isdir():continue
    need(member.isfile() and k not in files,'unsafe-member');files.add(k)
    if flag=='--ctrl-tarfile':need(k in ('control','md5sums'),'maintainer-script-or-trigger')
    else:need((lab and (k in ('usr/sbin/zrm','usr/sbin/pve-zrm') or k.startswith('usr/lib/systemd/system/pve-zrm-'))) or k.startswith('usr/lib/'+PKG+'/') or k.startswith('usr/share/doc/'+PKG+'/'),'outside-product')

def blocked(current,channel,state,available=None):
 return dict(installed=current,channel=channel,verified=False,allowed=False,state=state,available=available)
def release_page():
 # Fixed public endpoint only. No redirect, credentials, proxy, asset fetch or user-supplied URL.
 import http.client
 c=http.client.HTTPSConnection('api.github.com',timeout=6)
 try:
  path='/repos/'+REPO+'/releases?per_page=100'
  c.request('GET',path,headers={'Accept':'application/vnd.github+json','User-Agent':'BuMaVory-ZFSMR'})
  r=c.getresponse()
  need(r.status==200 and r.getheader('Content-Type','').split(';')[0]=='application/json','catalog-http')
  need('rel="next"' not in r.getheader('Link',''),'incomplete-page')
  raw=r.read(2000001);need(len(raw)<=2000000,'catalog-size')
  return json.loads(raw,object_pairs_hook=unique)
 finally:c.close()
def catalog(current,channel,fetch):
 try:
  releases=fetch()
  need(type(releases) is list and len(releases)<=100,'catalog')
  versions=[]
  seen=set()
  for row in releases:
   need(type(row['draft']) is bool and type(row['prerelease']) is bool and type(row['id']) is int,'release-schema')
   need(row['url']=='https://api.github.com/repos/'+REPO+'/releases/'+str(row['id']),'catalog-origin')
   if row['draft'] or row['prerelease']!=(channel=='preview'):continue
   tag=row['tag_name']
   m=re.fullmatch(r'v?([0-9]+\.[0-9]+\.[0-9]+)(?:[-~](rc|preview)([0-9]+))?',tag)
   need(m and bool(m[2])==(channel=='preview'),'catalog-version')
   v=tag.removeprefix('v')
   need(v not in seen and len(v)<=80,'release-duplicate-or-length')
   seen.add(v)
   rc=sp.run(['/usr/bin/dpkg','--compare-versions',v,'gt',current],timeout=3).returncode
   need(rc in (0,1),'version-error')
   if rc==0:
    if versions:
     newer=sp.run(['/usr/bin/dpkg','--compare-versions',v,'gt',versions[0]],timeout=3).returncode
     need(newer in (0,1),'version-error')
     if newer==0:versions[0]=v
    else:versions.append(v)
  if not versions:return blocked(current,channel,'no-stable' if channel=='stable' else 'no-preview')
  # A release listing never authorizes or infers a migration.
  return blocked(current,channel,'unsuitable-preview' if channel=='preview' else 'signed-route-required',versions[0])
 except Exception:return blocked(current,channel,'check-unavailable')
def check(root,channel,tmp):
 lab=root!=P('/')
 store=root/'var/lib/bumavory/mr-updates'/channel
 key=root/'etc/bumavory/mr-release.pem'
 pub=read(key,8192);raw=read(store/'release.json',32768)
 for f,data in [('key',pub),('release',raw),('sig',read(store/'release.sig',1024))]:(tmp/f).write_bytes(data)
 der=run('/usr/bin/openssl','pkey','-pubin','-in',tmp/'key','-outform','DER')
 need(len(der)==44 and der[:12].hex()=='302a300506032b6570032100','wrong-key-type')
 try:run('/usr/bin/openssl','pkeyutl','-verify','-pubin','-inkey',tmp/'key','-rawin','-in',tmp/'release','-sigfile',tmp/'sig')
 except sp.CalledProcessError:raise ValueError('bad-signature')
 d=json.loads(raw,object_pairs_hook=unique)
 need(set(d)==set('repo package channel version changes expires sha256 previous previous_sha256 managers migration'.split()),'schema')
 need(d['repo']==REPO and d['package']==PKG and channel==d['channel'],'wrong-origin')
 need(type(d['expires'])==int and time.time()<d['expires']<=time.time()+30*86400,'expired-or-invalid')
 need(isinstance(d['changes'],str) and 0<len(d['changes'])<=4096,'release-notes')
 v=d['version'];old=d['previous']
 need(v not in ('0.9.2-rc4','0.9.2~rc4','0.9.0~preview6+suite2.3~rc4'),'fresh-only')
 need(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+'+(r'~(?:preview|rc)[0-9]+' if channel=='preview' else ''),v),'channel-version')
 need(re.fullmatch(r'[0-9][A-Za-z0-9.+:~-]{0,80}',old),'previous')
 need(sp.run(['/usr/bin/dpkg','--compare-versions',v,'gt',old]).returncode==0,'downgrade')
 need(d['migration']=={'from':old,'to':v,'type':'in-place','preserve_pauses':True} and d['migration']['preserve_pauses'] is True,'migration-not-approved')

 now=installed(root,PKG);m=installed(root,M)
 need(now in (old,v) and isinstance(d['managers'],list) and m in d['managers'],'incompatible-suite')
 need(re.fullmatch(r'9\.[0-9]+[.0-9+~-]*',installed(root,'pve-manager')),'pve-version')
 for file,ver,h in [('new.deb',v,d['sha256']),('old.deb',old,d['previous_sha256'])]:
  data=read(store/file,32<<20);need(sha(data)==h,'bad-hash')
  (tmp/file).write_bytes(data);validate(tmp/file,ver,lab)
 if lab:compare_payloads(tmp,root,dict(d,installed=now))
 action='install' if now==old else 'rollback'
 token=sha(json.dumps([sha(raw),sha(pub),now,m,channel,action,str(root),policy_digest(root) if lab else None]).encode())
 return dict(installed=now,available=v,previous=old,changes=d['changes'],channel=channel,verified=True,action=action,confirm=token,allowed=lab,reason='offline-fixture' if lab else 'live-install-blocked')
# SPDX-License-Identifier: AGPL-3.0-only
"""Shared Manager Lease interface. Never substitute a local lock for a cluster lease."""
from contextlib import contextmanager
@contextmanager
def coordinated(provider,inventory):
    if provider is None:raise ValueError('lease-missing')
    with provider.hold('zfsmr-update',targets=('pve-zfs-replication-manager',)) as lease:
        def fresh():
            state=inventory(lease['id'])
            if state['lease']!=lease['id'] or any(state[k] is not True for k in ('quorum','jobs_idle','paused','peers_compatible','local_idle')):
                raise ValueError('gate-blocked')
            return state['protected']
        baseline=fresh()
        if not baseline:raise ValueError('no-baseline')
        def verify():
            if baseline!=fresh():raise ValueError('pause-or-policy-drift')
        yield verify
        verify()

class FixtureLease:
 def __init__(self,root):self.root=root
 @contextmanager
 def hold(self,kind,targets):
  with (self.root/'mutation.lease').open('rb') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
   yield dict(id='offline')
 def snapshot(self,ident):
  state=read(self.root/'gates',128)
  need(state==b'isolated quorum idle paused','gate-blocked')
  return dict(lease=ident,quorum=True,jobs_idle=True,paused=True,peers_compatible=True,local_idle=True,protected=policy_digest(self.root))
def execute(a):
 root=a.root;lab=root!=P('/')
 if lab:
  need(root.is_absolute() and root.resolve()==root and os.geteuid()==0 and '4294967295' not in P('/proc/self/uid_map').read_text() and not P('/dev/zfs').exists(),'disposable-namespace-only')
  need(read(root/'fixture',32)==b'MR-OFFLINE-ONLY' and root.stat().st_mode&0o077==0,'fixture-root')
  for path in ['etc/pve','dev/zfs','proc','sys','run/systemd']:need(not (root/path).exists(),'active-root')
  need(not (root/'var/lib/dpkg').samefile('/var/lib/dpkg') and (root/'var/lib/dpkg').resolve()==root/'var/lib/dpkg','live-db')
 if a.action=='status':return dict(installed=installed(root,PKG),channel=a.channel,verified=False,allowed=False,reason='manual-check')
 with tempfile.TemporaryDirectory() as t:
  tmp=P(t)
  if a.action=='check':
   if lab:need(not (root/'pending').exists(),'uncertain-recovery-required')
   current=installed(root,PKG)
   store=root/'var/lib/bumavory/mr-updates'/a.channel
   if not lab and not store.exists() and not store.is_symlink():return catalog(current,a.channel,release_page)
   return check(root,a.channel,tmp)
  need(lab,'live-install-blocked')
  provider=FixtureLease(root)
  with coordinated(provider,provider.snapshot) as verify:
   need(not (root/'pending').exists(),'uncertain-recovery-required')
   d=check(root,a.channel,tmp)
   need(a.action==d['action'] and a.confirm==d['confirm'],'confirmation-required')
   info=root/'var/lib/dpkg/info'
   need(all(f.suffix in ('.md5sums','.list') for f in info.glob(PKG+'.*')),'old-hooks')
   target='new.deb' if a.action=='install' else 'old.deb'
   previous='old.deb' if a.action=='install' else 'new.deb'
   def apply(file,version):
    verify()
    run('dpkg','--root='+str(root),'--no-triggers','-i',tmp/file)
    need(installed(root,PKG)==version,'postcondition')
    expected=contents(tmp/file)
    intact(root,expected)
    if 'usr/lib/'+PKG+'/lab-version' in expected:need((root/'usr/lib'/PKG/'lab-version').read_text()==version,'stub-version')
    verify()
   intent=root/'pending'
   with intent.open('x') as f:f.write(d['confirm']);f.flush();os.fsync(f.fileno())
   try:apply(target,d['available'] if a.action=='install' else d['previous'])
   except Exception:
    try:apply(previous,d['installed'])
    except Exception:raise ValueError('uncertain-recovery-required')
    intent.unlink();raise ValueError('failed-restored')
   verify()
   intent.unlink()
   return dict(action=a.action,installed=installed(root,PKG),paused=True)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('action',choices=['status','check','install','rollback']);p.add_argument('--root',type=P,default=P('/'));p.add_argument('--channel',choices=['stable','preview'],default='stable');p.add_argument('--confirm')
 try:print(json.dumps(execute(p.parse_args())))
 except Exception as e:
  print(json.dumps(dict(verified=False,allowed=False,state='check-unavailable',error=str(e) if isinstance(e,ValueError) and re.fullmatch('[a-z-]+',str(e)) else type(e).__name__)));sys.exit(2)
