#!/usr/bin/env python3
"""Scoped reversible PVE hooks, derived from ZFSM patch_nav/universal patterns."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone
from vendor.pve_hooks import source_scope, write_atomic

SOURCE=Path(__file__).resolve().parent
BEGIN='        // BEGIN PVE-ZRM-NODE-v1\n'
END='        // END PVE-ZRM-NODE-v1\n'
IMPORT='# BEGIN PVE-ZRM-IMPORT-v1\nuse PVE::API2::ZFSReplicationManager;\n# END PVE-ZRM-IMPORT-v1\n'
ROUTE='''# BEGIN PVE-ZRM-ROUTE-v1
__PACKAGE__->register_method({
    subclass => "PVE::API2::ZFSReplicationManager",
    path => 'zfs-replication',
});
# END PVE-ZRM-ROUTE-v1
'''
CALL='        me.callParent();'

def dashboard_block():
    js=(SOURCE/'dashboard.js').read_text().replace('/* DISPLAY_HELPERS */',(SOURCE/'vendor/display_helpers.js').read_text())
    return BEGIN+js+END

def gui_patch(text,remove=False):
    start,stop=source_scope(text)
    scope=text[start:stop]; block=dashboard_block()
    if BEGIN in text or END in text:
        known=[block] if scope.count(block)==1 else []
        if not known:
            previous=[(SOURCE/name).read_text() for name in ('previous-dashboard-preview1.txt','previous-dashboard-020.txt','previous-dashboard-030.txt','previous-dashboard-031.txt','previous-dashboard-032.txt','previous-dashboard-050.txt','previous-dashboard-051.txt','previous-dashboard-060.txt','previous-dashboard-070-preview1.txt','previous-dashboard-070-preview2.txt','previous-dashboard-080-preview1.txt','previous-dashboard-080-preview2.txt','previous-dashboard-080-preview3.txt','previous-dashboard-090-preview1.txt','previous-dashboard-090-preview2.txt','previous-dashboard-090-preview3.txt','previous-dashboard-090-preview4.txt','previous-dashboard-090-preview5.txt','previous-dashboard-090-preview6.txt','previous-dashboard-091-preview7.txt','previous-dashboard-rc5.txt')]
            known=[candidate for candidate in previous if scope.count(candidate)==1]
        if len(set(known))!=1 or text.count(BEGIN)!=1 or text.count(END)!=1:
            raise ValueError('ZRM GUI block changed; refusing overwrite')
        return text.replace(known[0],'' if remove else block,1)
    if remove:return text
    if 'zrm-dashboard' in text:raise ValueError('Unknown ZRM registration')
    if scope.count(CALL)!=1 or "itemId: 'jsconsole'" not in scope:
        raise ValueError('Unsupported node structure; no unique callParent/shell')
    return text[:start]+scope.replace(CALL,block+CALL,1)+text[stop:]

def nodes_patch(text,remove=False):
    if 'PVE-ZRM-' in text or 'ZFSReplicationManager' in text or "path => 'zfs-replication'" in text:
        if text.count(IMPORT)!=1 or text.count(ROUTE)!=1:
            raise ValueError('Unknown ZRM API registration')
        return text.replace(IMPORT,'',1).replace(ROUTE,'',1) if remove else text
    if remove:return text
    anchor='use PVE::API2::VZDump;\n'
    index="__PACKAGE__->register_method({\n    name => 'index',"
    if text.count(anchor)!=1 or index not in text:raise ValueError('Unsupported Nodes.pm structure')
    start=text.find('package PVE::API2::Nodes::Nodeinfo;')
    if start<0 or not start<text.index(anchor)<text.index(index):raise ValueError('Nodeinfo scope missing')
    changed=text.replace(anchor,anchor+IMPORT,1)
    return changed.replace(index,ROUTE+index,1)

def digest(raw):return hashlib.sha256(raw).hexdigest()

class Installer:
    def __init__(self,root='/',source=SOURCE):
        self.root=Path(root);self.source=Path(source)
        self.gui=self.path('/usr/share/pve-manager/js/pvemanagerlib.js')
        self.nodes=self.path('/usr/share/perl5/PVE/API2/Nodes.pm')
        self.api=self.path('/usr/share/perl5/PVE/API2/ZFSReplicationManager.pm')
        self.state=self.path('/var/lib/pve-zfs-replication-manager/integration.json')
        self.onboarding=self.path('/var/lib/pve-zfs-replication-manager/onboarding.json')
        self.backups=self.path('/var/lib/pve-zfs-replication-manager/backups')
    def path(self,p):return self.root/p.lstrip('/')
    def validate(self,p):
        for parent in (p,*p.parents):
            if parent.is_symlink():raise ValueError('Refusing symlink: '+str(parent))
        if p.exists() and not p.is_file():raise ValueError('Not a normal file: '+str(p))
    def plan(self,remove=False):
        for p in (self.gui,self.nodes,self.api,self.state,self.onboarding):self.validate(p)
        old={self.gui:self.gui.read_bytes(),self.nodes:self.nodes.read_bytes(),self.api:self.api.read_bytes() if self.api.exists() else None}
        expected=(self.source/'PVE/API2/ZFSReplicationManager.pm').read_bytes()
        state=json.loads(self.state.read_text()) if self.state.exists() else {}
        if old[self.api] is not None and old[self.api]!=expected and digest(old[self.api])!=state.get('api_sha256'):
            raise ValueError('API module modified or unowned; refusing overwrite')
        if old[self.api] is not None and not state and old[self.api]==expected:
            raise ValueError('API module unregistered; refusing adoption')
        new={self.gui:gui_patch(old[self.gui].decode(),remove).encode(),
             self.nodes:nodes_patch(old[self.nodes].decode(),remove).encode(),self.api:None if remove else expected}
        old[self.state]=self.state.read_bytes() if self.state.exists() else None
        new[self.state]=(json.dumps({'installed':not remove,'api_sha256':digest(new[self.api]) if new[self.api] else None})+'\n').encode()
        old[self.onboarding]=self.onboarding.read_bytes() if self.onboarding.exists() else None
        if state.get('installed') is True and old[self.onboarding] is not None:
            new[self.onboarding]=old[self.onboarding]
        else:
            new[self.onboarding]=(json.dumps({'pending':not remove and state.get('installed') is not True})+'\n').encode()
        return old,new
    def apply(self,remove=False,activate=None,planned=None):
        management_lock=self.state.parent/'management.lock'
        self.validate(management_lock)
        if management_lock.exists():
            with management_lock.open('r') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                return self._apply(remove,activate,planned)
        return self._apply(remove,activate,planned)
    def _apply(self,remove=False,activate=None,planned=None):
        old,new=self.plan(remove) if planned is None else planned
        for path, before in old.items():
            self.validate(path)
            if (path.read_bytes() if path.exists() else None)!=before:
                raise ValueError('Concurrent change; aborting transaction')
        if remove and self.root==Path('/'):
            from operations import Service
            from scheduler import Scheduler
            Scheduler(Service()).uninstall()
            from guest_set_schedule import pause_all as pause_guest_sets
            from guest_sets import GuestSets
            pause_guest_sets(GuestSets())
            from retention import pause_all
            pause_all(Service())
        order=(self.nodes,self.gui,self.api,self.state,self.onboarding) if remove else (self.api,self.nodes,self.gui,self.state,self.onboarding)
        changes=[p for p in order if old[p]!=new[p]]
        if not changes:return {'changed':False,'restart_required':False}
        self.backups.mkdir(parents=True,mode=0o700,exist_ok=True)
        directory=self.backups/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        directory.mkdir(mode=0o700)
        for p in changes:
            if old[p] is not None:
                dest=directory/p.name;dest.write_bytes(old[p]);dest.chmod(0o600)
        applied=[]
        try:
            for p in changes:
                self.validate(p)
                current=p.read_bytes() if p.exists() else None
                if current!=old[p]:raise ValueError('Concurrent change; aborting transaction')
                self.write(p,new[p]);applied.append(p)
            for p in changes:
                if (p.read_bytes() if p.exists() else None)!=new[p]:raise ValueError('Post-write verification failed')
            if activate:activate(self)
        except BaseException:
            for p in reversed(applied):
                # Preserve a concurrent third-party edit instead of restoring a whole old file.
                if (p.read_bytes() if p.exists() else None)==new[p]:self.write(p,old[p])
            if activate and applied and self.api.exists():
                try:activate(self,verify=False)
                except Exception as exc:print('Rollback activation: '+str(exc),file=sys.stderr)
            raise
        return {'changed':True,'backup':str(directory),'restart_required':True}
    def write(self,p,data):
        self.validate(p)
        if data is None:
            p.unlink(missing_ok=True);return
        p.parent.mkdir(parents=True,exist_ok=True)
        if p==self.api and not p.exists():
            # Create the public Perl module with its intended permissions in
            # one atomic publication even under a restrictive caller umask.
            import tempfile
            fd,tempname=tempfile.mkstemp(prefix='.zrm-api-',dir=p.parent)
            try:
                with os.fdopen(fd,'wb') as f:
                    os.fchmod(f.fileno(),0o644)
                    f.write(data);f.flush();os.fsync(f.fileno())
                self.validate(p)
                os.link(tempname,p,follow_symlinks=False)
                os.unlink(tempname)
                parent=os.open(p.parent,os.O_DIRECTORY)
                try:os.fsync(parent)
                finally:os.close(parent)
            finally:
                if os.path.exists(tempname):os.unlink(tempname)
            return
        if not p.exists():
            fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644)
            os.close(fd)
        write_atomic(p,data)

def precheck(command):
    version=subprocess.run(['/usr/bin/pveversion'],capture_output=True,text=True,check=True,timeout=10).stdout
    if not version.startswith('pve-manager/9.'):raise ValueError('Supported PVE 9 release required')
    if command!='uninstall':
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
        subprocess.run(['/usr/bin/perl','-T','-I'+str(SOURCE),'-MPVE::API2::ZFSReplicationManager','-e','1'],
                       env=env,check=True,timeout=15)
        subprocess.run(['/usr/bin/perl','-c',str(SOURCE/'restore_native.pl')],
                       env=env,check=True,timeout=15,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['check','install','repair','uninstall','reconcile','integration-status'])
    parser.add_argument("--retry", action="store_true")
    args=parser.parse_args()
    command=args.command
    if os.geteuid()!=0:raise ValueError('Run integration administration as root on a test PVE')
    if command in ('repair','reconcile'):
        print(json.dumps({'deferred':True,'reason':'RC6 preview: explicit manual integration only','write_authority':False}))
        return
    if command=='integration-status':
        from reconcile import status
        print(json.dumps(status()))
        return
    if command=='repair':
        subprocess.run(['/usr/bin/systemd-run','--wait','--collect','--unit=pve-zrm-repair',
                        '--property=TimeoutStartSec=180','--property=Type=oneshot',
                        '/usr/sbin/pve-zrm','reconcile','--retry'],check=True,timeout=185)
        from reconcile import status
        print(json.dumps(status()))
        return
    i=Installer()
    if command=='reconcile':
        from reconcile import reconcile
        print(json.dumps(reconcile(i,lambda:precheck(command),retry=args.retry)))
        return
    with open('/run/lock/pve-zrm-integration.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        precheck(command)
        if command=='check':
            action_lock=i.state.parent/'management.lock'
            if action_lock.exists():
                i.validate(action_lock)
                with action_lock.open('r') as check_lock:fcntl.flock(check_lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
            old,new=i.plan();print(json.dumps({'compatible':True,'changes_required':any(old[p]!=new[p] for p in old)}))
        else:print(json.dumps(i.apply(command=='uninstall')))

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,subprocess.SubprocessError) as ex:print('STOP: '+str(ex),file=sys.stderr);sys.exit(1)
