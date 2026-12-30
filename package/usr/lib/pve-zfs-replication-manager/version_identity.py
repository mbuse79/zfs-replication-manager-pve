# SPDX-License-Identifier: AGPL-3.0-only
"""Read the build-bound installed version; source checkout tests use its control file."""
import json,os,re,stat
from pathlib import Path
VERSION=re.compile(r'[0-9]+(?:\.[0-9]+){2}(?:-[a-z]+[0-9]+)?\Z')
BUILD=re.compile(r'[0-9a-f]{40}\Z')
def bounded(path,uid):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as f:
  s=os.fstat(f.fileno())
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=uid or s.st_mode&0o022:raise ValueError('unsafe version identity')
  b=f.read(4097)
  if len(b)>4096:raise ValueError('version identity too large')
  return b
def identity(root=None):
 root=Path(__file__).resolve().parent if root is None else Path(root)
 installed=root==Path('/usr/lib/pve-zfs-replication-manager')
 try:
  raw=bounded(root/'BUILD.json',0 if installed else os.geteuid())
 except FileNotFoundError:
  # Source checkout ONLY: never replace a missing installed identity with a hardcoded version.
  if installed or root.parent.name!='lib' or root.parent.parent.name!='usr' or root.parent.parent.parent.name!='package':raise
  raw=bounded(root.parents[2]/'DEBIAN/control',os.geteuid()).decode()
  fields=[r.removeprefix('Version: ') for r in raw.splitlines() if r.startswith('Version: ')]
  if len(fields)!=1 or not VERSION.fullmatch(fields[0]):raise ValueError('invalid source version')
  return dict(schema=1,version=fields[0],build_id=None)
 def object_unique(pairs):
  d=dict(pairs)
  if len(d)!=len(pairs):raise ValueError('duplicated version field')
  return d
 v=json.loads(raw,object_pairs_hook=object_unique)
 if not isinstance(v,dict) or set(v)!={'schema','version','build_id'} or type(v['schema']) is not int or v['schema']!=1 or not isinstance(v['version'],str) or not VERSION.fullmatch(v['version']) or not isinstance(v['build_id'],str) or not BUILD.fullmatch(v['build_id']):raise ValueError('invalid build identity')
 return v
