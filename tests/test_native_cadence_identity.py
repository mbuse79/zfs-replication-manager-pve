import json,os,subprocess,tempfile,unittest,sys,shutil
from pathlib import Path
from unittest.mock import Mock
import observation as O,version_identity as V,zrm as Z
POLICY=dict(status='verified',interval_seconds=300,accuracy_seconds=30,random_delay_seconds=0,service_timeout_seconds=90,freshness_limit_seconds=420)
NATIVE='TimersMonotonic={ OnUnitActiveUSec=5min ; next_elapse=10min 22.003797s }\nTimersMonotonic={ OnBootUSec=1min 30s ; next_elapse=1min 30s }\nAccuracyUSec=30s\nRandomizedDelayUSec=0\nActiveState=active\n'
SERVICE='TimeoutStartUSec=1min 30s\n'
def result(s,rc=0):return subprocess.CompletedProcess([],rc,s,'')
def mock(rows=NATIVE,calendar='',service=SERVICE,calrc=0):
 return Mock(side_effect=[result(rows),result(calendar,calrc),result(service)] if 'TimersCalendar=' not in rows else [result(rows),result(service)])
class NativeCadence(unittest.TestCase):
 def test_exact_native_systemd_omission_and_repeat(self):
  r=mock();self.assertEqual(O.monitor_cadence(r),POLICY)
  self.assertEqual(r.call_count,3)
  self.assertEqual(r.call_args_list[1].args[0],['/usr/bin/systemctl','show','--property=TimersCalendar','--value','--','pve-zrm-monitor.timer'])
 def test_duplicate_conflicting_unknown_and_malformed(self):
  for rows in (NATIVE.replace('OnBootUSec=1min 30s','OnUnitActiveUSec=7min'),NATIVE+NATIVE.splitlines()[1]+'\n',NATIVE+'TimersMonotonic=\n',NATIVE+'Bogus=0\n',NATIVE+'AccuracyUSec=1min\n',NATIVE.replace('OnBootUSec','OnUnitInactiveUSec'),NATIVE.replace('next_elapse','badfield'),NATIVE.replace('5min','5min BAD'),NATIVE.replace('5min','15s'),NATIVE.replace('ActiveState=active\n',''),NATIVE.replace('ActiveState=active','ActiveState=inactive'),NATIVE.replace('AccuracyUSec=30s','AccuracyUSec=3min'),NATIVE.replace('RandomizedDelayUSec=0','RandomizedDelayUSec=3min')):
   with self.subTest(rows=rows):self.assertEqual(O.monitor_cadence(mock(rows))['status'],'unknown')
 def test_calendar_explicit_or_ambiguous(self):
  for r in (mock(calendar='{ OnCalendar=foo ; next_elapse=0 }\n'),mock(calrc=1),mock(NATIVE+'TimersCalendar={ OnCalendar=foo ; next_elapse=0 }\n'),mock(NATIVE+'TimersCalendar=\nTimersCalendar=\n'),mock(service='TimeoutStartUSec=0\n')):
   self.assertEqual(O.monitor_cadence(r)['status'],'unknown')
 def test_explicit_empty_calendar_compatible(self):
  self.assertEqual(O.monitor_cadence(mock(NATIVE+'TimersCalendar=\n')),POLICY)
class VersionIdentity(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name);self.build=dict(schema=1,version='0.9.2-rc4',build_id='a'*40)
 def put(self,obj):
  (self.p/'BUILD.json').write_text(json.dumps(obj));os.chmod(self.p/'BUILD.json',0o644)
 def test_source_and_build_bound(self):
  self.assertEqual(Z.VERSION,'0.9.2-rc4');self.put(self.build);self.assertEqual(V.identity(self.p),self.build)
  self.put(dict(self.build,version='0.9.3-rc5'));self.assertEqual(V.identity(self.p)['version'],'0.9.3-rc5')
 def test_fail_closed_missing_and_invalid(self):
  with self.assertRaises(FileNotFoundError):V.identity(self.p)
  for obj in (dict(self.build,build_id='x'),dict(self.build,version='0.9.2-rc4\n'),dict(self.build,schema=True),dict(self.build,extra=True)):
   self.put(obj)
   with self.assertRaises(ValueError):V.identity(self.p)
  self.put(self.build);os.chmod(self.p/'BUILD.json',0o666)
  with self.assertRaises(ValueError):V.identity(self.p)
  (self.p/'BUILD.json').unlink();(self.p/'BUILD.json').symlink_to('/dev/null')
  with self.assertRaises(OSError):V.identity(self.p)
 def test_identity_entrypoint_no_pyc(self):
  self.put(self.build);source=Path(V.__file__).parent
  for n in ('api_entry.py','version_identity.py'):shutil.copy2(source/n,self.p/n)
  out=subprocess.check_output([sys.executable,'-I',str(self.p/'api_entry.py'),'--identity'],text=True,timeout=10)
  self.assertEqual(json.loads(out),self.build);self.assertFalse((self.p/'__pycache__').exists())
