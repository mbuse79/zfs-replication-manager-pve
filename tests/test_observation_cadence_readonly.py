import tempfile,unittest,time,json,socket,subprocess
from pathlib import Path
from unittest.mock import Mock
import observation as O,zrm as Z
POLICY=dict(status='verified',interval_seconds=300,accuracy_seconds=30,random_delay_seconds=0,service_timeout_seconds=90,freshness_limit_seconds=420)
class T(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.state=Path(self.tmp.name)/'state';self.now=int(time.time());self.report=dict(node=socket.gethostname().split('.')[0],version=Z.VERSION,schema_version=1,status='OK',inventory_errors=[],events=[],summary={},alarms={'available':True});self.collect=Mock(return_value=self.report);self.cadence=Mock(return_value=POLICY)
 def put(self,age=240,policy=POLICY,**kw):
  self.state.mkdir(mode=0o700,exist_ok=True);O.save(self.state/'observation-cache.json',dict(boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),sampled=self.now-age,report=self.report,monitor_policy=policy,**kw));O.save(self.state/'alarms.json',dict(schema_version=1,incidents={},history=[],rules={},last_observed=self.now-240,last_background=self.now-240,overflow=False))
 def gui(self):return O.collect_status(state=self.state,collector=self.collect,cadence_reader=self.cadence)
 def test_actual_interval_and_margins(self):
  a='ActiveState=active\nTimersMonotonic={ OnBootUSec=1min 30s ; next_elapse=0 } { OnUnitActiveUSec=5min ; next_elapse=0 }\nTimersCalendar=\nAccuracyUSec=30s\nRandomizedDelayUSec=0\n';b='TimeoutStartUSec=1min 30s\n';r=Mock(side_effect=[subprocess.CompletedProcess([],0,a,''),subprocess.CompletedProcess([],0,b,'')]);self.assertEqual(O.monitor_cadence(r),POLICY)
  for bad in (a.replace('ActiveState=active','ActiveState=inactive'),a.replace('TimersCalendar=','TimersCalendar=foo'),a.replace('OnUnitActiveUSec','OnUnitInactiveUSec')):
   r=Mock(side_effect=[subprocess.CompletedProcess([],0,bad,''),subprocess.CompletedProcess([],0,b,'')]);self.assertEqual(O.monitor_cadence(r)['status'],'unknown')
 def test_gui_fresh_no_command_or_write(self):
  self.put();before={p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in self.state.iterdir()};r=self.gui();self.assertEqual(r['status'],'OK');self.assertFalse(r['observation']['stale']);self.assertEqual(r['observation']['freshness_limit_seconds'],420);self.assertEqual(before,{p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in self.state.iterdir()});self.collect.assert_not_called();self.cadence.assert_not_called()
 def test_stale_and_unknown(self):
  self.put(421);r=self.gui();self.assertEqual(r['status'],'UNKNOWN');self.assertIn('observation-stale',r['inventory_errors']);self.put(240,None);r=self.gui();self.assertEqual(r['status'],'UNKNOWN');self.assertIn('observation-cadence-unknown',r['inventory_errors']);self.put(-30);self.assertTrue(self.gui()['observation']['stale']);self.collect.assert_not_called()
 def test_invalid_nonfinite_and_cold(self):
  with self.assertRaisesRegex(ValueError,'background monitor'):self.gui()
  self.assertFalse(self.state.exists());self.put(float('nan'))
  with self.assertRaisesRegex(ValueError,'background monitor'):self.gui()
  self.collect.assert_not_called();self.cadence.assert_not_called()
 def test_background_only_producer(self):
  r=O.collect_status(True,self.state,self.collect,self.cadence);self.assertEqual(r['status'],'OK');self.assertTrue((self.state/'observation-cache.json').is_file());self.collect.assert_called_once();self.cadence.assert_called_once()
 def test_exact_native_inventory_scope_and_24797(self):
  self.assertEqual(Z.inventory_timeout(Z.SNAPSHOT_INVENTORY_COMMAND),25);self.assertEqual(Z.inventory_timeout(['zfs','list']),5);data='\n'.join(f'tank/data@s{i}\t{i+1}\t1700000000' for i in range(24797));self.assertEqual(len(Z.parse_snapshots(data)['tank/data']),24797)
  with self.assertRaises(ValueError):Z.parse_snapshots(data+'\n'+data.splitlines()[0])
