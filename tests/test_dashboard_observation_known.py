import json,shutil,subprocess,unittest
from pathlib import Path
class Dashboard(unittest.TestCase):
 def test_actual_javascript_known_guard(self):
  node=shutil.which('node');self.assertIsNotNone(node,'Node is required for actual JS guard test')
  p=Path(__file__).resolve().parents[1]/'package/usr/lib/pve-zfs-replication-manager/dashboard.js';s=p.read_text();start=s.index('    var observationIsKnown = function(r)');end=s.index('    var store = function',start);logic=s[start:end]
  self.assertIn('observationKnown=observationIsKnown(r)',s);self.assertIn("(!observationKnown||gaps.length||externalGaps.length?safe(unknownValue):safe(guests.filter",s);self.assertIn("setDisabled(!observationKnown||",s)
  code=logic+'''const base={status:'OK',observation:{cadence_verified:true,stale:false,busy:false},inventory_errors:[],external_inventory_errors:[],alarms:{available:true,background_fresh:true,overflow:false,incidents:[]}};
  if(!observationIsKnown(base))throw Error('fresh complete baseline rejected');
  const bad=[r=>r.status='UNKNOWN',r=>r.inventory_errors=['collector-failed'],r=>r.external_inventory_errors=['unverified'],r=>r.alarms.available=false,r=>r.alarms.background_fresh=false,r=>r.alarms.overflow=true,r=>delete r.alarms.overflow,r=>r.alarms.incidents=[{kind:'collector',active:true}],r=>r.observation.busy=true,r=>r.observation.stale=true,r=>delete r.inventory_errors];
  for(const f of bad){const r=JSON.parse(JSON.stringify(base));f(r);if(observationIsKnown(r))throw Error('unsafe report accepted');}
  ''';subprocess.run([node,'-e',code],check=True)
