# SPDX-License-Identifier: AGPL-3.0-only
"""Pure native retention contract. No I/O to ZFS, no lock acquisition, no write authority."""
import hashlib
import json
import re
import sys

KEYS=('id','source','source_guid','target','target_dataset_guid','target_pool_guid','quota')
GUID=re.compile(r'[1-9][0-9]{0,19}\Z')
DATASET=re.compile(r'[A-Za-z][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_.:-]+)*\Z')
def require(test,reason):
    if not test:raise ValueError(reason)
def guid(value):
    return isinstance(value,str) and GUID.fullmatch(value) and int(value)<2**64
def dataset(value):
    return isinstance(value,str) and len(value)<=255 and DATASET.fullmatch(value) and not set(value.split('/'))&{'.','..'}
def digest(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def contract(plan):
    require(type(plan) is dict,'invalid plan')
    jid=plan['job'];source=plan['source'];target=plan['target'];ident=plan['identity']
    require(isinstance(jid,str) and re.fullmatch(r'zrm-[0-9a-f]{12}',jid),'invalid job')
    require(type(ident) is dict and set(ident)==set(KEYS) and ident['id']==jid,'invalid identity')
    require(all(dataset(i) for i in (source,target,ident['source'],ident['target'])),'invalid dataset')
    require(source==ident['source'] and target==ident['target']+'/'+source,'target outside admitted relation')
    require(not source.startswith(ident['target']+'/') and not ident['target'].startswith(source+'/') and source!=ident['target'],'overlapping roots')
    require(all(guid(ident[k]) for k in ('source_guid','target_dataset_guid','target_pool_guid')) and ident['source_guid']!=ident['target_dataset_guid'],'invalid dataset GUID')
    require(plan['mode'] in ('manual','automatic'),'unsupported mode')
    keep=plan['keep_last'];protected=plan['kept_guids'];base=plan['base_guid'];points=plan['candidates']
    require(type(keep) is int and 3<=keep<=999 and type(protected) is list and len(protected)<=1000 and all(guid(g) for g in protected) and len(set(protected))==len(protected),'invalid protected GUIDs')
    require(guid(base) and base in protected,'base not protected')
    require(type(points) is list and len(points)<=50,'invalid candidate count')
    require(isinstance(plan['pins_sha256'],str) and re.fullmatch('[a-f0-9]{64}',plan['pins_sha256']),'missing pins evidence')
    seen=set();names=set();rows=[]
    for p in points:
        require(type(p) is dict and set(p)=={'snapshot','guid','source_present','created'},'invalid candidate')
        label=p['snapshot'];g=p['guid']
        require(isinstance(label,str) and len(label)<=200 and re.fullmatch(re.escape(jid.replace('-',''))+r'-[A-Za-z0-9-]+',label),'unowned candidate label')
        require(guid(g) and g not in protected and g not in seen and label not in names,'protected or duplicate candidate')
        require(type(p['source_present']) is bool and type(p['created']) is int and p['created']>=0,'invalid candidate facts')
        seen.add(g);names.add(label)
        rows.extend(dict(name=ds+'@'+label,guid=g) for ds in ([source] if p['source_present'] else [])+[target])
    body={'schema':1,'job':jid,'identity':ident,'mode':plan['mode'],'keep_last':keep,'base_guid':base,'protected_guids':sorted(protected),'pins_sha256':plan['pins_sha256'],'actions':rows}
    return {'contract':body,'contract_sha256':digest(body),'write_authority':False,'native_acceptance_required':True}
def verified_action(receipt,name,g):
    body=receipt['contract']
    require(receipt['contract_sha256']==digest(body),'contract drift')
    require({'name':name,'guid':g} in body['actions'],'action outside contract')
    return True
def pairs(items):
    result={}
    for k,v in items:
        require(k not in result,'duplicate JSON field')
        result[k]=v
    return result
def main(argv):
    if argv==['version']:
        print(json.dumps({'schema':1,'write_authority':False,'native_acceptance_required':True}));return 0
    require(argv==['validate'],'usage: zrm retention-contract version|validate (JSON plan on stdin)')
    raw=sys.stdin.buffer.read(262145);require(len(raw)<=262144,'oversize plan')
    print(json.dumps(contract(json.loads(raw,object_pairs_hook=pairs)),sort_keys=True));return 0
if __name__=='__main__':
    try:sys.exit(main(sys.argv[1:]))
    except (ValueError,TypeError,KeyError,OverflowError) as exc:
        print(json.dumps({'status':'blocked','reason':str(exc)[:180],'write_authority':False}),file=sys.stderr);sys.exit(2)
