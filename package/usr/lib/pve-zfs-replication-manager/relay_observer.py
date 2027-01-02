# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone bounded receiver/relay observer. Never writes, enrols or grants authority."""
import hashlib
import json
import re
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from retention_contract import dataset,digest,guid,pairs,require
SCHEMA='zrm-relay-observation-v1'
PREFIX='/usr/sbin/zfs'
ZPOOL='/usr/sbin/zpool'
HEX64=re.compile('[a-f0-9]{64}\\Z')
NODE=re.compile('[A-Za-z0-9][A-Za-z0-9-]{0,62}\\Z')
BOOT=re.compile('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\\Z')
LABEL=re.compile('[A-Za-z0-9_.:-]{1,200}\\Z')
FLAGS=['com.sun:auto-snapshot']+['com.sun:auto-snapshot:'+s for s in ('frequent','hourly','daily','weekly','monthly','yearly')]
PROPS=['name','guid','readonly','mountpoint','mounted','receive_resume_token',*FLAGS]
LIMIT=8*1024*1024
MAX_ROWS=200_000
def hex64(s):return isinstance(s,str) and HEX64.fullmatch(s) is not None
def node(s):return isinstance(s,str) and NODE.fullmatch(s) is not None
def boot(s):return isinstance(s,str) and BOOT.fullmatch(s) is not None
def label(s):return isinstance(s,str) and LABEL.fullmatch(s) is not None
def exact(o,keys):return type(o) is dict and set(o)==set(keys)
def enrolled(config):
    require(exact(config,('schema','job','source','receiver')) and config['schema']==SCHEMA,'invalid enrollment schema')
    require(isinstance(config['job'],str) and re.fullmatch('zrm-[a-f0-9]{12}',config['job']),'invalid job')
    for role in ('source','receiver'):
        v=config[role]
        require(exact(v,('node','machine_sha256','dataset','dataset_guid','pool_guid')),'invalid endpoint schema')
        require(node(v['node']) and hex64(v['machine_sha256']) and dataset(v['dataset']) and guid(v['dataset_guid']) and guid(v['pool_guid']),'invalid endpoint')
    a,b=config['source'],config['receiver']
    require(a['node']!=b['node'] and a['machine_sha256']!=b['machine_sha256'] and a['dataset_guid']!=b['dataset_guid'] and a['pool_guid']!=b['pool_guid'],'endpoints not distinct')
    return digest(config)
def native_identity():
    host=Path('/proc/sys/kernel/hostname').read_text().strip().split('.')[0]
    machine=Path('/etc/machine-id').read_text().strip()
    bid=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(node(host) and re.fullmatch('[a-f0-9]{32}',machine) and boot(bid),'invalid local identity')
    return {'node':host,'machine_sha256':hashlib.sha256(machine.encode()).hexdigest(),'boot_id':bid}
def rows(raw,cols):
    require(isinstance(raw,str) and len(raw.encode('utf-8'))<=LIMIT,'invalid/oversize native output')
    parsed=[]
    for line in raw.splitlines():
        p=line.split('\t');require(len(p)==cols and all(p),'malformed native output')
        parsed.append(p);require(len(parsed)<=MAX_ROWS,'too many native rows')
    return parsed
def checked_read(args):
    # Direct exact read-only argv; bounded stdout, reject any stderr, bounded time.
    import os,selectors,subprocess
    require(args[0] in (PREFIX,ZPOOL) and args[1]=='list','not a read-only native command')
    end=time.monotonic()+15
    with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}) as child:
        try:
            output=bytearray()
            with selectors.DefaultSelector() as selector:
                for stream in (child.stdout,child.stderr):selector.register(stream,selectors.EVENT_READ)
                while selector.get_map():
                    remain=end-time.monotonic();require(remain>0,'native query timeout')
                    for key,_ in selector.select(remain):
                        chunk=os.read(key.fd,65536)
                        if not chunk:selector.unregister(key.fileobj);continue
                        require(key.fileobj==child.stdout,'native diagnostic')
                        output.extend(chunk);require(len(output)<=LIMIT,'native output overflow')
            require(child.wait(timeout=max(0,end-time.monotonic()))==0,'native query failed')
            require(not output or output.endswith(b'\n'),'native output truncated')
            return output.decode('utf-8','strict')
        finally:
            if child.poll() is None:child.kill();child.wait()
def capture_endpoint(config,expected,role,run=checked_read,identity=native_identity,clock=time.time):
    require(role in ('source','receiver') and enrolled(config)==expected,'enrollment digest mismatch')
    r=config[role];before=identity()
    require(exact(before,('node','machine_sha256','boot_id')) and before['node']==r['node'] and before['machine_sha256']==r['machine_sha256'] and boot(before['boot_id']),'endpoint identity mismatch')
    ds=r['dataset'];pool=ds.split('/')[0]
    def metadata():
        a=rows(run([ZPOOL,'list','-Hp','-o','name,guid,health',pool]),3)
        require(a==[[pool,r['pool_guid'],'ONLINE']],'pool not positively identified/online')
        b=rows(run([PREFIX,'list','-Hp','-o',','.join(PROPS),ds]),len(PROPS))
        require(len(b)==1 and b[0][0:2]==[ds,r['dataset_guid']],'dataset not positively identified')
        props=dict(zip(PROPS,b[0]))
        require(props['receive_resume_token']=='-','receive pending')
        if role=='receiver':
            require([props[k] for k in ('readonly','mountpoint','mounted')]==['on','none','no'],'receiver not protected')
            require(props[FLAGS[0]]=='false' and all(props[k] in ('false','-') for k in FLAGS[1:]),'receiver auto-snapshots not disabled')
        return props
    def chain():
        raw=rows(run([PREFIX,'list','-Hpt','snapshot','-d','1','-s','createtxg','-o','name,guid,createtxg',ds]),3)
        chain=[];seen=set();guids=set();prior=0
        for n,g,txg in raw:
            require(n.startswith(ds+'@') and n.count('@')==1 and guid(g) and txg.isascii() and txg.isdigit() and int(txg)>prior,'ambiguous snapshot scope/order')
            prior=int(txg);k=n.split('@',1)[1]
            require(label(k) and k not in seen and g not in guids,'duplicate or invalid snapshot')
            seen.add(k);guids.add(g)
            # Name classification is not ownership evidence; a remote claim
            # never authorizes mutations.
            if k.startswith(config['job'].replace('-','')+'-'):
                chain.append([k,g])
            else:require(role=='source','foreign receiver snapshot')
        return chain
    props=metadata();points=chain()
    def written_head():
        if role=='receiver' and points:
            key='written@'+points[-1][0]
            a=rows(run([PREFIX,'list','-Hp','-o','name,'+key,ds]),2)
            require(a==[[ds,'0']],'receiver changed since latest checkpoint')
            return '0'
        return None
    written=written_head()
    require(metadata()==props and chain()==points and written_head()==written and identity()==before,'endpoint changed during observation')
    return {'schema':SCHEMA,'enrollment_sha256':expected,'role':role,'identity':before,'dataset':ds,'dataset_guid':r['dataset_guid'],'pool_guid':r['pool_guid'],'points':points,'written':written,'observed_at':int(clock()),'write_authority':False,'authenticated':False}
def proof(config,expected,role,p,now):
    require(exact(p,('schema','enrollment_sha256','role','identity','dataset','dataset_guid','pool_guid','points','written','observed_at','write_authority','authenticated')),'invalid proof schema')
    r=config[role];i=p['identity']
    require(p['schema']==SCHEMA and p['enrollment_sha256']==expected and p['role']==role and p['write_authority'] is False and p['authenticated'] is False,'invalid proof contract')
    require(exact(i,('node','machine_sha256','boot_id')) and i['node']==r['node'] and i['machine_sha256']==r['machine_sha256'] and boot(i['boot_id']),'proof node drift')
    require([p[k] for k in ('dataset','dataset_guid','pool_guid')]==[r[k] for k in ('dataset','dataset_guid','pool_guid')],'proof dataset drift')
    require(type(p['observed_at']) is int and 0<=now-p['observed_at']<=120,'proof stale/future')
    points=p['points'];require(type(points) is list and len(points)<=MAX_ROWS,'bad chain')
    names=set();guids=set()
    for entry in points:
        require(type(entry) is list and len(entry)==2,'bad checkpoint')
        n,g=entry
        require(label(n) and n.startswith(config['job'].replace('-','')+'-') and guid(g) and n not in names and g not in guids,'ambiguous checkpoint')
        names.add(n);guids.add(g)
    require(p['written']==('0' if role=='receiver' and points else None),'receiver write drift')
    return digest({k:v for k,v in p.items() if k!='observed_at'})
def comparison(config,expected,source,receiver,now):
    require(enrolled(config)==expected,'enrollment digest mismatch')
    hashes=[proof(config,expected,role,p,now) for role,p in [('source',source),('receiver',receiver)]]
    require(source['identity']['boot_id']!=receiver['identity']['boot_id'],'ambiguous shared boot')
    a,b=source['points'],receiver['points']
    status=('empty-source' if not a else 'unseeded' if not b else 'consistent' if a==b else 'receiver-behind' if a[:len(b)]==b else 'diverged')
    return {'status':status,'enrollment_sha256':expected,'source_proof_sha256':hashes[0],'receiver_proof_sha256':hashes[1],'source_boot':source['identity']['boot_id'],'receiver_boot':receiver['identity']['boot_id'],'source_points':len(a),'receiver_points':len(b),'write_authority':False,'authenticated':False}
def release(config,expected,source,receiver,plan_sha256,seconds,now):
    c=comparison(config,expected,source,receiver,now)
    require(c['status']=='consistent' and hex64(plan_sha256) and type(seconds) is int and 1<=seconds<=900,'release representation unavailable')
    body={'schema':SCHEMA,'kind':'untrusted-review-only','comparison':c,'retention_contract_sha256':plan_sha256,'issued_at':now,'expires_at':now+seconds,'write_authority':False,'authenticated':False}
    return {'review':body,'review_sha256':digest(body)}
def verify_release(config,expected,source,receiver,receipt,plan_sha256,now):
    require(exact(receipt,('review','review_sha256')) and digest(receipt['review'])==receipt['review_sha256'],'review drift')
    r=receipt['review']
    require(exact(r,('schema','kind','comparison','retention_contract_sha256','issued_at','expires_at','write_authority','authenticated')) and r['schema']==SCHEMA and r['kind']=='untrusted-review-only' and r['write_authority'] is False and r['authenticated'] is False,'invalid review')
    require(type(r['issued_at']) is int and type(r['expires_at']) is int and 0<r['expires_at']-r['issued_at']<=900 and r['issued_at']<=now<r['expires_at'],'expired or future review')
    require(r['retention_contract_sha256']==plan_sha256 and hex64(plan_sha256),'plan changed')
    require(r['comparison']==comparison(config,expected,source,receiver,now),'endpoint/boot/chain drift')
    return {'review_sha256':receipt['review_sha256'],'consistent':True,'write_authority':False,'authenticated':False}
def input_json():
    raw=sys.stdin.buffer.read(LIMIT+1);require(len(raw)<=LIMIT,'input too large')
    return json.loads(raw,object_pairs_hook=pairs)
def main(args):
    if args==['version']:
        print(json.dumps({'schema':SCHEMA,'write_authority':False,'authenticated':False,'network':False}));return 0
    require(len(args)==1 and args[0] in ('enrollment','observe-source','observe-receiver','compare','release-review','verify-review'),'unknown operation')
    data=input_json();cmd=args[0]
    if cmd=='enrollment':
        print(json.dumps({'enrollment_sha256':enrolled(data),'write_authority':False,'authenticated':False}));return 0
    expected=data['enrollment_sha256'];c=data['enrollment'];now=int(time.time())
    require(hex64(expected),'invalid enrollment digest')
    if cmd.startswith('observe-'):
        out=capture_endpoint(c,expected,cmd[8:])
    else:
        a,b=data['source'],data['receiver']
        if cmd=='compare':out=comparison(c,expected,a,b,now)
        elif cmd=='release-review':out=release(c,expected,a,b,data['retention_contract_sha256'],data['seconds'],now)
        else:out=verify_release(c,expected,a,b,data['receipt'],data['retention_contract_sha256'],now)
    print(json.dumps(out,sort_keys=True));return 0
if __name__=='__main__':
    try:sys.exit(main(sys.argv[1:]))
    except (ValueError,TypeError,KeyError,OSError,OverflowError) as exc:
        print(json.dumps({'status':'blocked','reason':str(exc)[:180],'write_authority':False,'authenticated':False}),file=sys.stderr);sys.exit(2)
