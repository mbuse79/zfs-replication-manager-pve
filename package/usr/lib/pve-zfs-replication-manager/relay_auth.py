# SPDX-License-Identifier: AGPL-3.0-only
"""Local signed proof protocol. Authentication is not mutation authority.

A live in-process verifier owns nonce state. Re-starting it invalidates every
pending nonce. No key provisioning, private-key storage or network transport.
"""
import base64
import hashlib
import json
import re
import secrets
import subprocess
import tempfile
import threading
import time
from pathlib import Path
import relay_observer as o
from retention_contract import digest,pairs,require
SCHEMA='zrm-relay-signature-v1'
PREFIX=bytes.fromhex('302a300506032b6570032100')
MAX_BYTES=8*1024*1024
OPENSSL='/usr/bin/openssl'
def canonical(v):
    raw=json.dumps(v,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    require(len(raw)<=MAX_BYTES,'protocol object too large')
    return raw
def decode(raw):
    require(type(raw) is bytes and len(raw)<=MAX_BYTES,'wire size')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda v:(_ for _ in ()).throw(ValueError('invalid JSON constant')))
def b64(value,size):
    require(type(value) is str and len(value)<=4*((size+2)//3),'base64 size')
    try:out=base64.b64decode(value,validate=True)
    except Exception as exc:raise ValueError('invalid base64') from exc
    require(len(out)==size and base64.b64encode(out).decode()==value,'noncanonical or invalid base64')
    return out
def key_der(row):
    require(o.exact(row,('algorithm','spki_der','sha256')) and row['algorithm']=='Ed25519' and o.hex64(row['sha256']),'wrong key profile')
    der=b64(row['spki_der'],44)
    require(der.startswith(PREFIX) and hashlib.sha256(der).hexdigest()==row['sha256'],'public key fingerprint/algorithm mismatch')
    return der
def enrollment(config,expected=None):
    require(o.exact(config,('schema','relation','keys')) and config['schema']==SCHEMA,'invalid signed enrollment')
    relation_sha=o.enrolled(config['relation']);keys=config['keys']
    require(o.exact(keys,('source','receiver')),'missing signer roles')
    a,b=key_der(keys['source']),key_der(keys['receiver'])
    require(a!=b,'source and receiver must have distinct signer keys')
    h=digest(config)
    if expected is not None:require(o.hex64(expected) and h==expected,'signed enrollment pin mismatch')
    return h,relation_sha
def verify_signature(der,payload,signature):
    # Ed25519 performs its own hashing; raw canonical payload is verified.
    # This stores only public data and a signature in a private temp directory.
    require(type(der) is bytes and len(der)==44 and der.startswith(PREFIX) and type(payload) is bytes and len(payload)<=MAX_BYTES and type(signature) is bytes and len(signature)==64,'signature argument')
    with tempfile.TemporaryDirectory(prefix='zrm-proof-') as name:
        d=Path(name)
        for f,data in [('key.der',der),('message',payload),('signature',signature)]: (d/f).write_bytes(data)
        r=subprocess.run([OPENSSL,'pkeyutl','-verify','-pubin','-inkey',str(d/'key.der'),'-keyform','DER','-rawin','-in',str(d/'message'),'-sigfile',str(d/'signature')],capture_output=True,timeout=10,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        require(r.returncode==0 and not r.stderr,'invalid Ed25519 signature')
def nonce(value):
    return isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value) is not None
class ChallengeBook:
    """Bounded nonce state owned by one trusted local verifier process."""
    def __init__(self,verifier_boot,clock=time.time,monotonic=time.monotonic):
        require(o.boot(verifier_boot),'bad verifier boot')
        self.boot=verifier_boot;self.clock=clock;self.monotonic=monotonic;self.pending={};self.lock=threading.Lock()
    def now(self):return int(self.clock())
    def mint(self,config,expected,role,signer_boot,ttl=60):
        h,_=enrollment(config,expected)
        require(role in ('source','receiver') and o.boot(signer_boot) and type(ttl) is int and 1<=ttl<=120,'challenge scope')
        with self.lock:
            now=self.now();start=self.monotonic()
            self.pending={k:v for k,v in self.pending.items() if start<v[1] and (lambda item:item['issued_at']<=now<item['expires_at'])(decode(v[0]))}
            require(len(self.pending)<128,'too many pending challenges')
            token=secrets.token_hex(32)
            item={'schema':SCHEMA,'enrollment_sha256':h,'role':role,'signer_boot':signer_boot,'verifier_boot':self.boot,'nonce':token,'issued_at':now,'expires_at':now+ttl}
            self.pending[token]=(canonical(item),start+ttl)
            # pending stores bytes; fresh digest prevents mutable references
            return dict(item)
    def claim(self,challenge,config,expected):
        h,_=enrollment(config,expected)
        check_challenge(challenge,h,self.now())
        require(challenge['verifier_boot']==self.boot,'verifier reboot/drift')
        with self.lock:
            record=self.pending.pop(challenge['nonce'],None)
            require(record is not None and record[0]==canonical(challenge) and self.monotonic()<record[1],'nonce consumed, unknown or expired')
        return record[1]
def check_challenge(c,h,now):
    require(o.exact(c,('schema','enrollment_sha256','role','signer_boot','verifier_boot','nonce','issued_at','expires_at')) and c['schema']==SCHEMA and c['enrollment_sha256']==h,'challenge enrollment drift')
    require(c['role'] in ('source','receiver') and o.boot(c['signer_boot']) and o.boot(c['verifier_boot']) and nonce(c['nonce']),'challenge identity')
    require(type(c['issued_at']) is int and type(c['expires_at']) is int and 0<c['expires_at']-c['issued_at']<=120 and c['issued_at']<=now<c['expires_at'],'expired/future challenge')
def payload(config,expected,challenge,proof,now):
    h,relation_sha=enrollment(config,expected);check_challenge(challenge,h,now);role=challenge['role']
    o.proof(config['relation'],relation_sha,role,proof,now)
    require(proof['identity']['boot_id']==challenge['signer_boot'] and proof['observed_at']>=challenge['issued_at'],'proof not from challenged boot/fresh collection')
    return {'schema':SCHEMA,'enrollment_sha256':h,'signer_role':role,'signer_boot':challenge['signer_boot'],'challenge':challenge,'proof':proof,'write_authority':False}
def respond(config,expected,challenge,proof,sign,now):
    """Use a caller-supplied signer. This module has no key-loading mechanism."""
    p=payload(config,expected,challenge,proof,now)
    sig=sign(canonical(p));require(type(sig) is bytes and len(sig)==64,'invalid signer output')
    return {'payload':p,'signature':base64.b64encode(sig).decode()}
def verify(config,expected,book,wire):
    require(isinstance(book,ChallengeBook),'verifier state required')
    env=decode(wire)
    require(o.exact(env,('payload','signature')),'invalid signed envelope')
    supplied=env['payload']
    require(o.exact(supplied,('schema','enrollment_sha256','signer_role','signer_boot','challenge','proof','write_authority')),'invalid signed payload')
    challenge=supplied['challenge'];deadline=book.claim(challenge,config,expected)
    # A bad signature also consumes the nonce; retries require a fresh challenge.
    now=book.now();derived=payload(config,expected,challenge,supplied['proof'],now)
    require(derived==supplied,'signed payload identity drift')
    role=challenge['role'];der=key_der(config['keys'][role])
    verify_signature(der,canonical(derived),b64(env['signature'],64))
    # Verify freshness again after bounded signature verification.
    after=book.now()
    require(now<=after<challenge['expires_at'] and 0<=after-supplied['proof']['observed_at']<=120 and book.monotonic()<deadline,'expired or clock drift during verification')
    return {'schema':SCHEMA,'authenticated':True,'write_authority':False,'enrollment_sha256':expected,'signer_role':role,'signer_boot':challenge['signer_boot'],'signer_key_sha256':config['keys'][role]['sha256'],'envelope_sha256':hashlib.sha256(canonical(env)).hexdigest(),'proof':supplied['proof']}
def verify_pair(config,expected,book,source_wire,receiver_wire):
    a=verify(config,expected,book,source_wire);b=verify(config,expected,book,receiver_wire)
    require(a['signer_role']=='source' and b['signer_role']=='receiver','pair role mismatch')
    h,relation_sha=enrollment(config,expected)
    result=o.comparison(config['relation'],relation_sha,a['proof'],b['proof'],book.now())
    result.update(authenticated=True,write_authority=False,signed_enrollment_sha256=h,source_envelope_sha256=a['envelope_sha256'],receiver_envelope_sha256=b['envelope_sha256'])
    return result
