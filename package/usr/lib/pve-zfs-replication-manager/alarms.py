"""Local, bounded alarm incidents. Acknowledgement never changes replication health."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import time

LEVELS={'UNKNOWN':1,'WARNING':2,'CRITICAL':3}
DEFAULT={'reminder_hours':3,'recovery_notice':True}

class AlarmStore:
    def __init__(self,state=None,clock=time.time):
        if state is None:
            from management import STATE
            state=STATE
        self.state=Path(state);self.clock=clock
    @contextlib.contextmanager
    def transaction(self,write=True):
        from management import safe_file,save
        path=self.state/'alarms.json';lock=self.state/'alarms.lock'
        self.state.mkdir(mode=0o700,parents=True,exist_ok=True)
        safe_file(path);safe_file(lock)
        fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as stream:
            deadline=time.monotonic()+3
            while True:
                try:fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB);break
                except BlockingIOError:
                    if time.monotonic()>=deadline:raise ValueError('Alarmspeicher belegt; erneut versuchen')
                    time.sleep(.05)
            if path.exists():
                with path.open('rb') as source:raw=source.read(2000001)
                if len(raw)>2000000:raise ValueError('Alarmspeicher überschreitet Größenlimit')
                data=json.loads(raw)
                if data.get('schema_version')!=1:raise ValueError('Unbekanntes Alarmformat')
            else:data={'schema_version':1,'incidents':{},'history':[],'rules':{},'last_observed':0,'last_background':0}
            yield data
            if not write:return
            data['history']=data['history'][-500:]
            resolved=sorted((row for row in data['incidents'].values() if not row['active']),key=lambda row:row['last_seen'],reverse=True)
            keep={row['id'] for row in resolved[:100]}
            data['incidents']={key:row for key,row in data['incidents'].items() if row['active'] or key in keep}
            save(path,data)
    def history(self,data,action,row=None,actor='collector',note=''):
        data['history'].append({'time':int(self.clock()),'action':action,'id':row['id'] if row else '',
            'entity':row['entity'] if row else '', 'severity':row['severity'] if row else '',
            'detail':(row['detail'] if row else '')[:700],'actor':actor,'note':note[:200]})
    def rule(self,data,kind,severity):return {**DEFAULT,**data['rules'].get('*|*',{}),**data['rules'].get(kind+'|'+severity,{})}
    def view(self,data):
        now=int(self.clock());rows=sorted(data['incidents'].values(),key=lambda row:(not row['active'],-LEVELS[row['severity']],-row['last_seen']))
        return {'schema_version':1,'available':True,'incidents':rows,'history':list(reversed(data['history'][-200:])),
            'rules':data['rules'],'defaults':DEFAULT,'last_observed':data['last_observed'],'last_background':data['last_background'],
            'background_fresh':bool(data['last_background'] and -60<=now-data['last_background']<=900),
            'active':sum(row['active'] for row in rows),'unacknowledged':sum(row['active'] and not row.get('ack') for row in rows),
            'limits':{'active_incidents':200,'resolved_incidents':100,'history_entries':500},
            'rule_kinds':sorted({row['kind'] for row in rows})}
    def observe(self,events,complete=True,background=False,observation_id=None):
        now=int(self.clock())
        with self.transaction() as data:
            if observation_id is not None and observation_id<data.get('observation_id',0):return self.view(data)
            if observation_id is not None:data['observation_id']=observation_id
            if now+60<data['last_observed']:raise ValueError('Systemzeit vor letztem Alarmcheck; keine Entwarnung')
            seen=set();overflow=False
            for event in events[:500]:
                severity=event.get('severity')
                if severity not in LEVELS:continue
                kind=str(event.get('kind',event.get('id','observation').split(':')[0]))[:80]
                entity=str(event.get('entity','node'))[:250]
                key=hashlib.sha256((kind+'\0'+entity).encode()).hexdigest()[:24]
                if key in seen:continue
                seen.add(key);row=data['incidents'].get(key)
                detail=str(event.get('detail',''))[:700]
                if row is None:
                    if sum(r['active'] for r in data['incidents'].values())>=200:overflow=True;continue
                    row={'id':key,'kind':kind,'entity':entity,'severity':severity,'detail':detail,'active':True,'revision':1,
                        'first_seen':now,'last_seen':now,'last_notice':now,'occurrences':1,'ack':None}
                    data['incidents'][key]=row;self.history(data,'opened',row)
                else:
                    old_severity=row['severity'];reopened=not row['active']
                    row.update(active=True,last_seen=now,severity=severity,detail=detail)
                    if reopened or old_severity!=severity:
                        row['revision']+=1
                        if reopened:row.update(first_seen=now,occurrences=row['occurrences']+1,ack=None,last_notice=now)
                        elif LEVELS[severity]>LEVELS[old_severity]:row.update(ack=None,last_notice=now)
                        self.history(data,'reopened' if reopened else 'severity_changed',row)
                    hours=self.rule(data,kind,severity)['reminder_hours']
                    if hours and not row.get('ack') and now-row['last_notice']>=hours*3600:
                        row['last_notice']=now;self.history(data,'reminder',row)
            if complete and not overflow:
                for key,row in data['incidents'].items():
                    if row['active'] and key not in seen:
                        row.update(active=False,resolved_at=now,revision=row['revision']+1)
                        self.history(data,'resolved',row)
                        if self.rule(data,row['kind'],row['severity'])['recovery_notice']:self.history(data,'recovery_notice',row)
            data['last_observed']=now
            if background:data['last_background']=now
            data['overflow']=overflow
            result=self.view(data);result['overflow']=overflow
            return result
    def acknowledge(self,request,actor):
        if actor!='root@pam':raise ValueError('Quittierung erfordert root@pam')
        if not isinstance(request,dict) or set(request)!={'id','revision','note'}:raise ValueError('Ungültige Quittierung')
        key=request['id'];revision=request['revision'];note=request['note']
        if not isinstance(key,str) or not re.fullmatch('[a-f0-9]{24}',key) or type(revision)!=int:raise ValueError('Ungültige Alarmidentität')
        if not isinstance(note,str) or len(note)>200:raise ValueError('Notiz maximal 200 Zeichen')
        with self.transaction() as data:
            row=data['incidents'].get(key)
            if not row or not row['active'] or row['revision']!=revision:raise ValueError('Alarmzustand geändert; Ansicht aktualisieren')
            if not row.get('ack'):
                row['ack']={'actor':actor,'time':int(self.clock()),'note':note};self.history(data,'acknowledged',row,actor,note)
            return {'acknowledged':True,'id':key}
    def configure(self,request,actor):
        if actor!='root@pam':raise ValueError('Alarmregeln erfordern root@pam')
        if not isinstance(request,dict) or set(request)!={'kind','severity','reminder_hours','recovery_notice'}:raise ValueError('Ungültige Alarmregel')
        kind=request['kind'];severity=request['severity'];hours=request['reminder_hours'];recovery=request['recovery_notice']
        if not isinstance(kind,str) or not re.fullmatch(r'\*|[a-zA-Z0-9_-]{1,80}',kind):raise ValueError('Ungültiger Ereignistyp')
        if severity not in (*LEVELS,'*') or (kind=='*')!=(severity=='*'):raise ValueError('Schweregrad oder globale Regel ungültig')
        if type(hours)!=int or hours not in (0,1,3,6,12,24) or type(recovery)!=bool:raise ValueError('Ungültiges Erinnerungsintervall')
        with self.transaction() as data:
            key=kind+'|'+severity
            if key not in data['rules'] and len(data['rules'])>=64:raise ValueError('Maximal 64 Alarmregeln')
            data['rules'][key]={'reminder_hours':hours,'recovery_notice':recovery}
            self.history(data,'rule_changed',actor=actor,note=key+' '+str(hours)+'h recovery='+str(recovery))
            return {'saved':True}
