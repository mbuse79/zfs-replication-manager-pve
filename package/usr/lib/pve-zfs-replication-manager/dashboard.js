/* AGPL-3.0-only. Native node panel, inspired by ZFSM 1.1. */
(function () {
    if (!caps.nodes['Sys.Audit']) { return; }
    // ZFSM's escaped display and IEC-byte helpers are injected here at build time.
    /* DISPLAY_HELPERS */
    var de = /(?:^|;\s*)PVELangCookie=de(?:[-_][^;]*)?(?:;|$)/.test(document.cookie) ||
        (!/PVELangCookie=/.test(document.cookie) && String(Proxmox.defaultLang || 'en').indexOf('de') === 0);
    var t = function (en, german) { return de ? german : en; };
    var safe = safeZFSValue;
    var intervalLabel = function(n) { n=Number(n); return n%60===0 ? (n/60)+' '+t(n===60?'hour':'hours',n===60?'Stunde':'Stunden') : n+' '+t('minutes','Minuten'); };
    var bytes = function(v) { return v === null || v === undefined ? '—' : zfsBytes(v); };
    var unknown = t('Not verified', 'Nicht verifiziert');
    var date = function (v) { return v ? safe(new Date(Number(v) * 1000).toLocaleString(de ? 'de-DE' : 'en-GB', {day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})) : '—'; };
    var status = function (v) {
        var colors = {OK:'#168347',WARNING:'#a96000',CRITICAL:'#bf2626',UNKNOWN:'#667085'};
        return '<span style="font-weight:600;color:' + (colors[v] || '#667085') + '">' + safe(v || 'UNKNOWN') + '</span>';
    };
    var store = function (fields) { return Ext.create('Ext.data.Store', {fields: fields, data: []}); };
    var externalJobs = store(['id','engine','origin','source_node','source','target_node','target',
        'guest','vmid','state','schedule','last_success','next_run','next_run_display','success_evidence']);
    var points = store(['guest','source','target','checkpoint','status','identity_verified']);
    var events = store(['id','entity','severity','detail']);
    var alarmRows=store(['id','revision','kind','entity','severity','detail','first_seen','last_seen','ack']);
    var alarmHistory=store(['time','action','entity','severity','detail','actor','note']);
    var targets = store(['name','used','available','quota','reservation']);
    var managedJobs = store(['id','guest','target','phase','verified','error','snapshot','ended','source','guest_label','health','message','checkpoint','schedule','retention','next_due_display','schedule_progress','last_success','run_count']);
    var guestInventory = store(['id','kind','vmid','name','state','arch','eligible','issues','disks']);
    var overviewGuests = store(['vmid','name','kind','state','protection','transfer','last','next']);
    var guestChoices = store(['id','label']);
    var poolChoices = store(['name','free','health']);
    var restoreJobs=store(['id','label']);
    var restorePoints=store(['snapshot_guid','snapshot','created','label']);
    var restoreRuns=store(['id','vmid','destination','snapshot_guid','phase','verified','error','started','ended']);
    var engines = store(['engine','path','version','trust','mode']);
    var grid = function (title, id, data, columns, extra) {
        return Object.assign({xtype:'grid',title:title,itemId:id,store:data,columns:columns,
            minHeight:180, height:240, margin:'0 0 12 0',columnLines:true,
            viewConfig:{emptyText:t('No data available. Refresh or configure an observation scope.',
                'Keine Daten vorhanden. Aktualisieren oder Beobachtungsumfang konfigurieren.'),deferEmptyText:false}},extra || {});
    };
    var cols = function (items) { return items.map(function (c) { return {text:c[0],dataIndex:c[1],flex:c[2] || 1,renderer:function(v,meta,record){if(meta&&(typeof v==='string'||typeof v==='number')){meta.tdAttr='data-qtip="'+safe(v)+'"';}return (c[3]||safe)(v,meta,record);}}; }); };
    var pointCols = cols([[t('Guest label','Gastbezeichnung'),'guest'],[t('Disk / source','Disk / Quelle'),'source',2],
        [t('Common snapshot','Gemeinsamer Snapshot'),'checkpoint',1,function (v) { return v ? date(v.creation) : '—'; }],
        [t('Identity','Identität'),'identity_verified',1,function (v) { return v ? t('GUID matched','GUID abgeglichen') : unknown; }],[t('Chain status','Kettenstatus'),'status',1,status]]);
    var runtime = function(v) {
        return v==='running' ? t('Running','Läuft') :
            v==='stopped' ? t('Stopped','Gestoppt') : t('Unknown','Unbekannt');
    };
    var protection = {
        none:t('No job','Kein Auftrag'), configured:t('No confirmed backup','Keine bestätigte Sicherung'),
        confirmed:t('Confirmed backup','Bestätigter Sicherungsstand'), error:t('Error','Fehler'),
        unknown:t('Unknown','Unbekannt')
    };
    var unknownValue=t('Unknown','Unbekannt');
    var externalOrigin={
        'native-pve':t('PVE replication configuration and state','PVE-Replikationskonfiguration und -zustand'),
        'zsync-config':t('Bashclub-zsync configuration and records','Bashclub-zsync-Konfiguration und Nachweise'),
        'systemd':'systemd', 'system-cron':t('System crontab','System-Crontab'), 'root-cron':t('Root crontab','Root-Crontab'),
        'periodic-cron':t('Periodic cron script','Periodisches Cron-Skript'),
        'zrm-observation':t('ZFS RM observation configuration','ZFS-RM-Beobachtungskonfiguration')
    };
    var externalState={running:t('Running','Läuft'),failed:t('Failed','Fehler'),idle:t('Idle','Inaktiv'),
        disabled:t('Disabled','Deaktiviert')};
    var externalEndpoint=function(side){
        return function(v,meta,record){
            var host=record.get(side+'_node');
            return safe(host&&v?host+' · '+v:host||v||unknownValue);
        };
    };
    var externalColumns=cols([
        [t('Engine','Software'),'engine',1],
        [t('Detection source','Erkennungsquelle'),'origin',1.3,function(v){return safe(externalOrigin[v]||unknownValue);}],
        [t('Source','Quelle'),'source',1.4,externalEndpoint('source')],
        [t('Target','Ziel'),'target',1.4,externalEndpoint('target')],
        [t('Guest','Gast'),'guest',.8,function(v,meta,rec){return safe(v||rec.get('vmid')||unknownValue);}],
        [t('Schedule','Zeitplan'),'schedule',1,function(v){return safe(v||unknownValue);}],
        [t('State','Zustand'),'state',.7,function(v){return safe(externalState[v]||unknownValue);}],
        [t('Last confirmed success','Letzter belegter Erfolg'),'last_success',1.2,function(v,meta,rec){
            if(!v){return safe(unknownValue);}
            var why=rec.get('success_evidence')==='native-last-sync'?
                t('PVE last_sync','PVE last_sync'):t('Bashclub-zsync dataset record','Bashclub-zsync-Datasetnachweis');
            return date(v)+'<br>'+safe(why);
        }],
        [t('Next run','Nächster Lauf'),'next_run',1.1,function(v,meta,rec){return v?date(v):safe(rec.get('next_run_display')||unknownValue);}]
    ]);
    var guestStates = function(r) {
        var managed=r.management.jobs||[], gaps=(r.inventory_errors||[]).concat(r.external_inventory_errors||[]);
        return (r.guests||[]).map(function(g) {
            var jobs=managed.filter(function(j){return j.guest===g.id;});
            var external=(r.external_jobs||[]).filter(function(j){
                return j.guest===g.id || j.verified_guest===g.id || (j.verified_guests||[]).indexOf(g.id)>=0;
            });
            var failed=jobs.some(function(j){return j.health==='CRITICAL'||j.phase==='failed'||j.phase==='blocked';}) ||
                external.some(function(j){return j.state==='failed';});
            var confirmed=jobs.some(function(j){return j.checkpoint_verified;}) || external.some(function(j){
                return j.verified_guest===g.id || (j.verified_guests||[]).indexOf(g.id)>=0;
            });
            var times=jobs.map(function(j){
                return j.last_success ? j.last_success.ended : (j.phase==='verified'&&j.checkpoint_verified ? j.checkpoint : null);
            }).concat(external.map(function(j){return j.last_success;})).filter(function(v){return Number(v)>0;});
            var due=jobs.map(function(j){return safe(j.next_due_display||'');})
                .concat(external.map(function(j){return j.next_run?date(j.next_run):safe(j.next_run_display||'');})).filter(Boolean);
            var active=jobs.some(function(j){return j.phase==='replicating';}) || external.some(function(j){return j.state==='running';});
            return {vmid:g.vmid,name:g.name,kind:g.kind,state:g.state,confirmed:confirmed,
                protection:failed?'error':confirmed?'confirmed':jobs.length||external.length?'configured':
                    gaps.length?'unknown':'none',
                transfer:active?t('Transferring','Übertragung läuft'):
                    jobs.some(function(j){return j.phase==='preparing';})?t('Preparing','Wird vorbereitet'):'—',
                last:times.length?Math.max.apply(null,times):null,next:due.length?due.join(' · '):'—'};
        });
    };
    var responseIssue = function(response) {
        var http=Number(response&&response.status)||0;
        var result=(response&&response.result)||{};
        var raw=[result.message,result.errors&&result.errors.node,response&&response.statusText]
            .filter(function(v){return typeof v==='string';}).join(' ').slice(0,2000);
        var code=(raw.match(/\bZRM_(?:NODE_MISMATCH|HELPER_UNAVAILABLE|INVENTORY_(?:FAILED|INVALID|TIMEOUT|READ_FAILED|TOO_LARGE))\b/)||[])[0];
        if(!code && /\b(?:no such method|method .* not implemented|no 'get' handler)\b/i.test(raw)){code='ROUTE_MISSING';}
        if(!code && (http===595||http===596||/\b(?:connection refused|no route to host|host is down)\b/i.test(raw))){code='NODE_CONNECTION';}
        var causes={
            ZRM_NODE_MISMATCH:t('The API answered for a different node.','Die API hat für einen anderen Knoten geantwortet.'),
            ZRM_HELPER_UNAVAILABLE:t('The inventory program is unavailable on the node.','Das Inventarprogramm fehlt auf dem Knoten.'),
            ZRM_INVENTORY_FAILED:t('The node could not collect its inventory.','Der Knoten konnte sein Inventar nicht abfragen.'),
            ZRM_INVENTORY_INVALID:t('The node returned an incompatible inventory response.','Der Knoten hat eine inkompatible Inventarantwort geliefert.'),
            ZRM_INVENTORY_TIMEOUT:t('The inventory check timed out on the node.','Die Inventarabfrage auf dem Knoten hat das Zeitlimit erreicht.'),
            ZRM_INVENTORY_READ_FAILED:t('The node could not read the inventory response.','Der Knoten konnte die Inventarantwort nicht lesen.'),
            ZRM_INVENTORY_TOO_LARGE:t('The node returned more inventory data than the API allows.','Der Knoten lieferte mehr Inventardaten als die API zulässt.'),
            ROUTE_MISSING:t('The ZFS RM API route is unavailable. Check the installation on the selected node and the node serving this session.','Die ZFS-RM-API-Route fehlt. Installation auf dem ausgewählten Knoten und dem Knoten dieser Sitzung prüfen.'),
            NODE_CONNECTION:t('Proxmox could not connect to the selected node.','Proxmox konnte den ausgewählten Knoten nicht erreichen.')
        };
        return {http:http,code:code,reason:causes[code]||
            (http===401?t('The session is no longer authenticated.','Die Sitzung ist nicht mehr angemeldet.'):
             http===403?t('This session cannot read the selected node.','Diese Sitzung darf den ausgewählten Knoten nicht lesen.'):
             http===404||http===501?causes.ROUTE_MISSING:
             !http?t('No HTTP response was received.','Es wurde keine HTTP-Antwort empfangen.'):
             t('The server returned an inventory error.','Der Server meldet einen Inventarfehler.'))};
    };
    var eventCols = cols([[t('Severity','Schweregrad'),'severity',.6,status],[t('Entity','Bezug'),'entity'],[t('Evidence / explanation','Beleg / Erklärung'),'detail',3]]);
    // Release capabilities, not selection or temporary job state, govern visibility.
    // The status API owns this list. Missing/malformed/stale capability data is read-only.
    var admin = Proxmox.UserName === 'root@pam' && !!caps.nodes['Sys.Modify'];
    var releaseFeatures = ['engine','local-jobs','schedule','retention','restore','guest-sets','alarms'];
    var featureOps = {
        'plan-engine':'engine','install-engine':'engine',
        'plan-job':'local-jobs','run-job':'local-jobs','plan-repeat':'local-jobs','repeat-job':'local-jobs',
        'plan-schedule':'schedule','apply-schedule':'schedule','start-scheduled':'schedule',
        'plan-retention':'retention','apply-retention':'retention','pin-checkpoint':'retention',
        'plan-restore':'restore','run-restore':'restore',
        'plan-guest-set':'guest-sets','run-guest-set':'guest-sets',
        'plan-guest-set-schedule':'guest-sets','run-guest-set-schedule':'guest-sets',
        'plan-guest-set-retire':'guest-sets','run-guest-set-retire':'guest-sets','pin-guest-set':'guest-sets',
        'plan-guest-set-restore':'guest-sets','run-guest-set-restore':'guest-sets',
        'ack-alarm':'alarms','alarm-rule':'alarms'
    };
    var actionFeatures={repeat:'local-jobs',schedule:'schedule',pause:'schedule',resume:'schedule',retention:'retention'};
    var readOps=['checkpoint-catalog','restore-catalog','guest-set-catalog','onboarding-seen'];
    var releaseAllowed=function(report,feature){
        if(!admin || !feature){return false;}
        var c=report&&report.write_capabilities;
        return !!(c&&c.schema===1&&c.active===true&&Array.isArray(c.features)&&
            c.features.every(function(x){return releaseFeatures.indexOf(x)!==-1;})&&
            !(report.observation&&report.observation.stale)&&
            feature.split('|').some(function(x){return c.features.indexOf(x)!==-1;}));
    };
    var gate=function(feature,config){config.zrmFeature=feature;config.hidden=true;return config;};
    var syncVisibility=function(owner,report){
        owner.query('[zrmFeature]').forEach(function(c){
            var visible=releaseAllowed(report,c.zrmFeature);
            if(c.tab){
                // Hide the actual tab button; tab cards are controlled by their layout.
                var tabs=c.ownerCt;
                if(!visible&&tabs&&tabs.getActiveTab&&tabs.getActiveTab()===c){
                    var first=tabs.items.items.find(function(other){return other!==c&&!other.zrmFeature;});
                    if(first){tabs.setActiveTab(first);}
                }
                c.tab.setVisible(visible);
            }else if(!c.zrmFeatureTab){c.setVisible(visible);}
        });
    };
    var guardTab=function(tabs,next){
        var owner=tabs.up('#zrm-dashboard');
        return !next||!next.zrmFeature||releaseAllowed(owner&&owner.zrmLastReport,next.zrmFeature);
    };
    var operationAllowed=function(report,op){
        return readOps.indexOf(op)!==-1 ? (op==='onboarding-seen'||admin) : releaseAllowed(report,featureOps[op]);
    };
    var managedGrid=function(id,title){
        var action=function(name,label,icon){var config={text:label,iconCls:icon,zrmAction:name,disabled:true,
            hidden:!admin,handler:function(btn){
                var g=btn.up('grid'),record=g.getSelectionModel().getSelection()[0];if(!record){return;}
                g.up('#zrm-dashboard').zrmJobAction(name,record.data);
            }};return actionFeatures[name]?gate(actionFeatures[name],config):config;};
        return grid(title,id,managedJobs,cols([
            [t('Guest / job','Gast / Auftrag'),'guest_label',1.1],[t('Source','Quelle'),'source',1.7],
            [t('Target parent','Ziel-Parent'),'target',1.5],[t('Last confirmed run','Letzter bestätigter Lauf'),'checkpoint',1.1,date],
            [t('Schedule','Zeitplan'),'schedule',1,function(v){return !v||!v.interval_minutes?t('Manual','Manuell'):(v.enabled?t('Every ','Alle ')+intervalLabel(v.interval_minutes):t('Paused','Pausiert'));}],
            [t('Retention','Aufbewahrung'),'retention',.9,function(v){return v&&v.enabled?t('Keep latest ','Neueste ')+safe(v.keep_last):t('Manual / off','Manuell / aus');}],
            [t('State','Zustand'),'phase',.8],[t('Health','Status'),'health',.7,status]
        ]),{height:260,tbar:[gate('local-jobs',{text:t('New job','Neuer Auftrag'),iconCls:'fa fa-plus',handler:function(btn){btn.up('#zrm-dashboard').zrmOpenSetup();}}),action('repeat',t('Run now','Jetzt starten'),'fa fa-play'),
            action('schedule',t('Schedule','Zeitplan'),'fa fa-clock-o'),action('pause',t('Pause schedule','Zeitplan pausieren'),'fa fa-pause'),
            action('resume',t('Resume schedule','Zeitplan fortsetzen'),'fa fa-play-circle'),action('details',t('History / log','Verlauf / Protokoll'),'fa fa-list'),action('checkpoints',t('Checkpoints','Sicherungsstände'),'fa fa-camera'),action('retention',t('Retention','Aufbewahrung'),'fa fa-clock-o')],
            listeners:{selectionchange:function(model,selection){
                var g=model.view&&model.view.ownerGrid;if(!g){return;}
                var r=selection[0]&&selection[0].data,policy=(r&&r.schedule)||{},p=g.up('#zrm-dashboard');
                var ready=p&&p.zrmLastReport&&p.zrmLastReport.management&&p.zrmLastReport.management.engine&&p.zrmLastReport.management.engine.ready;
                g.query('button[zrmAction]').forEach(function(b){
                    var disabled=!r||!admin||(b.zrmFeature&&!releaseAllowed(p&&p.zrmLastReport,b.zrmFeature));
                    if(r&&b.zrmAction==='repeat'){disabled=disabled||!ready||r.phase==='replicating'||r.phase==='preparing';}
                    if(r&&b.zrmAction==='pause'){disabled=disabled||!policy.enabled;}
                    if(r&&b.zrmAction==='resume'){disabled=disabled||policy.enabled||!policy.interval_minutes||r.phase!=='verified';}
                    b.setDisabled(!!disabled);
                });
            }}});
    };
    var setupPanel = gate('engine|local-jobs',{title:t('Setup','Einrichtung'),itemId:'zrm-setup',zrmFeatureTab:true,scrollable:true,bodyPadding:12,items:[
                {xtype:'component',itemId:'zrm-engine-state',html:''},
                {zrmFeature:'engine',hidden:true,xtype:'button',text:t('Prepare isolated Bashclub engine','Isolierte Bashclub-Engine vorbereiten'),itemId:'zrm-install-engine',margin:'0 0 12 0',
                    handler:function(btn){var p=btn.up('#zrm-dashboard');p.zrmRequest('plan-engine',{},function(r){p.zrmConfirm(r,'install-engine');});}},
                {zrmFeature:'local-jobs',hidden:true,xtype:'component',html:'<h2>'+t('Prepare a replication job','Replikationsauftrag vorbereiten')+'</h2><p>'+t(
                    'Select a discovered guest and a target pool. Preview first; the separate confirmed initial-transfer action writes only the explicitly listed source and target scope.',
                    'Erkannten Gast und Zielpool auswählen. Zuerst Vorschau prüfen. Die separate bestätigte Erstübertragung schreibt nur in den ausdrücklich aufgeführten Quell- und Zielumfang.')+'</p>'},
                grid(t('Discovered guests','Erkannte Gäste'),'zrm-guests',guestInventory,cols([
                    ['ID','vmid',.5],[t('Type','Typ'),'kind',.5],[t('Name','Name'),'name'],['Status','state',.7],
                    [t('Disks','Datenträger'),'disks',.5,function(v){return safe((v || []).length);}],
                    [t('Scope','Umfang'),'eligible',1,function(v){return v?t('ZFS disks resolved','ZFS-Disks zugeordnet'):t('Incomplete / blocked','Unvollständig / gesperrt');}]
                ]),{zrmFeature:'local-jobs',hidden:true}),
                {zrmFeature:'local-jobs',hidden:true,xtype:'form',itemId:'zrm-setup-form',bodyPadding:12,maxWidth:850,defaults:{anchor:'100%',labelWidth:180},items:[
                    {xtype:'combo',itemId:'zrm-setup-guest',fieldLabel:t('Source guest','Quellgast'),store:guestChoices,displayField:'label',valueField:'id',queryMode:'local',editable:false,allowBlank:false},
                    {xtype:'combo',itemId:'zrm-setup-pool',fieldLabel:t('Target pool','Zielpool'),store:poolChoices,displayField:'name',valueField:'name',queryMode:'local',editable:false,allowBlank:false},
                    {xtype:'textfield',itemId:'zrm-setup-parent',fieldLabel:t('Parent path in pool','Parent-Pfad im Pool'),value:'zrm',allowBlank:false,maxLength:120},
                    {xtype:'numberfield',itemId:'zrm-setup-quota',fieldLabel:t('Total quota (GiB, required for test)','Gesamtquota (GiB, für Test erforderlich)'),minValue:1,allowDecimals:false,allowBlank:false},
                    {xtype:'button',itemId:'zrm-setup-preview',text:t('Show preview','Vorschau anzeigen'),iconCls:'fa fa-search',handler:function(btn){btn.up('#zrm-dashboard').zrmPlan();}},
                    {xtype:'component',itemId:'zrm-setup-plan',padding:'14 0',html:''},
                    {xtype:'button',itemId:'zrm-run-job',text:t('Plan initial transfer','Erstübertragung vorbereiten'),disabled:true,
                        handler:function(btn){var p=btn.up('#zrm-dashboard');
                            if(!p.down('#zrm-setup-form').getForm().isValid()){return;}
                            var data={guest:p.down('#zrm-setup-guest').getValue(),pool:p.down('#zrm-setup-pool').getValue(),
                                parent:p.down('#zrm-setup-parent').getValue(),quota_gib:p.down('#zrm-setup-quota').getValue()};
                            p.zrmRequest('plan-job',data,function(r){p.zrmConfirm(r,'run-job');});
                        }}
                ]}
            ]});
    function openUpdates() {
        var admin=Proxmox.UserName==='root@pam' && !!caps.nodes['Sys.Modify'];
        var current=null, seq=0, channel='stable', seenVersion=null;
        var escape=function(s){return Ext.String.htmlEncode(String(s));};
        var info=Ext.create('Ext.Component',{padding:16,html:''});
        var apply=Ext.create('Ext.button.Button',{disabled:true,hidden:true,text:t('Install','Installieren'),handler:function(){
            var choice=current;
            if(!choice || !choice.allowed || choice.channel!==channel){return;}
            var to=choice.action==='rollback'?choice.previous:choice.available;
            Ext.Msg.confirm(t('Confirm package change','Paketwechsel bestätigen'),escape(choice.installed)+' → '+escape(to)+' ('+escape(channel)+')?',function(answer){
                if(answer==='yes' && choice===current && !win.destroyed){request(choice.action,choice.confirm);}
            });
        }});
        var win=Ext.create('Ext.window.Window',{title:'ZFS Replication Manager · Updates',modal:true,width:560,layout:'fit',
            items:[info],buttons:[{xtype:'checkbox',boxLabel:t('Include preview instead of stable','Vorschau statt stabiler Version'),listeners:{change:function(box,on){
                channel=on?'preview':'stable';request('status');
            }}},{text:t('Check manually','Jetzt prüfen'),handler:function(){request('check');}},apply,
            {text:t('Close','Schließen'),handler:function(){win.close();}}]});
        function request(action,confirmation){
            var n=++seq, write=action==='install'||action==='rollback';
            if(write){seenVersion=null;} current=null;apply.setDisabled(true);apply.hide();info.update(t('Checking…','Prüfung läuft…'));
            var params={channel:channel};
            if(write){params.confirm=confirmation;}
            Proxmox.Utils.API2Request({url:'/nodes/'+encodeURIComponent(nodename)+'/zfs-replication/update-'+action,
                method:write?'POST':'GET',params:params,
                failure:function(){if(n===seq && !win.destroyed){info.update('<b>'+t('Installed','Installiert')+'</b> '+escape(seenVersion||'–')+'<p>'+t('Check unavailable.','Prüfung nicht möglich.')+'</p>');}},
                success:function(res){
                    if(win.destroyed || n!==seq){return;}
                    var d=(res && res.result && res.result.data) || {state:'check-unavailable'};
                    if (!write && typeof d.installed==='string' && d.installed) {seenVersion=d.installed;}
                    var verified=d.verified===true && d.channel===channel && !d.error;
                    var messages={
                        'no-stable':t('No stable update available','Kein stabiles Update verfügbar'),
                        'no-preview':t('No newer preview','Keine neuere Vorschau verfügbar'),
                        'unsuitable-preview':t('Newer preview unsuitable for this installation','Neuere Vorschau nicht für diese Installation geeignet'),
                        'check-unavailable':t('Unable to check','Prüfung nicht möglich'),
                        'signed-route-required':t('Signed upgrade path required','Signierter Aktualisierungspfad fehlt')
                    };
                    if(d.error==='fresh-only' && channel==='preview'){d.state='unsuitable-preview';}
                    if(d.state){verified=false;}
                    info.update('<b>'+t('Installed','Installiert')+'</b> '+escape(d.installed||(!write && seenVersion)||'–')+
                        '<br><b>'+t('Available','Verfügbar')+'</b> '+escape(d.available||'–')+
                        '<br>'+ (channel==='preview'?t('Preview · experimental','Vorschau · experimentell'):t('Stable','Stabil'))+
                        '<p>'+escape(messages[d.state]||d.error|| (verified?t('Signature and packages verified','Signatur und Pakete geprüft'):t('Not verified','Nicht geprüft')))+'</p>'+
                        '<div style="white-space:pre-wrap;max-height:200px;overflow:auto">'+escape(d.changes||'')+'</div>');
                    if(admin && verified && d.allowed===true && /^(install|rollback)$/.test(d.action) && /^[a-f0-9]{64}$/.test(d.confirm)){
                        current=d;apply.setText(d.action==='rollback'?t('Roll back','Zurücksetzen'):t('Install','Installieren'));apply.show();apply.setDisabled(false);
                    }
                }});
        }
        win.show();request('status');
    }
    var panel = {
        xtype:'panel',title:'ZFS Replication Manager',itemId:'zrm-dashboard',iconCls:'fa fa-refresh',
        layout:'fit',bodyPadding:10,
        tbar:[{xtype:'component',html:'<b>BuMaVory · ZFS Replication Manager</b> <span style="opacity:.75">0.9.2 RC6 · Preview</span>'},
            '->',{text:'Updates',iconCls:'fa fa-download',handler:openUpdates},{text:t('Refresh','Aktualisieren'),iconCls:'fa fa-refresh',itemId:'zrm-refresh',handler:function (btn) { btn.up('#zrm-dashboard').zrmRefresh(); }}],
        items:[{xtype:'tabpanel',itemId:'zrm-tabs',deferredRender:false,listeners:{beforetabchange:guardTab},items:[
            {title:t('Overview','Übersicht'),iconCls:'fa fa-home',scrollable:true,bodyPadding:12,items:[
                {xtype:'component',itemId:'zrm-summary',html:'<p>'+t('Loading inventory…','Inventar wird geladen…')+'</p>'},
                {xtype:'button',itemId:'zrm-create-from-overview',text:t('Create job','Auftrag anlegen'),iconCls:'fa fa-plus',
                    hidden:true,margin:'0 0 12 0',handler:function(btn){btn.up('#zrm-dashboard').zrmOpenSetup();}},
                grid(t('Guests on this node','Gäste auf diesem Knoten'),'zrm-overview-guests',overviewGuests,
                    cols([['ID','vmid',.5],[t('Name','Name'),'name',1.2],
                        [t('Type','Typ'),'kind',.5,function(v){return v==='lxc'?'LXC':v==='qemu'?'VM':safe(v);}],
                        [t('Guest state','Gastzustand'),'state',.8,runtime],
                        [t('Protection','Schutzstatus'),'protection',1.6,function(v){return safe(protection[v]);}],
                        [t('Transfer','Übertragung'),'transfer',1],
                        [t('Last successful run','Letzter erfolgreicher Lauf'),'last',1.2,date],
                        [t('Next scheduled run','Nächster geplanter Lauf'),'next',1.5]]),
                    {height:420,hidden:true,viewConfig:{emptyText:t('No guests were found on this node.','Auf diesem Knoten wurden keine Gäste gefunden.'),deferEmptyText:false}}),
                grid(t('Externally managed','Extern verwaltet'),'zrm-external-overview',externalJobs,
                    externalColumns,{height:240,hidden:true})

            ]},
            {title:'Jobs',itemId:'zrm-jobs-page',layout:'fit',items:[
                {xtype:'tabpanel',itemId:'zrm-job-tabs',deferredRender:false,listeners:{beforetabchange:guardTab},items:[
                    {title:t('Jobs','Aufträge'),itemId:'zrm-job-list',scrollable:true,bodyPadding:10,items:[
                        managedGrid('zrm-managed-jobs',t('Managed by ZFS RM','Von ZFS RM verwaltet')),
                        {xtype:'component',html:'<p>'+t('External jobs are read-only because their schedules and retention are controlled by other software.',
                            'Externe Aufträge sind schreibgeschützt. Zeitpläne und Aufbewahrung werden von anderer Software gesteuert.')+'</p>'},
                        grid(t('Externally managed','Extern verwaltet'),'zrm-jobs',externalJobs,externalColumns,
                            {viewConfig:{emptyText:t('No external job evidence is available.','Es liegen keine Nachweise externer Aufträge vor.'),deferEmptyText:false}})
                    ]},setupPanel
                ]}
            ]},
            {title:t('Targets','Ziele'),layout:'fit',bodyPadding:10,items:[grid(t('Observed target datasets','Beobachtete Ziel-Datasets'),'zrm-targets',targets,
                cols([['Dataset','name',2],[t('Used','Belegt'),'used',1,bytes],[t('Available','Verfügbar'),'available',1,bytes],
                ['Quota','quota',1,function (v) { return v === null ? '—' : (v ? bytes(v) : t('Not set','Nicht gesetzt')); }],
                ['Reservation','reservation',1,bytes]]))]},
            {title:t('Guest recovery points','Gast-Sicherungsstände'),bodyPadding:12,scrollable:true,
             hidden:!admin,items:[
                {xtype:'textfield',itemId:'zrm-set-guest',fieldLabel:t('Guest ID','Gast-ID'),emptyText:'qemu/100'},
                {xtype:'textfield',zrmFeature:'guest-sets',hidden:true,itemId:'zrm-set-pool',fieldLabel:t('Backup ZFS pool','ZFS-Sicherungspool')},
                {xtype:'checkbox',zrmFeature:'guest-sets',hidden:true,itemId:'zrm-set-qga',boxLabel:t('Running QEMU with guest-agent filesystem freeze',
                    'Laufende QEMU-VM mit Dateisystem-Freeze über Gastagent')},
                {zrmFeature:'guest-sets',hidden:true,xtype:'button',text:t('Review transfer','Übertragung prüfen'),handler:function(btn){
                    var p=btn.up('#zrm-dashboard');
                    p.zrmRequest('plan-guest-set',{guest:p.down('#zrm-set-guest').getValue(),pool:p.down('#zrm-set-pool').getValue(),
                        consistency:p.down('#zrm-set-qga').getValue()?'qga_filesystems':'stopped_atomic'},
                        function(result){p.zrmConfirm(result,'run-guest-set');});
                }},
                {xtype:'button',margin:'0 8',text:t('Load recovery points','Sicherungsstände laden'),handler:function(btn){
                    btn.up('#zrm-dashboard').zrmLoadGuestSets();
                }},
                {xtype:'component',itemId:'zrm-set-points',padding:'12 0'},
                {xtype:'numberfield',zrmFeature:'guest-sets',hidden:true,itemId:'zrm-set-interval',fieldLabel:t('Interval in minutes (0 pauses)','Intervall in Minuten (0 pausiert)'),
                    minValue:0,maxValue:1440,allowDecimals:false,emptyText:'0 / 15 / 30 / 60 / 180 / 360 / 720 / 1440'},
                {zrmFeature:'guest-sets',hidden:true,xtype:'button',text:t('Review schedule','Zeitplan prüfen'),handler:function(btn){
                    var p=btn.up('#zrm-dashboard');
                    p.zrmRequest('plan-guest-set-schedule',{guest:p.down('#zrm-set-guest').getValue(),
                        minutes:p.down('#zrm-set-interval').getValue(),pool:p.down('#zrm-set-pool').getValue()},
                        function(result){p.zrmConfirm(result,'run-guest-set-schedule');});
                }},

                {xtype:'textfield',zrmFeature:'guest-sets',hidden:true,itemId:'zrm-set-point',fieldLabel:t('Recovery point ID','Sicherungsstand-ID')},
                {zrmFeature:'guest-sets',hidden:true,xtype:'button',text:t('Protect point','Stand schützen'),handler:function(btn){
                    btn.up('#zrm-dashboard').zrmPinGuestSet(true);
                }},
                {zrmFeature:'guest-sets',hidden:true,xtype:'button',margin:'0 8',text:t('Release protection','Schutz freigeben'),handler:function(btn){
                    btn.up('#zrm-dashboard').zrmPinGuestSet(false);
                }},
                {zrmFeature:'guest-sets',hidden:true,xtype:'button',text:t('Review point removal','Entfernung des Stands prüfen'),handler:function(btn){
                    var p=btn.up('#zrm-dashboard');
                    p.zrmRequest('plan-guest-set-retire',{guest:p.down('#zrm-set-guest').getValue(),
                        checkpoint:p.down('#zrm-set-point').getValue()},function(result){
                            p.zrmConfirm(result,'run-guest-set-retire');
                        });
                }},
                {xtype:'numberfield',zrmFeature:'guest-sets',hidden:true,itemId:'zrm-set-vmid',fieldLabel:t('New VMID','Neue VMID'),minValue:100,maxValue:999999999,allowDecimals:false},
                {xtype:'textfield',zrmFeature:'guest-sets',hidden:true,itemId:'zrm-set-storage',fieldLabel:t('Restore storage','Restore-Storage'),value:'local-zfs'},
                {zrmFeature:'guest-sets',hidden:true,xtype:'button',text:t('Review isolated restore','Isolierten Restore prüfen'),handler:function(btn){
                    var p=btn.up('#zrm-dashboard');
                    p.zrmRequest('plan-guest-set-restore',{guest:p.down('#zrm-set-guest').getValue(),
                        checkpoint:p.down('#zrm-set-point').getValue(),vmid:p.down('#zrm-set-vmid').getValue(),
                        storage:p.down('#zrm-set-storage').getValue()},function(result){p.zrmConfirm(result,'run-guest-set-restore');});
                }}
             ]},
            {title:t('Recovery catalog','Wiederherstellungskatalog'),itemId:'zrm-restore',bodyPadding:12,scrollable:true,items:[
                {zrmFeature:'restore',hidden:true,xtype:'component',html:'<h3>'+t('Restore into a new isolated CT','Wiederherstellung als neuer isolierter CT')+'</h3><p>'+t('Select a verified checkpoint and its saved configuration. The new unprivileged amd64 CT stays stopped, without network or autostart. AD domain controllers and special configurations are unsupported.','Bestätigten Stand mit gesicherter Konfiguration auswählen. Der neue unprivilegierte amd64-CT bleibt ausgeschaltet, ohne Netzwerk und Autostart. AD-Domain-Controller und Sonderkonfigurationen werden nicht unterstützt.')+'</p>'},
                {xtype:'form',itemId:'zrm-restore-form',hidden:!admin,maxWidth:850,bodyPadding:12,defaults:{anchor:'100%',labelWidth:190},items:[
                    {xtype:'combo',itemId:'zrm-restore-job',fieldLabel:t('Replication job','Replikationsauftrag'),store:restoreJobs,valueField:'id',displayField:'label',queryMode:'local',editable:false,allowBlank:false,
                        listeners:{change:function(field){var p=field.up('#zrm-dashboard');if(p){restorePoints.removeAll();p.down('#zrm-restore-point').setValue(null);}}}},
                    {xtype:'button',itemId:'zrm-restore-load',text:t('Load verified checkpoints','Bestätigte Sicherungsstände laden'),hidden:Proxmox.UserName!=='root@pam',handler:function(btn){var p=btn.up('#zrm-dashboard'),jid=p.down('#zrm-restore-job').getValue();if(!jid){return;}
                        p.zrmRequest('restore-catalog',{job:jid},function(data){restorePoints.loadData((data.checkpoints||[]).map(function(point){return Object.assign({},point,{label:new Date(point.created*1000).toLocaleString(de?'de-DE':'en-GB')+' · GUID '+point.snapshot_guid});}));
                            if(!restorePoints.getCount()){Ext.Msg.alert('Restore',t('No verified point with a supported saved configuration.','Kein bestätigter Stand mit unterstützter gesicherter Konfiguration vorhanden.'));}
                        });}},
                    {xtype:'combo',itemId:'zrm-restore-point',fieldLabel:t('Checkpoint','Sicherungsstand'),store:restorePoints,valueField:'snapshot_guid',displayField:'label',queryMode:'local',editable:false,allowBlank:false},
                    {xtype:'numberfield',zrmFeature:'restore',hidden:true,itemId:'zrm-restore-vmid',fieldLabel:t('New VMID','Neue VMID'),minValue:100,maxValue:999999999,allowDecimals:false,allowBlank:false},
                    {xtype:'textfield',zrmFeature:'restore',hidden:true,itemId:'zrm-restore-storage',fieldLabel:t('Destination ZFS storage','Ziel-ZFS-Storage'),value:'local-zfs',allowBlank:false,maxLength:64},
                    {xtype:'combo',zrmFeature:'restore',hidden:true,itemId:'zrm-restore-workload',fieldLabel:t('Workload confirmation','Gasttyp bestätigen'),store:Ext.create('Ext.data.Store',{fields:['value','label'],data:[{value:'ordinary-lxc',label:t('Ordinary test CT, not an AD domain controller','Gewöhnlicher Test-CT, kein AD-Domain-Controller')}]}),valueField:'value',displayField:'label',queryMode:'local',editable:false,allowBlank:false},
                    {xtype:'button',zrmFeature:'restore',hidden:true,itemId:'zrm-restore-preview',text:t('Review restore','Restore-Vorschau prüfen'),handler:function(btn){var p=btn.up('#zrm-dashboard');if(!p.down('#zrm-restore-form').getForm().isValid()){return;}
                        p.zrmRequest('plan-restore',{job:p.down('#zrm-restore-job').getValue(),snapshot_guid:p.down('#zrm-restore-point').getValue(),vmid:p.down('#zrm-restore-vmid').getValue(),storage:p.down('#zrm-restore-storage').getValue(),workload:p.down('#zrm-restore-workload').getValue()},function(result){p.zrmConfirm(result,'run-restore');});
                    }}
                ]},
                grid(t('Restore results · guest boot/content must be tested separately','Restore-Ergebnisse · Gaststart/Inhalt separat prüfen'),'zrm-restores',restoreRuns,
                    cols([['VMID','vmid',.4],[t('Destination','Ziel'),'destination',2],['Snapshot GUID','snapshot_guid',1.2],[t('Phase','Zustand'),'phase',.6],
                        [t('Ended','Beendet'),'ended',.7,date],[t('Error / partial state','Fehler / Teilzustand'),'error',2]]),{height:260})
            ]},
            {title:t('Alerts','Alarme'),itemId:'zrm-alerts',layout:'fit',bodyPadding:10,items:[
                {xtype:'tabpanel',items:[
                    {title:t('Active alerts','Aktive Alarme'),layout:'fit',items:[grid(t('Persistent incidents','Dauerhafte Meldungen'),'zrm-alarm-active',alarmRows,
                        cols([[t('Severity','Schweregrad'),'severity',.6,status],[t('Entity','Bezug'),'entity'],[t('Cause / evidence','Ursache / Beleg'),'detail',2.5],
                            [t('Since','Seit'),'first_seen',.8,date],[t('Last observed','Zuletzt geprüft'),'last_seen',.8,date],
                            [t('Acknowledged','Quittiert'),'ack',1,function(v){return v?safe(v.actor)+' · '+date(v.time)+' '+safe(v.note||''):t('Open','Offen');}]]),
                        {tbar:[{text:t('Acknowledge','Quittieren'),itemId:'zrm-ack-alarm',zrmFeature:'alarms',hidden:true,disabled:true,handler:function(btn){
                            var g=btn.up('grid'),row=g.getSelectionModel().getSelection()[0];if(!row){return;}var data=row.data,p=g.up('#zrm-dashboard');
                            Ext.Msg.prompt(t('Acknowledge alert','Alarm quittieren'),t('Optional note (200 characters). The fault remains active.','Optionale Notiz (200 Zeichen). Die Störung bleibt aktiv.'),function(answer,note){
                                if(answer==='ok'){if(note.length>200){Ext.Msg.alert('ZFS RM',t('Maximum 200 characters.','Maximal 200 Zeichen.'));return;}
                                    p.zrmRequest('ack-alarm',{id:data.id,revision:data.revision,note:note},function(){p.zrmRefresh();});}
                            });
                        }}],listeners:{selectionchange:function(model,selection){var g=model.view&&model.view.ownerGrid;if(g){g.down('#zrm-ack-alarm').setDisabled(!selection.length||!!selection[0].get('ack'));}}}})]},
                    {title:t('History','Historie'),layout:'fit',items:[grid(t('Last 200 events · local journal keeps 500','Letzte 200 Ereignisse · lokales Journal speichert 500'),'zrm-alarm-history',alarmHistory,
                        cols([[t('Time','Zeit'),'time',.8,date],[t('Event','Ereignis'),'action',1,function(v){var names={opened:t('Opened','Eröffnet'),reopened:t('Reopened','Erneut aufgetreten'),severity_changed:t('Severity changed','Schweregrad geändert'),acknowledged:t('Acknowledged','Quittiert'),resolved:t('Resolved','Behoben'),recovery_notice:t('Recovery notice','Entwarnung'),reminder:t('Reminder','Erinnerung'),rule_changed:t('Rule changed','Regel geändert')};return safe(names[v]||v);}],
                            [t('Entity','Bezug'),'entity'],[t('Evidence','Beleg'),'detail',2],[t('Actor / note','Akteur / Notiz'),'actor',1,function(v,meta,row){return safe(v)+' '+safe(row.get('note')||'');}]]))]},
                    {title:t('Rules','Regeln'),scrollable:true,items:[
                        {xtype:'component',padding:12,html:'<p>'+t('Rules apply to the local GUI journal. Acknowledged conditions remain visible. Reminders repeat only while unacknowledged. No external delivery.','Regeln gelten für das lokale GUI-Journal. Quittierte Störungen bleiben sichtbar. Erinnerungen wiederholen sich nur ohne Quittierung. Kein externer Versand.')+'</p>'},
                        {xtype:'form',itemId:'zrm-alarm-rules',bodyPadding:12,maxWidth:680,defaults:{anchor:'100%',labelWidth:170},items:[
                            {xtype:'combo',itemId:'zrm-rule-kind',fieldLabel:t('Event type','Ereignistyp'),store:Ext.create('Ext.data.Store',{fields:['value','label'],data:[{value:'*',label:t('All events (default)','Alle Ereignisse (Standard)')}]}),valueField:'value',displayField:'label',queryMode:'local',editable:false,value:'*',allowBlank:false},
                            {xtype:'combo',itemId:'zrm-rule-severity',fieldLabel:t('Severity','Schweregrad'),store:['*','UNKNOWN','WARNING','CRITICAL'],value:'*',editable:false,allowBlank:false},
                            {xtype:'combo',itemId:'zrm-rule-hours',zrmFeature:'alarms',hidden:true,fieldLabel:t('Reminder','Erinnerung'),store:Ext.create('Ext.data.Store',{fields:['value','label'],data:[0,1,3,6,12,24].map(function(n){return {value:n,label:n?intervalLabel(n*60):t('Off','Aus')};})}),valueField:'value',displayField:'label',queryMode:'local',editable:false,value:3,allowBlank:false},
                            {xtype:'checkbox',itemId:'zrm-rule-recovery',zrmFeature:'alarms',hidden:true,fieldLabel:t('Recovery notice','Entwarnung'),checked:true},
                            {xtype:'component',itemId:'zrm-rule-value',padding:'8 0',html:''},{xtype:'button',itemId:'zrm-rule-load',text:t('Load saved rule','Gespeicherte Regel laden'),handler:function(btn){var p=btn.up('#zrm-dashboard'),kind=p.down('#zrm-rule-kind').getValue(),severity=p.down('#zrm-rule-severity').getValue(),a=(p.zrmLastReport||{}).alarms||{},v=(a.rules||{})[kind+'|'+severity]||(a.rules||{})['*|*']||a.defaults||{reminder_hours:3,recovery_notice:true};p.down('#zrm-rule-hours').setValue(v.reminder_hours);p.down('#zrm-rule-recovery').setValue(v.recovery_notice);p.down('#zrm-rule-value').update('<p>'+t('Saved reminder: ','Gespeicherte Erinnerung: ')+safe(v.reminder_hours?' '+v.reminder_hours+' h':t('Off','Aus'))+' · '+t('Recovery notice: ','Entwarnung: ')+(v.recovery_notice?t('On','An'):t('Off','Aus'))+'</p>');}},
                            {xtype:'button',itemId:'zrm-rule-save',zrmFeature:'alarms',text:t('Save rule','Regel speichern'),hidden:true,handler:function(btn){var p=btn.up('#zrm-dashboard');
                                if(!p.down('#zrm-alarm-rules').getForm().isValid()){return;}
                                p.zrmRequest('alarm-rule',{kind:p.down('#zrm-rule-kind').getValue(),severity:p.down('#zrm-rule-severity').getValue(),reminder_hours:p.down('#zrm-rule-hours').getValue(),recovery_notice:p.down('#zrm-rule-recovery').getValue()},function(){p.zrmRefresh();});
                            }}
                        ]}
                    ]}
                ]}
            ]},
            {title:t('System & diagnostics','System & Diagnose'),itemId:'zrm-system-diagnostics',bodyPadding:12,scrollable:true,items:[
                {xtype:'component',html:'<h3>'+t('System status','Systemstatus')+'</h3><p>'+t(
                    'Engine discovery and background-check diagnostics.',
                    'Engine-Erkennung und Diagnose der Hintergrundprüfung.')+'</p>'},
                {xtype:'component',itemId:'zrm-integration-state',html:'<p>'+t(
                    'If the API is unavailable, run pve-zrm check and pve-zrm integration-status on the node.',
                    'Ist die API nicht verfügbar, auf dem Knoten pve-zrm check und pve-zrm integration-status ausführen.')+'</p>'},
                {xtype:'component',itemId:'zrm-own-engine',html:''},
                grid(t('Detected engine files (not executed)','Erkannte Engine-Dateien (nicht ausgeführt)'),'zrm-engines',engines,
                    cols([['Engine','engine'],[t('Path','Pfad'),'path',2],['Version','version',1,function (v) { return v ? safe(v) : unknown; }],
                    [t('Detection','Erkennung'),'trust',1,function(v){
                        return safe(v==='snapshot-management'?t('Snapshot management','Snapshot-Verwaltung'):
                            t('Executable file found','Programmdatei gefunden'));
                    }]])),
                {xtype:'component',itemId:'zrm-monitor-state',html:''},
                grid(t('Snapshot evidence','Snapshot-Nachweise'),'zrm-checkpoints',points,pointCols),
                grid(t('Check details','Prüfdetails'),'zrm-events-overview',events,eventCols)
            ]}
        ]}],
        bbar:[{xtype:'component',itemId:'zrm-foot',html:t('Preview · inventory','Vorschau · Inventar')}],
        zrmRequest:function(op,data,success){
            var p=this;
            if(!operationAllowed(p.zrmLastReport,op)){return;}
            Proxmox.Utils.API2Request({url:'/nodes/'+encodeURIComponent(nodename)+'/zfs-replication/'+op,method:'POST',
                params:{request:JSON.stringify(data)},timeout:65000,
                success:function(response){if(!p.destroyed){success(response.result.data);}},
                failure:function(response){Ext.Msg.alert(t('ZFS RM error','ZFS-RM-Fehler'),safe(response.htmlStatus || t('Request failed.','Anfrage fehlgeschlagen.')));}
            });
        },
        zrmPinGuestSet:function(pinned){
            var p=this, guest=p.down('#zrm-set-guest').getValue(), checkpoint=p.down('#zrm-set-point').getValue();
            Ext.Msg.confirm(t('Recovery point protection','Schutz des Sicherungsstands'),safe(checkpoint),function(answer){
                if(answer==='yes'){
                    p.zrmRequest('pin-guest-set',{guest:guest,checkpoint:checkpoint,pinned:pinned,confirm:true},
                        function(){p.zrmLoadGuestSets();});
                }
            });
        },
        zrmLoadGuestSets:function(){
            var p=this, states={complete:t('Complete','Vollständig'),running:t('Running','Läuft'),
                incomplete:t('Incomplete','Unvollständig'),retired:t('Removed','Entfernt'),
                retiring:t('Removal in progress','Entfernung läuft')};
            p.zrmRequest('guest-set-catalog',{guest:p.down('#zrm-set-guest').getValue()},function(data){
                var rows=data.points.concat(data.restores);
                var status=data.schedule.enabled
                    ? t('Schedule active','Zeitplan aktiv')+' · '+safe(data.schedule.interval)+' min'
                    : t('Schedule off','Zeitplan aus');
                p.down('#zrm-set-points').update('<p>'+status+(data.schedule.error?' · '+safe(data.schedule.error):'')+'</p>'+
                    (rows.map(function(row){
                    return '<p><b>'+safe(row.restore||row.run)+'</b> · '+safe(states[row.state]||row.state)+(row.pinned?' · '+t('Protected','Geschützt'):'')+
                        '<br>'+Object.keys(row.disks).map(function(slot){
                            var disk=row.disks[slot];
                            return safe(slot+' · '+(disk.snapshot_guid||disk.guid||'—'));
                        }).join('<br>')+(row.error?'<br>'+safe(row.error):'')+'</p>';
                }).join('')||t('No recovery points.','Keine Sicherungsstände.')));
            });
        },
        zrmApplyTask:function(op,plan){
            var p=this;
            p.zrmRequest(op,{plan:plan,confirm:true},function(data){
                Ext.defer(function(){if(!p.destroyed){p.zrmRefresh();}},2000);
                Ext.create('Proxmox.window.TaskViewer',{upid:data.upid,nodename:nodename,
                    taskDone:function(){if(!p.destroyed){p.zrmRefresh();}},listeners:{destroy:function(){if(!p.destroyed){p.zrmRefresh();}}}}).show();
            });
        },
        zrmConfirm:function(result,op){
            var p=this;if(!operationAllowed(p.zrmLastReport,op)){return;}var v=result.preview,details='';
            if(op==='run-guest-set-schedule'){
                details='<p>'+safe(v.guest)+' · '+(v.minutes?safe(v.minutes)+' min':t('Pause','Pausieren'))+'</p>'+
                    '<p>'+t('The guest must be stopped at run time. An incomplete point or a changed scope pauses the schedule.',
                        'Der Gast muss zum Laufzeitpunkt ausgeschaltet sein. Ein unvollständiger Stand oder ein geänderter Umfang pausiert den Zeitplan.')+'</p>';
            }else if(op==='run-guest-set-retire'){
                details='<p>'+t('Remove every listed snapshot belonging to this recovery point.',
                    'Alle aufgeführten Snapshots dieses Sicherungsstands entfernen.')+'</p><ul>'+
                    Object.keys(v.snapshots).map(function(snap){
                        return '<li>'+safe(snap+' · '+v.snapshots[snap])+'</li>';
                    }).join('')+'</ul>';
            }else if(op==='run-guest-set'||op==='run-guest-set-restore'){
                var restoring=op==='run-guest-set-restore';
                if(v.issues&&v.issues.length){
                    Ext.Msg.alert(t('Transfer blocked','Übertragung blockiert'),v.issues.map(safe).join('<br>'));
                    return;
                }
                details='<p>'+safe(v.guest)+' → '+safe(restoring?v.vmid+' · '+v.storage:v.target)+'</p>'+
                    '<p>'+safe(bytes(restoring?v.required_bytes:v.input_bytes))+' · '+
                    (restoring?t('New VMID, stopped, network detached, autostart off','Neue VMID, ausgeschaltet, ohne Netzwerk, Autostart aus'):
                        (v.consistency==='qga_filesystems'?
                            t('Running VM. Guest agent freezes supported filesystems for atomic snapshots and must confirm thaw. Application consistency is unverified.',
                              'Laufende VM. Der Gastagent friert unterstützte Dateisysteme für atomare Snapshots ein und muss das Auftauen bestätigen. Anwendungskonsistenz ist ungeprüft.'):
                            t('Stopped guest, atomic ZFS snapshots. Application consistency is unverified.',
                              'Ausgeschalteter Gast, atomare ZFS-Snapshots. Anwendungskonsistenz ist ungeprüft.')))+'</p><ul>'+
                    Object.keys(v.disks).map(function(slot){
                        var disk=v.disks[slot];
                        return '<li>'+safe(slot+' · '+(restoring?disk.source+' → '+disk.target:disk.dataset))+'</li>';
                    }).join('')+'</ul>';
            }else if(op==='install-engine'){
                details='<h3>'+t('Development engine – explicit opt-in','Entwicklungsengine – ausdrückliche Auswahl')+'</h3><p>'+safe(v.notice)+'</p><p>Commit: '+safe(v.commit)+'</p><p>'+safe(v.source)+'</p>';
            }else if(op==='apply-schedule'){
                details='<h3>'+t('Schedule authorization','Zeitplanfreigabe')+'</h3><p>'+safe(v.job)+' · '+safe(v.action)+'</p><p>'+t('Interval: ','Intervall: ')+safe(intervalLabel(v.interval_minutes))+' · UTC</p><p>'+ (v.dispatch==='bounded-no-catchup' && v.action!=='pause'
                    ? t('No catch-up after boot. Runs are serialized. Two minutes of waiting at most, then the next calendar date.',
                        'Kein Nachholen nach Boot. Läufe nacheinander. Höchstens zwei Minuten Wartezeit, danach nächster Kalendertermin.')
                    : t('Pausing leaves a running transfer active.','Pausieren lässt einen laufenden Transfer weiterlaufen.'))+'</p>';
            }else if(op==='apply-retention'){
                details='<h3>'+t('Retention authorization','Aufbewahrung freigeben')+'</h3><p>'+safe(v.job)+' · '+safe(v.mode)+'</p><p>'+t('Keep latest: ','Neueste Punkte behalten: ')+safe(v.keep_last)+'</p><p>'+safe(v.source||v.identity.source)+' → '+safe(v.target||(v.identity.target+'/'+v.identity.source))+'</p><p>'+safe(v.notice)+'</p>'+
                    '<p><b>'+t('Changing this policy does not delete immediately in automatic mode; cleanup starts after another verified transfer. Manual mode deletes the listed points now.','Die Automatik löscht erst nach einem weiteren bestätigten Transfer. Im manuellen Modus werden die aufgeführten Punkte jetzt entfernt.')+'</b></p><table style="width:100%"><tr><th>Snapshot</th><th>GUID</th></tr>'+
                    (v.candidates||[]).map(function(c){return '<tr><td>'+safe(c.snapshot)+'</td><td>'+safe(c.guid)+'</td></tr>';}).join('')+'</table><p>'+t('Protected examples: ','Geschützte Beispiele: ')+safe((v.protected_examples||[]).map(function(c){return c.snapshot+': '+c.reason;}).join('; ')||'—')+'</p>';
            }else if(op==='run-restore'){
                details='<h3>'+t('Restore as a new isolated CT','Restore als neuer isolierter CT')+'</h3><p>'+safe(v.guest)+' · '+date(v.created)+'</p><p>'+safe(v.replica+'@'+v.snapshot)+' → '+safe(v.destination.dataset)+'</p><p>Snapshot GUID: '+safe(v.snapshot_guid)+'</p><p>'+t('Saved config SHA256: ','Gesicherte Konfiguration SHA256: ')+safe(v.config_sha256)+'</p><p>'+t('Quota: ','Kontingent: ')+safe(bytes(v.size_bytes))+'</p><ul>'+[
                    t('New independent CT ','Neuer unabhängiger CT ')+v.vmid+t(' on ',' auf ')+v.destination.storage+t('; existing guests are kept.','; vorhandene Gäste bleiben erhalten.'),
                    t('No network interfaces, no autostart, no automatic guest start.','Keine Netzwerkkarten, kein Autostart, kein automatischer Gaststart.'),
                    t('Full send of the selected snapshot to a new dataset; no receive -F and no rollback.','Vollständiger Send des gewählten Einzel-Snapshots in ein neues Dataset; kein receive -F und kein Rollback.'),
                    t('Resources and supported features and console options are kept. Network and DNS settings, tags, protection and startup settings are omitted for the isolated test.','Ressourcen und unterstützte Features und Konsolenoptionen bleiben erhalten. Netzwerk- und DNS-Einstellungen, Tags, Schutz- und Startparameter werden für den isolierten Test nicht übernommen.'),
                    t('Crash-consistent only. Application and AD domain controller consistency are not verified.','Nur Crash-Konsistenz. Anwendungs- und AD-Domain-Controller-Konsistenz werden nicht nachgewiesen.'),
                    t('On failure, the new CT retains its create lock and any partial data for inspection.','Bei einem Fehler bleiben der create-Lock des neuen CT und ein möglicher Teilbestand zur Prüfung erhalten.')
                ].map(function(change){return '<li>'+safe(change)+'</li>';}).join('')+'</ul>';
            }else if(op==='repeat-job'){
                details='<h3>'+t('Incremental replication','Inkrementelle Replikation')+'</h3><p>'+safe(v.guest)+'</p><p>'+safe(v.source)+' → '+safe(v.target)+'</p><p>'+t('Common base GUID: ','Gemeinsame Basis-GUID: ')+safe(v.base_guid)+'</p>'+
                    (v.config_changed?'<p>'+t('Guest configuration changed; this confirmation authorizes its new state.','Gastkonfiguration geändert; diese Bestätigung gibt den neuen Stand frei.')+'</p>':'')+
                    '<ul>'+v.changes.map(function(c){return '<li>'+safe(c)+'</li>';}).join('')+'</ul>';
            }else{
                details='<h3>'+t('Initial local LXC transfer','Erste lokale LXC-Übertragung')+'</h3><p>'+safe(v.guest)+'</p><p>'+safe(v.source)+' → '+safe(v.target+'/'+v.source)+'</p><p>Quota: '+safe(bytes(v.quota))+'</p><p>'+safe(v.consistency)+'</p><ul>'+
                    v.changes.map(function(c){return '<li>'+safe(c)+'</li>';}).join('')+'</ul>';
            }
            var win=Ext.create('Ext.window.Window',{title:t('Review and confirm','Prüfen und bestätigen'),modal:true,width:760,maxHeight:700,scrollable:true,bodyPadding:16,
                items:[{xtype:'component',html:details},{xtype:'checkbox',itemId:'zrm-confirm-check',margin:'12 0',
                    boxLabel:t('I have reviewed this exact scope and approve these changes on the test host.','Ich habe diesen genauen Umfang geprüft und bestätige die Änderungen auf dem Testhost.'),
                    listeners:{change:function(box,value){win.down('#zrm-confirm-apply').setDisabled(!value);}}}],
                buttons:[{text:t('Cancel','Abbrechen'),handler:function(){win.close();}},{text:t('Confirm','Bestätigen'),itemId:'zrm-confirm-apply',disabled:true,
                    handler:function(btn){btn.setDisabled(true);p.zrmRequest(op,{plan:result.plan,confirm:true},function(data){
                        win.close();
                        Ext.defer(function(){if(!p.destroyed){p.zrmRefresh();}},2000);
                        Ext.create('Proxmox.window.TaskViewer',{upid:data.upid,nodename:nodename,taskDone:function(){if(!p.destroyed){p.zrmRefresh();}},
                            listeners:{destroy:function(){if(!p.destroyed){p.zrmRefresh();}}}}).show();
                    });}}]
            });p.zrmTrackWindow(win,featureOps[op]);win.show();
        },
        zrmOpenSetup:function(){
            if(!releaseAllowed(this.zrmLastReport,'local-jobs')){return;}
            this.down('#zrm-tabs').setActiveTab(this.down('#zrm-jobs-page'));
            this.down('#zrm-job-tabs').setActiveTab(this.down('#zrm-setup'));
            var onboarding=(this.zrmLastReport||{}).onboarding;
            if(onboarding&&onboarding.pending&&!this.zrmOnboardingChecked){
                this.zrmOnboardingChecked=true;
                this.zrmRequest('onboarding-seen',{},function(){});
            }
        },
        zrmOpenJobs:function(){this.down('#zrm-tabs').setActiveTab(this.down('#zrm-jobs-page'));this.down('#zrm-job-tabs').setActiveTab(this.down('#zrm-job-list'));},
        zrmCheckpoints:function(row){
            var p=this,offset=0,total=0,data=store(['name','guid','creation','pinned','held','own_hold','verified','base']);
            var win=Ext.create('Ext.window.Window',{title:t('Checkpoints','Sicherungsstände')+' · '+row.id,width:1040,height:560,modal:true,layout:'fit',items:[
                grid(t('Replica checkpoints','Replikat-Sicherungsstände'),'zrm-checkpoint-list',data,
                    cols([[t('Snapshot','Snapshot'),'name',2],['GUID','guid',1.3],[t('Created','Erstellt'),'creation',.9,date],
                        [t('Verified','Bestätigt'),'verified',.6,function(v){return v?t('Yes','Ja'):unknown;}],
                        [t('Protected','Geschützt'),'pinned',.6,function(v){return v?t('Yes','Ja'):'—';}],['ZFS Holds','held',.5],
                        [t('Base','Basis'),'base',.5,function(v){return v?t('Latest','Aktuell'):'—';}]]),
                    {height:null,tbar:[{zrmFeature:'retention',hidden:true,text:t('Protect point','Stand schützen'),itemId:'zrm-point-pin',disabled:true,handler:function(){change(true);}},
                        {zrmFeature:'retention',hidden:true,text:t('Remove own protection','Eigenen Schutz aufheben'),itemId:'zrm-point-unpin',disabled:true,handler:function(){change(false);}},'->',
                        {xtype:'component',html:t('Other ZFS holds and clones are never removed.','Andere ZFS-Holds und Klone werden nie entfernt.')}],
                     bbar:[{text:t('Previous','Zurück'),itemId:'zrm-points-prev',handler:function(){offset=Math.max(0,offset-100);load();}},
                        {xtype:'component',itemId:'zrm-points-page',html:''},{text:t('Next','Weiter'),itemId:'zrm-points-next',handler:function(){offset+=100;load();}}],
                     listeners:{selectionchange:function(model,selection){var r=selection[0];win.down('#zrm-point-pin').setDisabled(!r||!r.get('verified'));win.down('#zrm-point-unpin').setDisabled(!r||!r.get('verified')||(!r.get('pinned')&&!r.get('own_hold')));}}})
            ]});
            function load(){p.zrmRequest('checkpoint-catalog',{job:row.id,offset:offset},function(result){if(win.destroyed){return;}total=result.total;data.loadData(result.points||[]);win.down('#zrm-point-pin').setDisabled(true);win.down('#zrm-point-unpin').setDisabled(true);win.down('#zrm-points-prev').setDisabled(offset===0);win.down('#zrm-points-next').setDisabled(offset+100>=total);win.down('#zrm-points-page').update(safe((offset+1)+'–'+Math.min(offset+100,total)+' / '+total));});}
            function change(protect){if(!releaseAllowed(p.zrmLastReport,'retention')){return;}var record=win.down('#zrm-checkpoint-list').getSelectionModel().getSelection()[0];if(!record){return;}
                var guid=record.get('guid');Ext.Msg.confirm(t('Checkpoint protection','Sicherungsstand-Schutz'),
                    safe(guid)+' · '+(protect?t('Set an own ZFS hold on the replica?','Eigenen ZFS-Hold auf dem Replikat setzen?'):t('Release only the manager hold? Approved automatic retention may prune this point after a future transfer.','Nur den eigenen Hold aufheben? Eine freigegebene Aufbewahrung kann diesen Punkt nach einem späteren Transfer bereinigen.')),
                    function(answer){if(answer==='yes'){p.zrmRequest('pin-checkpoint',{job:row.id,snapshot_guid:guid,pinned:protect,confirm:true},function(){load();p.zrmRefresh();});}});
            }
            p.zrmTrackWindow(win);syncVisibility(win,p.zrmLastReport);win.show();load();
        },
        zrmRetention:function(row){
            var p=this;if(!releaseAllowed(p.zrmLastReport,'retention')){return;}var old=row.retention||{},win=Ext.create('Ext.window.Window',{title:t('Retention','Aufbewahrung')+' · '+row.id,width:640,modal:true,bodyPadding:16,
                items:[{xtype:'component',html:'<p>'+t('Keeps at least three newest checkpoints plus protected points/holds. No deletion is enabled by installation. Configurations and run/restore evidence stay intact.','Behält mindestens drei neueste Punkte sowie geschützte Stände/Holds. Installation aktiviert keine Löschung. Konfigurationen und Lauf-/Restore-Nachweise bleiben erhalten.')+'</p>'},
                    {xtype:'numberfield',itemId:'zrm-retention-keep',fieldLabel:t('Keep latest','Neueste behalten'),minValue:3,maxValue:999,allowDecimals:false,allowBlank:false,value:old.keep_last||7},
                    {xtype:'combo',itemId:'zrm-retention-mode',fieldLabel:t('Mode','Modus'),store:Ext.create('Ext.data.Store',{fields:['value','label'],data:[
                        {value:'manual',label:t('Prune once after this confirmation','Einmalig nach dieser Bestätigung bereinigen')},
                        {value:'automatic',label:t('After future verified transfers','Nach weiteren bestätigten Transfers')},
                        {value:'disable',label:t('Disable automatic pruning','Automatische Bereinigung deaktivieren')}]}),valueField:'value',displayField:'label',queryMode:'local',editable:false,allowBlank:false}],
                buttons:[{text:t('Cancel','Abbrechen'),handler:function(){win.close();}},{text:t('Review exact scope','Genauen Umfang prüfen'),itemId:'zrm-retention-plan',handler:function(){var keep=win.down('#zrm-retention-keep'),mode=win.down('#zrm-retention-mode');if(!keep.isValid()||!mode.isValid()){return;}
                    p.zrmRequest('plan-retention',{job:row.id,keep_last:keep.getValue(),mode:mode.getValue()},function(result){win.close();p.zrmConfirm(result,'apply-retention');});
                }}]});p.zrmTrackWindow(win,'retention');win.show();
        },
        zrmJobAction:function(action,row){
            var p=this;if(!admin||(actionFeatures[action]&&!releaseAllowed(p.zrmLastReport,actionFeatures[action]))){return;}
            if(action==='checkpoints'){p.zrmCheckpoints(row);return;}
            if(action==='retention'){p.zrmRetention(row);return;}
            if(action==='repeat'){p.zrmRequest('plan-repeat',{job:row.id},function(result){p.zrmConfirm(result,'repeat-job');});return;}
            if(action==='pause'||action==='resume'){
                p.zrmRequest('plan-schedule',{job:row.id,action:action,interval_minutes:null},function(result){p.zrmConfirm(result,'apply-schedule');});return;
            }
            if(action==='schedule'){
                var choices=Ext.create('Ext.data.Store',{fields:['value','label'],data:[15,30,60,180,360,720,1440].map(function(n){return {value:n,label:intervalLabel(n)};})});
                var win=Ext.create('Ext.window.Window',{title:t('Configure schedule','Zeitplan einrichten'),width:540,modal:true,bodyPadding:16,
                    items:[{xtype:'component',html:'<p>'+t('UTC calendar. After confirmation, no catch-up on boot. A busy dispatcher waits up to two minutes, then uses the next calendar date.','UTC-Kalender. Nach Bestätigung kein Nachholen beim Boot. Bei belegter Ausführung wartet der Termin bis zu zwei Minuten, danach gilt der nächste Kalendertermin.')+'</p>'},
                        {xtype:'combo',itemId:'zrm-schedule-interval',fieldLabel:t('Interval','Intervall'),store:choices,valueField:'value',displayField:'label',queryMode:'local',editable:false,
                            value:row.schedule&&row.schedule.interval_minutes,allowBlank:false}],
                    buttons:[{text:t('Cancel','Abbrechen'),handler:function(){win.close();}},{text:t('Review schedule','Zeitplan prüfen'),handler:function(){
                        var field=win.down('#zrm-schedule-interval');if(!field.isValid()){return;}
                        p.zrmRequest('plan-schedule',{job:row.id,action:'set',interval_minutes:field.getValue()},function(result){win.close();p.zrmConfirm(result,'apply-schedule');});
                    }}]});p.zrmTrackWindow(win,'schedule');win.show();return;
            }
            if(action==='details'){
                Proxmox.Utils.API2Request({url:'/nodes/'+encodeURIComponent(nodename)+'/zfs-replication/job-details',method:'GET',params:{job:row.id},
                    success:function(response){
                        if(p.destroyed){return;}var data=response.result.data;
                        var runs=(data.history||[]).map(function(run){return '<tr><td>'+date(run.ended)+'</td><td>'+safe(run.result)+'</td><td>'+safe(run.snapshot_guid||run.error||'—')+'</td></tr>';}).join('');
                        var cleanup='<h3>'+t('Retention history','Aufbewahrungsverlauf')+'</h3><p>'+t('Latest 10 runs; last 20 individual snapshot deletions. Full evidence remains in native tasks and private run records.','Letzte 10 Läufe; letzte 20 einzelne Snapshot-Löschungen. Vollständige Nachweise bleiben in PVE-Tasks und privaten Laufdateien.')+'</p><pre style="white-space:pre-wrap">'+safe(JSON.stringify({policy:data.retention||{},history:data.retention_history||[],actions:data.retention_actions||[]},null,2))+'</pre>';
                        var progress=row.schedule_progress, status='';
                        if(progress){
                            var states={waiting:t('Waiting for another run','Wartet auf anderen Lauf'),
                                deferred:t('Deferred to next calendar date','Bis zum nächsten Kalendertermin verschoben'),
                                running:t('Checking or transferring','Prüfung oder Transfer'), finished:t('Ended','Beendet'),
                                failed:t('Failed','Fehlgeschlagen'), paused:t('Paused','Pausiert'), unknown:t('Status unverified','Status ungeprüft')};
                            status='<p>'+safe(states[progress.state]||'—')+
                                (progress.next_check?' · '+t('Next check ','Nächste Prüfung ')+date(progress.next_check):'')+'</p>';
                        }
                        var html='<h3>'+safe(data.job)+'</h3><p>'+safe(data.phase)+'</p><p>'+t('Next systemd date: ','Nächster systemd-Termin: ')+safe(row.next_due_display||'—')+'</p>'+status+'<p>'+t('Last confirmed GUID: ','Letzte bestätigte GUID: ')+safe(data.last_success.snapshot_guid||'—')+'</p>'+
                            '<table style="border-spacing:10px"><tr><th>'+t('Time','Zeit')+'</th><th>'+t('Result','Ergebnis')+'</th><th>GUID / '+t('Error','Fehler')+'</th></tr>'+runs+'</table>'+cleanup+'<h3>'+t('Latest engine log','Letztes Engine-Protokoll')+'</h3><pre style="white-space:pre-wrap">'+safe(data.log_tail||t('No log available.','Kein Protokoll verfügbar.'))+'</pre>';
                        Ext.create('Ext.window.Window',{title:t('Job history and evidence','Auftragsverlauf und Nachweise'),width:900,height:600,modal:true,scrollable:true,bodyPadding:16,html:html}).show();
                    },failure:function(response){Ext.Msg.alert(t('Error','Fehler'),safe(response.htmlStatus));}
                });
            }
        },
        zrmPlan:function () {
            var p=this,r=p.zrmLastReport,output=p.down('#zrm-setup-plan');
            var fail=function(message){output.update('<p style="color:#bf2626">'+safe(message)+'</p>');return null;};
            if(!r){return fail(t('Refresh inventory first.','Zuerst das Inventar aktualisieren.'));}
            if(!p.down('#zrm-setup-form').getForm().isValid()){return fail(t('Check the form fields.','Formularfelder prüfen.'));}
            var id=p.down('#zrm-setup-guest').getValue(),pool=p.down('#zrm-setup-pool').getValue();
            var parent=String(p.down('#zrm-setup-parent').getValue() || '');
            var guest=(r.guests || []).find(function(g){return g.id===id;});
            var target=(r.pools || []).find(function(x){return x.name===pool;});
            if(!guest || !target){return fail(t('Select a guest and target pool.','Gast und Zielpool auswählen.'));}
            if(!guest.eligible){return fail(t('Guest disk scope is incomplete or blocked.','Gast-Datenträger sind unvollständig oder gesperrt.'));}
            if(target.health!=='ONLINE'){return fail(t('Target pool is not ONLINE.','Zielpool ist nicht ONLINE.'));}
            if(!/^[A-Za-z0-9_.:-]+(?:\/[A-Za-z0-9_.:-]+)*$/.test(parent) || parent.split('/').some(function(x){return x==='.' || x==='..';})){
                return fail(t('Invalid parent path.','Ungültiger Parent-Pfad.'));
            }
            var destination=pool+'/'+parent+'/'+guest.kind+'-'+guest.vmid;
            if(destination.length>255){return fail(t('Target path is too long.','Zielpfad ist zu lang.'));}
            var collision=(r.dataset_names || []).some(function(name){return name===destination || name.indexOf(destination+'/')===0;});
            if(collision){return fail(t('Target guest path already exists. Import needs a separate workflow.','Zielpfad für den Gast existiert bereits. Import benötigt einen separaten Ablauf.'));}
            if(guest.disks.some(function(d){return d.dataset===destination || d.dataset.indexOf(destination+'/')===0 || destination.indexOf(d.dataset+'/')===0;})){
                return fail(t('Source and target paths overlap.','Quell- und Zielpfade überschneiden sich.'));
            }
            var root=(r.pool_roots || []).find(function(d){return d.name===pool;});
            if(!root || root.available===null){return fail(t('Target capacity is not verified.','Zielkapazität ist nicht verifiziert.'));}
            var available=Math.min(root.available,target.free),used=guest.disks.reduce(function(n,d){return n+d.used;},0);
            var input=p.down('#zrm-setup-quota').getValue(),quota=(input===null || input==='')?null:Number(input)*Math.pow(1024,3);
            if(quota!==null && (!Number.isSafeInteger(quota) || quota<Math.pow(1024,3) || quota>available || quota<used)){
                return fail(t('Quota must cover current source usage and fit available target space.','Quota muss die aktuelle Quellbelegung abdecken und in den verfügbaren Zielraum passen.'));
            }
            if(used>available){return fail(t('Current source usage exceeds target space.','Aktuelle Quellbelegung überschreitet den Zielraum.'));}
            var same=guest.disks.some(function(d){return d.dataset.split('/')[0]===pool;});
            var rows=guest.disks.map(function(d){return '<tr><td>'+safe(d.drive)+'</td><td>'+safe(d.dataset)+'</td><td>'+safe(destination+'/'+d.dataset)+'</td><td>'+safe(d.guid)+'</td></tr>';}).join('');
            output.update('<h3>'+t('Preview – no changes applied','Vorschau – keine Änderungen ausgeführt')+'</h3><p>'+safe(guest.name)+' · '+safe(id)+'</p>'+
                '<table style="width:100%;border-spacing:8px"><tr><th>Disk</th><th>'+t('Source','Quelle')+'</th><th>'+t('Planned target','Geplantes Ziel')+'</th><th>GUID</th></tr>'+rows+'</table><p>'+
                t('Current source usage: ','Aktuelle Quellbelegung: ')+safe(bytes(used))+' · '+t('Available target: ','Verfügbares Ziel: ')+safe(bytes(available))+'</p><p>Quota: '+
                (quota===null?t('not requested','nicht angefordert'):safe(bytes(quota)))+' · Reservation: '+t('not requested','nicht angefordert')+'</p>'+
                (same?'<p style="color:#a96000">'+t('Same pool: no protection against pool failure.','Gleicher Pool: kein Schutz vor Poolausfall.')+'</p>':'')+
                '<p>'+t('Actual transfer size, future snapshots and guest consistency require engine preflight.','Tatsächliche Transfergröße, zukünftige Snapshots und Gastkonsistenz benötigen eine Engine-Vorprüfung.')+'</p><p><b>'+
                t('A separate server preview and explicit confirmation are required for the initial transfer. No schedule or restore is configured.','Für die Erstübertragung folgen eine separate Server-Vorprüfung und ausdrückliche Bestätigung. Kein Zeitplan und kein Restore werden eingerichtet.')+'</b></p>');
            return {guest:id,target:destination,quota:quota,read_only:true};
        },
        zrmTrackWindow:function(win,feature){
            this.zrmWindows=this.zrmWindows||[];this.zrmWindows.push({win:win,feature:feature});
        },
        zrmApplyCapabilities:function(){
            var p=this;syncVisibility(p,p.zrmLastReport);
            p.zrmWindows=(p.zrmWindows||[]).filter(function(entry){
                if(entry.win.destroyed){return false;}
                if(entry.feature&&!releaseAllowed(p.zrmLastReport,entry.feature)){entry.win.close();return false;}
                syncVisibility(entry.win,p.zrmLastReport);return true;
            });
            if(!releaseAllowed(p.zrmLastReport,'local-jobs')){p.down('#zrm-create-from-overview').hide();}
        },
        zrmUnavailable:function(response) {
            var p=this;
            if(p.destroyed){return;}
            [externalJobs,points,events,targets,engines,guestInventory,guestChoices,poolChoices,managedJobs,
                alarmRows,alarmHistory,restoreRuns,restoreJobs,restorePoints].forEach(function(s){s.removeAll();});
            p.zrmLastReport=null;p.zrmApplyCapabilities();
            p.down('#zrm-setup-plan').update('');
            p.down('#zrm-run-job').setDisabled(true);
            p.down('#zrm-ack-alarm').setDisabled(true);
            p.down('#zrm-alerts').setTitle(t('Alerts · unavailable','Alarme · nicht verfügbar'));
            p.down('#zrm-monitor-state').update(t('Alert data is unavailable.','Alarmdaten sind nicht verfügbar.'));
            p.down('#zrm-create-from-overview').hide();
            p.down('#zrm-external-overview').hide();
            var issue=responseIssue(response);
            var last=p.zrmLastSuccess ? safe(new Date(p.zrmLastSuccess).toLocaleString(de?'de-DE':'en-GB')) :
                t('No successful query yet','Bisher keine erfolgreiche Abfrage');
            if(p.zrmLastSuccess){
                p.down('#zrm-overview-guests').setTitle(t('Guests · stale data','Gäste · veraltete Daten'));
            }
            var detail='GET /nodes/'+encodeURIComponent(nodename)+'/zfs-replication/status';
            p.down('#zrm-summary').update('<h2>'+safe(nodename)+'</h2><p><b>'+
                t('Inventory unavailable','Inventar nicht verfügbar')+'</b> · '+safe(issue.reason)+'</p><p>'+
                t('Last successful query: ','Letzte erfolgreiche Abfrage: ')+last+'</p><details><summary>'+
                t('Technical details','Technische Details')+'</summary><p>'+safe(detail)+'<br>'+
                (issue.http?'HTTP '+safe(issue.http):t('No HTTP status','Kein HTTP-Status'))+
                (issue.code?' · '+safe(issue.code):'')+'</p></details>');
            p.down('#zrm-foot').update(t('Use Refresh to retry.','Zum Wiederholen „Aktualisieren“ wählen.'));
        },
        zrmRefresh:function () {
            var p=this, button=p.down('#zrm-refresh');
            if (p.destroyed) { return; }
            if (p.zrmLoading) { p.zrmRefreshPending=true; return; }
            p.zrmLoading=true;button.setDisabled(true);
            Proxmox.Utils.API2Request({url:'/nodes/'+encodeURIComponent(nodename)+'/zfs-replication/status',method:'GET',timeout:60000,
                success:function (response) {
                    if (p.destroyed) { return; }
                    var r=response.result&&response.result.data;
                    if(!r||!r.management||!Array.isArray(r.guests)||!r.observed_at){
                        p.zrmUnavailable({status:response.status,result:{message:'ZRM_INVENTORY_INVALID'}});
                        return;
                    }
                    if(r.node&&r.node!==nodename){
                        p.zrmUnavailable({status:response.status,result:{message:'ZRM_NODE_MISMATCH'}});
                        return;
                    }
                    p.zrmLastReport=r;p.zrmApplyCapabilities();
                    var integration=r.integration_monitor||{}, units=integration.units||{};
                    var labels={ok:t('Checked','Geprüft'),package_busy:t('Waiting for package management','Wartet auf Paketverwaltung'),
                        package_unconfigured:t('Waiting for package configuration','Wartet auf Paketkonfiguration'),
                        installer_busy:t('Waiting for installer','Wartet auf Installer'),integration_busy:t('Waiting for integration lock','Wartet auf Integrationssperre'),
                        zfsm_busy:t('Waiting for ZFSM integration check','Wartet auf ZFSM-Integrationsprüfung'),
                        pve_services_pending:t('Waiting for PVE web services','Wartet auf PVE-Webdienste'),
                        check_failed:t('Compatibility check failed','Kompatibilitätsprüfung fehlgeschlagen'),
                        repair_failed:t('Repair failed','Reparatur fehlgeschlagen'),status_unreadable:t('Status unreadable','Status nicht lesbar')};
                    var monitor=['path','timer'].map(function(kind){
                        return kind+' · '+(units['pve-zrm-reconcile.'+kind]==='active'?t('active','aktiv'):t('inactive or unknown','inaktiv oder unbekannt'));
                    }).join(' / ');
                    p.down('#zrm-integration-state').update('<h3>'+t('Integration monitoring','Integrationsüberwachung')+'</h3>'+
                        '<p>'+safe(monitor)+' · '+safe(labels[integration.state]||t('Awaiting first check','Erste Prüfung ausstehend'))+'</p>'+
                        '<p>'+t('Last successful check','Letzte erfolgreiche Prüfung')+' · '+safe(integration.last_check||'—')+'<br>'+
                        t('Last repair','Letzte Reparatur')+' · '+safe(integration.last_repair||'—')+' · '+
                        (integration.repair_result==='ok'?t('successful','erfolgreich'):integration.repair_result==='failed'?t('failed','fehlgeschlagen'):'—')+'</p>'+
                        '<p>'+t('For error details, run journalctl -u pve-zrm-reconcile.service on this node.',
                            'Fehlerdetails auf diesem Knoten mit journalctl -u pve-zrm-reconcile.service abrufen.')+'</p>');
                    p.zrmLastSuccess=r.observed_at;
                    var selected={};['zrm-managed-jobs'].forEach(function(id){var g=p.down('#'+id),r=g.getSelectionModel().getSelection()[0];if(r){selected[id]=r.get('id');}});
                    managedJobs.loadData((r.management || {}).jobs || []);
                    Object.keys(selected).forEach(function(id){var record=managedJobs.findRecord('id',selected[id],0,false,true,true);if(record){p.down('#'+id).getSelectionModel().select(record);}});
                    ['zrm-managed-jobs'].forEach(function(id){var g=p.down('#'+id);g.setHeight(Math.min(360,Math.max(180,100+managedJobs.getCount()*35)));g.fireEvent('selectionchange',g.getSelectionModel(),g.getSelectionModel().getSelection());});

                    var engine=(r.management || {}).engine;
                    p.down('#zrm-engine-state').update('<p><b>Bashclub-zsync</b> · '+
                        (engine&&engine.ready?t('isolated engine ready','isolierte Engine bereit'):t('not installed for managed transfers','für verwaltete Übertragungen noch nicht installiert'))+
                        (releaseAllowed(r,'local-jobs')?' · '+t('Local LXC transfer with verified checkpoints.','Lokale LXC-Übertragung mit bestätigten Sicherungsständen.'):'')+'</p>');
                    p.down('#zrm-own-engine').update('<p><b>Bashclub-zsync</b> · '+(engine&&engine.ready?t('isolated payload SHA256 verified','isolierter Payload per SHA256 bestätigt'):t('not installed or checksum unverified','nicht installiert oder Prüfsumme unbestätigt'))+' · '+safe(engine&&engine.commit||'—')+'</p>');
                    p.down('#zrm-install-engine').setDisabled(!!(engine&&engine.ready));
                    p.down('#zrm-run-job').setDisabled(!(engine&&engine.ready&&Proxmox.UserName==='root@pam'));
                    guestInventory.loadData(r.guests || []);
                    guestChoices.loadData((r.guests || []).map(function(g){return {id:g.id,label:(g.kind==='lxc'?'CT ':'VM ')+g.vmid+' · '+g.name};}));
                    poolChoices.loadData(r.pools || []);
                    p.down('#zrm-setup-plan').update('');
                    externalJobs.loadData(r.external_jobs||[]); points.loadData(r.disks.concat((r.management.jobs||[]).map(function(j){return {guest:j.guest_label||j.guest,source:j.source,target:j.target,checkpoint:j.checkpoint?{creation:j.snapshot_created||j.checkpoint}:null,identity_verified:j.health==='OK',status:j.health||'UNKNOWN'};})));events.loadData(r.events);targets.loadData(r.targets);engines.loadData(r.engines || []);
                    restoreJobs.loadData((r.management.jobs||[]).map(function(job){return {id:job.id,label:(job.guest_label||job.guest)+' · '+job.id};}));
                    restoreRuns.loadData(r.restores||[]);
                    var a=r.alarms||{},active=(a.incidents||[]).filter(function(row){return row.active;});
                    var alarmGrid=p.down('#zrm-alarm-active'),alarmSelected=alarmGrid.getSelectionModel().getSelection()[0],alarmId=alarmSelected&&alarmSelected.get('id');
                    alarmRows.loadData(active);alarmHistory.loadData(a.history||[]);
                    var alarmRecord=alarmId&&alarmRows.findRecord('id',alarmId,0,false,true,true);
                    if(alarmRecord){alarmGrid.getSelectionModel().select(alarmRecord);}
                    p.down('#zrm-ack-alarm').setDisabled(!alarmRecord||!!alarmRecord.get('ack'));
                    p.down('#zrm-alerts').setTitle(t('Alerts','Alarme')+(a.available&&a.background_fresh&&!(r.inventory_errors||[]).length?' ('+a.unacknowledged+')':
                        ' · '+t('Unknown','Unbekannt')));
                    p.down('#zrm-rule-kind').getStore().loadData([{value:'*',label:t('All events (default)','Alle Ereignisse (Standard)')}].concat((a.rule_kinds||[]).map(function(k){return {value:k,label:k};})));
                    p.down('#zrm-monitor-state').update('<h3>'+t('Local alarm monitoring','Lokale Alarmüberwachung')+'</h3><p>'+t('Background check every 5 minutes. Last background check: ','Hintergrundprüfung alle 5 Minuten. Letzte Hintergrundprüfung: ')+date(a.last_background)+' · '+(a.background_fresh?'OK':'UNKNOWN')+'</p><p>'+safe(a.error||'')+'</p>');
                    var managedCount=(r.management.jobs||[]).length;
                    var externalCount=externalJobs.getCount();
                    var total=managedCount+externalCount;
                    var gaps=r.inventory_errors||[];
                    var externalGaps=r.external_inventory_errors||[];
                    var jobCountKnown=gaps.indexOf('jobs-config')<0&&!externalGaps.length;
                    var guestGrid=p.down('#zrm-overview-guests');
                    var guests=guestStates(r);
                    guestGrid.setVisible(guests.length>0||!gaps.length);
                    overviewGuests.loadData(guests);
                    p.down('#zrm-external-overview').setVisible(externalCount>0);
                    guestGrid.setTitle(t('Guests on this node','Gäste auf diesem Knoten'));
                    var observed=safe(new Date(r.observed_at).toLocaleString(de?'de-DE':'en-GB'));
                    var issues=[], observation=r.observation||{};
                    if(observation.stale){issues.push(t('Observation is stale.','Der Beobachtungsstand ist veraltet.'));}
                    if(observation.busy){issues.push(t('A new observation is running.','Eine neue Erhebung läuft.'));}
                    if(gaps.length){issues.push(t('Inventory is incomplete. See check details.','Das Inventar ist unvollständig. Siehe Prüfdetails.'));}
                    if(externalGaps.length){issues.push(t('External replication evidence is incomplete.',
                        'Die Nachweise zu externen Replikationen sind unvollständig.'));}
                    if(!a.available){issues.push(t('Alert data is unavailable.','Alarmdaten sind nicht verfügbar.'));}
                    else if(!a.background_fresh){issues.push(t('The background check has not been confirmed recently.','Die Hintergrundprüfung wurde zuletzt nicht bestätigt.'));}
                    if(r.status==='UNKNOWN'&&!issues.length&&total){
                        issues.push(t('A current replication status could not be verified. See check details.','Ein aktueller Replikationsstatus konnte nicht bestätigt werden. Siehe Prüfdetails.'));
                    }
                    p.down('#zrm-summary').update('<h2>'+safe(nodename)+'</h2><p>'+
                        t('Observation recorded: ','Beobachtungsstand vom: ')+observed+(observation.cached?' · '+t('cached','zwischengespeichert'):'')+'</p>'+
                        (jobCountKnown&&!total?'<p><b>'+t('No replication configured yet','Noch keine Replikation eingerichtet')+'</b></p>':'')+
                        '<p>'+t('Managed by ZFS RM: ','Von ZFS RM verwaltet: ')+safe(managedCount)+' · '+
                        t('External jobs detected: ','Erkannte externe Aufträge: ')+(jobCountKnown||externalCount?safe(externalCount):safe(unknownValue))+' · '+
                        t('Guests with confirmed backup: ','Gäste mit belegtem Sicherungsstand: ')+
                        (gaps.length||externalGaps.length?safe(unknownValue):safe(guests.filter(function(g){return g.confirmed;}).length))+'</p>'+
                        '<p>'+t('Active alerts: ','Aktive Alarme: ')+
                            (a.available&&!gaps.length&&a.background_fresh?safe(a.active):t('Unknown','Unbekannt'))+'</p>'+
                        (issues.length?'<ul><li>'+issues.map(safe).join('</li><li>')+'</li></ul>':''));
                    p.down('#zrm-create-from-overview').setVisible(jobCountKnown&&!total&&!gaps.length&&releaseAllowed(r,'local-jobs'));
                    p.down('#zrm-foot').update(safe(t('Observed at ','Erfasst am '))+observed);
                },
                failure:function(response) { p.zrmUnavailable(response); },
                callback:function () {
                    p.zrmLoading=false;
                    if(!p.destroyed) {
                        button.setDisabled(false);
                        if(p.zrmRefreshPending){p.zrmRefreshPending=false;Ext.defer(function(){if(!p.destroyed){p.zrmRefresh();}},10);}
                    }
                }
            });
        },
        listeners:{afterrender:function (p) {p.zrmApplyCapabilities();p.zrmRefresh();}}
    };
    // Executed immediately before node.Config's callParent: all menu configs exist.
    // Use a native PVE item so ZFSM can independently detect its own integration.
    var system=me.items.findIndex(function(item) {return item.xtype === 'proxmoxNodeServiceView';});
    me.items.splice(system>=0 ? system : me.items.length,0,panel);
}());
