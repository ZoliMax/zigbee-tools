import test from 'node:test';
import assert from 'node:assert/strict';
import Extension from '../bind-console.mjs';

const SRC='0x0200000000000001', DST='0x0200000000000002', COORD='0x0200000000000003';
const REMOTE='Пульт тестовый', RELAY='Реле тестовое';
const unicast=(sourceEndpoint,destEndpoint,dest=DST,clusterId=6)=>({
    sourceEui64:SRC,sourceEndpoint,destEndpoint,destAddrMode:3,dest,clusterId
});
const group={sourceEui64:SRC,sourceEndpoint:2,clusterId:6,destAddrMode:1,dest:375};
const old=unicast(1,1), good=unicast(3,6), sys=unicast(3,1,COORD,18);
const toCache=r=>[r.sourceEndpoint,r.destAddrMode===1?
    {type:'group',groupID:r.dest,cluster:r.clusterId}:
    {type:'endpoint',cluster:r.clusterId,deviceIeeeAddress:r.dest,endpointID:r.destEndpoint}];
const ticket=/confirm ([0-9a-f]{12})\b/;
const canonical=xs=>xs.map(e=>JSON.stringify(e)).sort();
const cluster=ID=>({ID,name:({6:'genOnOff',8:'genLevelCtrl',18:'genMultistateInput'})[ID]??String(ID)});

async function setup({rows=[old,sys],cache=rows,base='zigbee2mqtt'}={}){
    const x={rows:[...rows],cache:cache.map(toCache),writes:[],reads:[],messages:[],logs:[],errors:[],events:0,saves:0};
    function device(name,ieeeAddr,type,networkAddress,definitions) {
        const zh={ieeeAddr,type,networkAddress,interviewState:'SUCCESSFUL',modelID:'T'+networkAddress,
            getEndpoint:n=>zh.endpoints.find(ep=>ep.ID===n)};
        zh.endpoints=definitions.map(([ID,inputClusters,outputClusters])=>({
            ID,deviceIeeeAddress:ieeeAddr,inputClusters,outputClusters,
            supportsInputCluster:id=>inputClusters.includes(id),
            supportsOutputCluster:id=>outputClusters.includes(id),
            getInputClusters:()=>inputClusters.map(cluster),
            getOutputClusters:()=>outputClusters.map(cluster),
            toDatabaseRecord:()=>({epId:ID,inClusterList:inputClusters,outClusterList:outputClusters,
                binds:ieeeAddr===SRC?x.cache.filter(([n])=>n===ID).map(([,b])=>b):[]}),
            saveBindings(binds){
                if(ieeeAddr!==SRC)x.errors.push('Unexpected cache update to '+ieeeAddr);
                x.saves++;
                x.cache=x.cache.filter(([n])=>n!==ID).concat(binds.map(b=>[ID,b]));
            }
        }));
        return {name,ieeeAddr,ID:ieeeAddr,zh,isDevice:()=>true,isGroup:()=>false};
    }
    const remote=device(REMOTE,SRC,'EndDevice',155,[[1,[18],[6]],[2,[18],[6]],[3,[18],[6]]]);
    const relay=device(RELAY,DST,'Router',156,[[1,[],[6]],[2,[],[6]],[3,[],[6]],[4,[6],[]],[5,[6],[]],[6,[6],[]]]);
    const coord=device('Coordinator',COORD,'Coordinator',0,[[1,[6],[18]]]);
    const devices=[coord,remote,relay];
    const groups=[{name:'Лампы',ID:375,zh:{groupID:375,members:[relay.zh.getEndpoint(4)]},isDevice:()=>false,isGroup:()=>true}];
    const controller={
        getDevicesIterator:()=>devices.map(d=>d.zh).values(),getGroupsIterator:()=>groups.map(g=>g.zh).values(),
        getDeviceByIeeeAddr:id=>devices.find(d=>d.ieeeAddr===id)?.zh,
        async sendRaw(p) {
            if(p.ieeeAddress!==SRC || p.networkAddress!==155 || p.profileId!==0 || p.disableResponse===true){
                x.errors.push('Unexpected ZDO destination/profile');throw Error('wrong destination');
            }
            if(p.clusterKey===0x33){
                const pos=p.zdoParams[0];
                x.reads.push(pos);
                if(x.reads.length>70){x.errors.push('pagination loop');throw Error('loop');}
                if(x.readError==='timeout')throw Error('timeout');
                if(x.readError==='unsupported')return [0x84];
                const page={startIndex:pos,bindingTableEntries:x.rows.length,entryList:x.rows.slice(pos,pos+1)};
                if(pos>0 && x.readError==='badPage')page.entryList=[];
                if(pos>0 && x.readError==='badIndex')page.startIndex=0;
                return [0,page];
            }
            if(p.clusterKey!==0x22){x.errors.push('Unexpected write '+p.clusterKey);throw Error('wrong request');}
            x.writes.push([...p.zdoParams]);
            const [addr,ep,c,mode,to,g,target]=p.zdoParams;
            const index=x.rows.findIndex(r=>r.sourceEui64===addr && r.sourceEndpoint===ep && r.clusterId===c &&
                r.destAddrMode===mode && (mode===3 ? r.dest===to && r.destEndpoint===target : mode===1 && r.dest===g));
            if(index<0)return [0x88];
            if(ep===x.failOn)throw Error('timeout');
            if(!x.noOp)x.rows.splice(index,1);
            return [0,undefined];
        },
    };
    const zigbee={
        coordinatorIeeeAddr:COORD,zhController:controller,
        devicesIterator:(pred=()=>true)=>devices.filter(d=>pred(d.zh)).values(),
        groupsIterator:(pred=()=>true)=>groups.filter(g=>pred(g.zh)).values(),
        groupByID:n=>groups.find(g=>g.ID===n),
        resolveEntity:n=>[...devices,...groups].find(d=>d.ID===n||d.name===n)
    };
    const eventBus={onMQTTMessage(k,cb){x.cb=cb},removeListeners(){x.cb=null},
        emitDevicesChanged(){x.events++}};
    const mqtt={async publish(topic,message,opts){
        if(opts?.clientOptions?.retain===true)x.errors.push('Retained console output');
        x.messages.push({topic,message:String(message)});
    }};
    const logger=Object.fromEntries(['info','warning','debug','error','warn'].map(l=>[l,v=>x.logs.push(v)]));
    const settings={get:()=>({mqtt:{base_topic:base}}),
        getDevice:id=>({friendly_name:devices.find(d=>d.ID===id)?.name}),getGroup:id=>({friendly_name:groups.find(g=>g.ID===id)?.name})};
    x.ext=new Extension(zigbee,mqtt,null,null,eventBus,null,null,null,settings,logger);
    await x.ext.start();
    x.send=async(message,suffix='',network=base)=>{
        const n=x.messages.length;
        await x.cb({topic:network+'/bind-console/request'+suffix,message});
        assert.deepEqual(x.errors,[]);
        return x.messages.slice(n).map(p=>p.message).join('\n');
    };
    x.select=async (name=REMOTE,suffix='')=>{await x.send('use '+name,suffix);return x.send('check',suffix)};
    x.preview=async (ids='1',suffix='')=>{
        const before=x.writes.length,saves=x.saves;
        const reply=await x.send('rm '+ids,suffix);
        assert.equal(x.writes.length,before);assert.equal(x.saves,saves);
        assert.match(reply,ticket);
        return reply.match(ticket)[0];
    };
    x.expect=(live,stored=live)=>{
        assert.deepEqual(canonical(x.rows),canonical(live));
        assert.deepEqual(canonical(x.cache),canonical(stored.map(toCache)));
        assert.deepEqual(x.errors,[]);
    };
    return x;
}

test('discovery and cache commands work on another base without probing the Zigbee network',async()=>{
    const x=await setup({base:'zigbee2mqtt.2'});
    await x.send('list','','zigbee2mqtt');assert.equal(x.messages.length,0);
    assert.match(await x.send('help'),/check/i);
    assert.equal(x.messages.at(-1).topic,'bind-console/result');
    assert.match(await x.send('list'),new RegExp(REMOTE));
    assert.match(await x.send('scan'),new RegExp(REMOTE));
    assert.match(await x.send('all'),new RegExp(RELAY));
    await x.send('use '+SRC);
    assert.match(await x.send('show'),new RegExp(RELAY));
    await x.send('refresh');
    assert.equal(x.saves,0);assert.deepEqual(x.reads,[]);assert.deepEqual(x.writes,[]);
    await x.ext.stop();assert.equal(x.cb,null);
});

test('one incompatible unicast is removed, with readback, pagination and single-use confirmation',async()=>{
    const x=await setup({rows:[sys,good,old]});
    await x.select();
    assert.deepEqual(x.reads.slice(-3),[0,1,2]);assert.equal(x.saves,0);
    const confirm=await x.preview();
    await x.send(confirm);
    assert.deepEqual(x.writes,[[SRC,1,6,3,DST,0,1]]);
    assert.deepEqual(x.reads.slice(-2),[0,1]);
    x.expect([sys,good]);
    await x.send(confirm);
    assert.equal(x.writes.length,1);x.expect([sys,good]);
});

test('group and unicast in one selection, preserving later endpoints',async()=>{
    const x=await setup({rows:[good,group,old,sys]});
    await x.select(SRC);
    await x.send(await x.preview('1,2'));
    x.expect([sys,good]);
    assert.equal(x.writes.length,2);
    assert.equal(x.writes.find(p=>p[3]===1)?.[5],375);
    assert.deepEqual(x.writes.find(p=>p[3]===3),[SRC,1,6,3,DST,0,1]);
});

test('cache-only row requires confirmation and zero Unbind packets',async()=>{
    const x=await setup({rows:[sys],cache:[old,sys]});
    await x.select();x.expect([sys],[old,sys]);
    await x.send(await x.preview());x.expect([sys]);assert.deepEqual(x.writes,[]);
});

test('a live-only row can be removed without harming the cached coordinator link',async()=>{
    const x=await setup({cache:[sys]});
    await x.select();await x.send(await x.preview());
    assert.deepEqual(x.writes,[[SRC,1,6,3,DST,0,1]]);
    x.expect([sys]);
});

test('coordinator-only table is protected even when explicitly shown',async()=>{
    const x=await setup({rows:[sys]});
    await x.send('use '+SRC);await x.send('check all');
    assert.ok(x.reads.length>0);
    assert.doesNotMatch(await x.send('rm 1'),ticket);
    await x.send('confirm abcd1234abcd');
    assert.deepEqual(x.writes,[]);assert.equal(x.saves,0);x.expect([sys]);
});

test('other console session cannot use another ticket, and cancel revokes it',async()=>{
    const x=await setup();
    await x.select();const confirm=await x.preview();
    await x.send(confirm,'/alice');assert.deepEqual(x.writes,[]);
    await x.send('cancel');await x.send(confirm);
    assert.equal(x.saves,0);assert.deepEqual(x.writes,[]);x.expect([old,sys]);
});

test('changing the live table after preview invalidates the plan',async()=>{
    const x=await setup();
    await x.select();const confirm=await x.preview();
    x.rows.push(good);await x.send(confirm);
    assert.deepEqual(x.writes,[]);assert.equal(x.saves,0);x.expect([old,sys,good],[old,sys]);
});

test('malformed or unsupported read at confirmation cannot authorize changes',async()=>{
    for(const mode of ['timeout','unsupported','badPage','badIndex']){
        const x=await setup();await x.select();const confirm=await x.preview();
        x.readError=mode;await x.send(confirm);
        assert.deepEqual(x.writes,[],mode);assert.equal(x.saves,0,mode);x.expect([old,sys]);
    }
});

test('a successful ZDO status without a real deletion must not erase the cache',async()=>{
    const x=await setup();await x.select();x.noOp=true;
    await x.send(await x.preview());
    assert.equal(x.writes.length,1);x.expect([old,sys]);assert.equal(x.saves,0);
});

test('after partial timeout, fresh check can clear leftovers without repeating the first unbind',async()=>{
    const x=await setup({rows:[old,group,sys]});
    await x.select();x.failOn=2;
    await x.send(await x.preview('1,2'));
    assert.deepEqual(x.writes.map(p=>p[1]),[1,2]);assert.deepEqual(x.rows,[group,sys]);
    x.failOn=null;await x.send('check');
    const pending=x.cache.some(([id])=>id===1)?'1,2':'1';
    await x.send(await x.preview(pending));
    assert.deepEqual(x.writes.map(p=>p[1]),[1,2,2]);x.expect([sys]);
});

test('synthetic multi-channel endpoints, two matches only, new ones preserved regardless of order',async()=>{
    const keep=unicast(1,4), other=unicast(3,3);
    const x=await setup({rows:[good,keep,other,sys,old,group]});
    const scan=await x.send('scan Пульт');
    assert.match(scan,/EP1 → Реле тестовое \/ EP1/);
    assert.match(scan,/EP3 → Реле тестовое \/ EP3/);
    assert.doesNotMatch(scan,/EP4|EP6/);
    assert.equal(x.reads.length,0);
    await x.send('use 1');
    assert.match(await x.send('check'),/genOnOff/);
    const code=await x.preview('1,4');
    x.rows.reverse();
    assert.match(await x.send(code),/Готово/);
    x.expect([sys,group,keep,good]);
    assert.equal(x.events,1);
    assert.doesNotMatch(await x.send('scan'),new RegExp(REMOTE));
});

test('default group protected even in multi-selection, duplicates and reserved groups blocked',async()=>{
    for(const rows of [[old,{...group,dest:901}],[old,{...group,dest:0}],[group,old,old]]){
        const x=await setup({rows});
        await x.send('use '+REMOTE);await x.send('check all');
        assert.doesNotMatch(await x.send('rm 1,2'),ticket);
        assert.equal(x.writes.length,0);assert.equal(x.saves,0);
    }
});
test('unknown group, missing EP and target not silently dropped, no radio sent',async()=>{
    const rows=[unicast(1,88),{...group,dest:451},unicast(3,4,'0x0200000000000004')];
    const x=await setup({rows});
    const out=await x.send('scan');
    assert.match(out,/EP88/);assert.match(out,/#451/);assert.match(out,/0x0200000000000004/);
    assert.equal(x.reads.length,0);assert.equal(x.writes.length,0);
});
test('expired or stale confirmation including new cache, changed labels and failed reads',async()=>{
    for(const why of ['expired','cache','label','wrongcode','missing']){
        const x=await setup();
        await x.select();const code=await x.preview();
        if (why==='expired') x.ext.sessions.get('').pending.until=Date.now()-1;
        if (why==='cache') x.cache.push(toCache(good));
        if (why==='label') x.ext.zigbee.resolveEntity(DST).name='NEW';
        if (why==='wrongcode') await x.send('confirm BAD');
        if (why==='missing') await x.send('use WRONG');
        await x.send(code);
        assert.equal(x.writes.length,0);assert.equal(x.saves,0);
    }
});
test('group ZDO arguments, report unavailable if check cannot read when empty cache',async()=>{
    const x=await setup({rows:[group],cache:[]});
    assert.doesNotMatch(await x.send('list'),new RegExp(REMOTE));
    assert.match(await x.send('all'),new RegExp(REMOTE));
    await x.send('use '+REMOTE);
    x.readError='unsupported';
    assert.match(await x.send('check'),/не поддерживает/);
    assert.doesNotMatch(await x.send('rm 1'),ticket);
    x.readError=null;
    assert.match(await x.send('check'),/только устройство/);
    await x.send(await x.preview());
    assert.deepEqual(x.writes,[[SRC,2,6,1,'0x0000000000000000',375,0xff]]);
    x.expect([]);
});
test('JSON correlation and isolation, reject malformed commands and wrong suffix',async()=>{
    const x=await setup();
    assert.match(await x.send(JSON.stringify({id:'cafe',cmd:'list'}),'/cli-23'),/^cafe\n/);
    assert.equal(x.messages.at(-1).topic,'bind-console/result/cli-23');
    assert.equal(await x.send('check','/nested/test'),'');
    assert.equal(await x.send('check','/#'),'');
    assert.doesNotMatch(await x.send('use 1'),new RegExp(REMOTE));
    assert.match(await x.send('use 1','/cli-23'),new RegExp(REMOTE));
    assert.doesNotMatch(await x.send('rm 1','/cli-23'),ticket);
    assert.equal(x.reads.length,0);assert.equal(x.writes.length,0);
});

test('incoming by name, number and selection differentiates direct and potential group routes',async()=>{
    const rows=[good,group,old,sys,{...group,dest:901}];
    const x=await setup({rows});
    const relay=x.ext.zigbee.resolveEntity(DST);
    const members=x.ext.zigbee.groupByID(375).zh.members;
    members.push(relay.zh.getEndpoint(2),relay.zh.getEndpoint(4),x.ext.zigbee.resolveEntity(SRC).zh.getEndpoint(3));
    const groups=[...x.ext.zigbee.groupsIterator(),{ID:901,zh:{members}}];
    x.ext.zigbee.groupsIterator=()=>groups.values();
    assert.match(await x.send('help'),/1\.1\.0[\s\S]*incoming/);
    assert.match(await x.send('incoming'),/Выбери получателя/);
    const out=await x.send('incoming "'+RELAY.toUpperCase()+'"');
    assert.match(out,/1\) Пульт тестовый .*use 1/);
    assert.match(out,/Напрямую .*EP1 → Реле тестовое \/ EP1 .*genOnOff 0x0006/);
    assert.match(out,/Напрямую .*EP3 → Реле тестовое \/ EP6/);
    assert.match(out,/Через группу .*EP2 → группа #375 «Лампы» .*genOnOff .*получатель на EP2, EP4\n/);
    assert.match(out,/всех её участников/);
    assert.doesNotMatch(out,/#901|Coordinator|use 2/);
    assert.match(await x.send('use 1'),new RegExp(REMOTE));
    await x.send('all');
    assert.equal(await x.send('incoming 2'),out);
    await x.send('use '+DST);
    assert.equal(await x.send('incoming'),out);
    assert.deepEqual(x.reads,[]);assert.deepEqual(x.writes,[]);
    assert.equal(x.saves,0);assert.equal(x.events,0);x.expect(rows);
});

test('incoming for absent IEEE finds orphaned unicast only and can select a source',async()=>{
    const missing='0x020000000000adfe';
    const rows=[old,group,unicast(2,7,missing)];
    const x=await setup({rows});
    const out=await x.send('incoming '+missing.toUpperCase());
    assert.match(out,/EP2 → 0x020000000000adfe \/ EP7 .*genOnOff/);
    assert.match(out,/отсутствует в Z2M/);
    assert.doesNotMatch(out,/#375|EP1 →/);
    assert.match(await x.send('use 1'),new RegExp(REMOTE));
    assert.deepEqual(x.reads,[]);assert.deepEqual(x.writes,[]);x.expect(rows);
});

test('incoming never authorizes rm or preserves a prior confirmation, even on an invalid target',async()=>{
    for (const target of [DST,COORD,'0xffffffffffffffff','UNKNOWN']) {
        const x=await setup();
        await x.select();
        const code=await x.preview();
        const n=x.reads.length;
        const out=await x.send('incoming '+target);
        if (target!==DST) assert.match(out,/Ошибка/);
        assert.doesNotMatch(out,/genMultistateInput/);
        assert.doesNotMatch(await x.send(code),/Готово/);
        assert.match(await x.send('rm 1'),/свежий check/);
        assert.equal(x.reads.length,n);assert.deepEqual(x.writes,[]);assert.equal(x.saves,0);
    }
});

test('incoming resets source list on a miss, reports gaps, and filters non-members',async()=>{
    const x=await setup({rows:[group,sys]});
    await x.send('list');
    assert.match(await x.send('incoming '+SRC),/совпадений нет/);
    assert.match(await x.send('use 1'),/Нет такого номера/);
    x.ext.zigbee.groupByID(375).zh.members=undefined;
    assert.match(await x.send('incoming '+DST),/Результат неполный/);
    x.cache.push([1,{type:'unknown'}]);
    assert.match(await x.send('incoming '+DST),/Пропущен источник/);
    assert.deepEqual(x.reads,[]);assert.deepEqual(x.writes,[]);assert.equal(x.saves,0);
});
