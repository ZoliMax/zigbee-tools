// Bind Console 1.1.0 • Zigbee2MQTT 2.14.4 / zigbee-herdsman 11.3.0
// <base>/bind-console/request → <base>/bind-console/result (команда help).
// Можно добавить одинаковый /session к обоим топикам. Retain выключен.
// Доступ к публикации команд и чтению ответов ограничь на MQTT-брокере.
import {randomBytes} from 'node:crypto';

const READ_ONLY = false;  // true полностью запрещает rm и confirm
const DEFAULT_GROUP = 901;
const EMPTY = '0x0000000000000000';
const MINS = 60_000;
const HEX = /^0x[0-9a-f]{16}$/i;
const isAddr = a => typeof a === 'string' && HEX.test(a);
const lower = x => String(x).toLowerCase();
const clean = x => String(x).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,' ').trim();
const hex = n => '0x'+n.toString(16).padStart(4,'0');
const int = (n,min,max) => Number.isInteger(n) && n>=min && n<=max;
const number = n => /^[1-9][0-9]{0,5}$/.test(n);
const fmt = d => clean(d.name || d.zh.ieeeAddr);
const addr = d => lower(d.zh.ieeeAddr);
const sleepy = d => d.zh.type==='EndDevice' || d.zh.powerSource==='Battery';
const heading = d => fmt(d)+'  ['+addr(d)+']'+(sleepy(d)?'  ·  возможно, спит':'');
const help = [
    'Bind Console 1.1.0   ·   '+(READ_ONLY?'только чтение':'изменения только после confirm'),
    'list [текст]   Источники с пользовательскими привязками по кешу Z2M',
    'all [текст]    Все источники, включая устройства с пустым кешем',
    'scan [текст]   Подозрительные записи во всей сети по кешу Z2M',
    'incoming [номер|имя|IEEE]   Входящие привязки по кешу Z2M, включая группы',
    '               Без аргумента — к выбранному устройству. Можно указать IEEE удалённого.',
    'use 3          Выбор по номеру последнего списка, полному имени или IEEE',
    'show [all]     Привязки выбранного устройства из кеша',
    'check [all]    Прочитать само устройство и сверить с кешем. Разбуди кнопку',
    'rm 2,5         Предпросмотр удаления строк последнего check',
    'confirm КОД    Проверить таблицу заново и выполнить выбранные действия',
    'cancel         Отменить план удаления',
    'refresh        Запросить повторную публикацию bridge/devices',
    'help           Показать справку',
    'Пример   list → use 3 → check → rm 2 → confirm КОД',
    'use выбирает источник из list, all, scan или incoming. Номера для rm бери из check.',
    'В show all и check all видны защищённые связи с координатором и группой 901.',
    '! означает повод для проверки. Консоль ничего не удаляет автоматически.',
].join('\n');

function need(ok,msg) {
    if (!ok) throw new Error(msg);
}
function directory(zigbee) {
    const devices=new Map(), groups=new Map(), coords=[];
    for (const d of zigbee.devicesIterator()) {
        if (!d?.zh || !isAddr(d.zh.ieeeAddr)) continue;
        need(!devices.has(addr(d)),'Повтор IEEE в списке устройств.');
        devices.set(addr(d),d);
        if (d.zh.type==='Coordinator' || d.zh.networkAddress===0) coords.push(addr(d));
    }
    for (const g of zigbee.groupsIterator()) if (g) groups.set(g.ID ?? g.zh.groupID,g);
    return {devices,groups,coords};
}
function source(index,id) {
    const d=index.devices.get(id);
    need(d && !index.coords.includes(id),'Выбери источник через list или all, затем use НОМЕР.');
    return d;
}

// Единый ключ содержит обе конечные точки. Число группы и IEEE не смешиваются.
function makeRow(ep,c,mode,dest,end) {
    need(int(ep,0,255) && int(c,0,65535),'Некорректный EP или номер кластера.');
    if (mode===3) {
        need(isAddr(dest) && int(end,0,255),'Повреждён адрес или EP назначения.');
        dest=lower(dest);
    } else {
        need(mode===1 && int(dest,0,65535),'Неизвестный тип назначения или группа.');
        end=null;
    }
    return {ep,c,mode,dest,end,key:[ep,c,mode,dest,end].join('/')};
}
function fromCache(ep,x) {
    if (x.type==='group') return makeRow(ep,x.cluster,1,x.groupID);
    need(x.type==='endpoint','Незнакомый тип привязки в кеше.');
    return makeRow(ep,x.cluster,3,x.deviceIeeeAddress,x.endpointID);
}
function records(ep) {
    const binds=ep.toDatabaseRecord().binds;
    need(Array.isArray(binds),'Формат кеша Z2M не поддерживается.');
    return binds;
}
function cache(d) {
    return d.zh.endpoints.flatMap(ep=>records(ep).map(b=>fromCache(ep.ID,b)));
}
const fingerprint = rows => JSON.stringify(rows.map(r=>r.key).sort());
const system = (r,index) => r.mode===1 ? r.dest===DEFAULT_GROUP : index.coords.includes(r.dest);
const locked = (r,index) => system(r,index) || r.ep===0 || r.ep===255 ||
    (r.mode===3 ? r.dest===EMPTY || r.dest==='0xffffffffffffffff' || r.end===0 || r.end===255
                : r.dest===0 || r.dest>=0xfff8);
function destination(r,index,detail=false) {
    if (r.mode===1) {
        const name=r.dest===DEFAULT_GROUP?'default_bind_group':index.groups.get(r.dest)?.name;
        return 'группа #'+r.dest+(name?' «'+clean(name)+'»':'');
    }
    const target=index.devices.get(r.dest);
    return (target?fmt(target)+(detail?' ['+r.dest+']':''):r.dest)+' / EP'+r.end;
}
function clusterName(d,r) {
    const ep=d.zh.getEndpoint(r.ep);
    try {
        const found=[...(ep?.getInputClusters?.()??[]),...(ep?.getOutputClusters?.()??[])].find(c=>c.ID===r.c);
        if (found && found.name!==String(r.c)) return clean(found.name)+' '+hex(r.c);
    } catch { /* Не все производители описывают собственные кластеры. */ }
    const name=({0:'genBasic',1:'genPowerCfg',3:'genIdentify',4:'genGroups',5:'genScenes',6:'genOnOff',
        8:'genLevelCtrl',18:'genMultistateInput',32:'genPollCtrl',768:'lightingColorCtrl'})[r.c];
    return (name?name+' ':'')+hex(r.c);
}
function side(ep,c) {
    if (!Array.isArray(ep?.inputClusters) || !Array.isArray(ep?.outputClusters)) return null;
    return (ep.inputClusters.includes(c)?1:0) | (ep.outputClusters.includes(c)?2:0);
}
const directions=['нет','вход','выход','вход и выход'];
function diagnostics(d,r,index) {
    const out=[];
    const src=d.zh.getEndpoint(r.ep);
    const dst=r.mode===3 ? index.devices.get(r.dest) : null;
    const target=dst?.zh.getEndpoint(r.end);
    if (!src) out.push('нет исходного EP в Z2M');
    if (r.mode===3) {
        if (!dst) out.push('IEEE назначения отсутствует в Z2M');
        else if (!target) out.push('нет целевого EP в Z2M');
    } else if (r.dest!==DEFAULT_GROUP && !index.groups.has(r.dest)) out.push('группа отсутствует в Z2M');
    if ([d,dst].some(x=>x?.zh.interviewState && x.zh.interviewState!=='SUCCESSFUL')) {
        out.push('интервью не завершено, кластеры под вопросом');
    } else if (src) {
        const a=side(src,r.c), b=side(target,r.c);
        if (a===null || (target && b===null)) out.push('нет данных о кластерах');
        else if (a===0) out.push('кластер отсутствует у источника');
        else if (target && b===0) out.push('кластер отсутствует у получателя');
        else if (target && !(((a&1) && (b&2)) || ((a&2) && (b&1)))) {
            out.push('нет совместимой пары ('+directions[a]+' → '+directions[b]+')');
        }
    }
    if (r.live>1 || r.local>1) out.push('повтор одной записи, удаление защищено');
    if (r.live!==null && !r.local) out.push('нет в кеше');
    if (r.live===0) out.push('нет на устройстве');
    if (locked(r,index) && !system(r,index)) out.push('зарезервированный адрес или EP');
    return out;
}
function merge(d,index,local,live=null,all=false) {
    const m=new Map();
    function add(row,k) {
        if (!m.has(row.key)) m.set(row.key,{...row,local:0,live:live===null?null:0});
        m.get(row.key)[k]++;
    }
    for (const r of local) add(r,'local');
    for (const r of live??[]) add(r,'live');
    const rows=[...m.values()].filter(r=>all || !system(r,index)).sort((a,b)=>
        a.ep-b.ep || a.c-b.c || a.mode-b.mode || String(a.dest).localeCompare(String(b.dest)) || a.end-b.end);
    for (const r of rows) {
        r.protected=locked(r,index) || r.live>1 || r.local>1;
        r.warnings=system(r,index)?[]:diagnostics(d,r,index);
    }
    return rows;
}
function line(d,r,index,n,detail=false) {
    const state=r.live===null?'кеш':!r.live?'только кеш':!r.local?'только устройство':'устройство + кеш';
    const prefix=(n==null?'  ':'  '+n+') ')+(r.warnings.length?'! ':'');
    return prefix+'EP'+r.ep+' → '+destination(r,index,detail)+'  ·  '+clusterName(d,r)+'  ['+state+']'+
        (r.protected?'  [защищено]':'')+(r.warnings.length?'  — '+r.warnings.join(', '):'');
}
function table(d,index,rows,checked,all) {
    return [heading(d),checked?'Таблица устройства сверена с кешем Z2M.':
        'Кеш Z2M. Для сверки выполни check.',
        ...(rows.length?rows.map((r,i)=>line(d,r,index,i+1)):['  Нет записей в этой выборке.']),
        ...(all?[]:['Служебные записи скрыты. Показать их — '+(checked?'check all':'show all')+'.'])].join('\n');
}
function list(session,index,cmd,filter) {
    const out=[cmd==='scan'?'Проверка по кешу Z2M. ! — требует внимания.':
        cmd==='all'?'Все возможные источники по данным Z2M.':'Источники пользовательских привязок по кешу Z2M.'];
    const ids=[];
    const devices=[...index.devices.values()].filter(d=>!index.coords.includes(addr(d)) &&
        lower(fmt(d)+' '+addr(d)).includes(lower(filter))).sort((a,b)=>fmt(a).localeCompare(fmt(b),'ru',{numeric:true}));
    for (const d of devices) {
        let rows;
        try { rows=merge(d,index,cache(d)); }
        catch (e) {
            ids.push(addr(d));
            out.push(ids.length+') '+heading(d)+'  ! '+clean(e.message));
            continue;
        }
        const issues=rows.filter(r=>r.warnings.length);
        if ((cmd==='list' && !rows.length) || (cmd==='scan' && !issues.length)) continue;
        ids.push(addr(d));
        out.push(ids.length+') '+heading(d)+'  ·  связей '+rows.length+(issues.length?'  ·  ! '+issues.length:''));
        if (cmd==='scan') for (const r of issues) out.push(line(d,r,index,null));
    }
    session.ids=ids;
    out.push(ids.length?'Выбор — use НОМЕР. В списке устройств '+ids.length+'.':
        cmd==='scan'?'В кеше по этому фильтру подозрительных привязок не найдено.':'Список пуст. Попробуй all.');
    return out.join('\n');
}
function select(session,index,arg) {
    need(arg,'Укажи номер, полное имя или IEEE.');
    if (number(arg)) {
        const id=session.ids[Number(arg)-1];
        need(id,'Нет такого номера в последнем списке. Выполни list или all.');
        return source(index,id);
    }
    if (isAddr(arg)) return source(index,lower(arg));
    const name=lower(arg.replace(/^"(.*)"$/,'$1'));
    const matches=[...index.devices.values()].filter(d=>lower(fmt(d))===name);
    need(matches.length===1,'Имя не найдено или неоднозначно. Используй all и номер либо IEEE.');
    return source(index,addr(matches[0]));
}

// Групповая привязка направлена на группу целиком. Конечные точки получателя
// известны лишь по составу группы в Z2M и не подтверждают доставку команды.
function incoming(session,index,arg) {
    const ids=session.ids;
    session.ids=[];
    const id=!arg?session.id:isAddr(arg)?lower(arg):addr(select({ids},index,arg));
    need(id,'Выбери получателя через use либо укажи incoming НОМЕР, имя или IEEE.');
    need(id!==EMPTY && id!=='0xffffffffffffffff' && !index.coords.includes(id),
        'Укажи IEEE обычного устройства. Служебные привязки скрыты.');
    const target=index.devices.get(id);
    const out=['Входящие привязки к '+(target?heading(target):id+' (нет в Z2M)'),
        'Только кеш Z2M. Групповые получатели определены по известному составу групп.'];
    const memberships=new Map();
    for (const [gid,g] of index.groups) {
        if (gid===DEFAULT_GROUP) continue;
        try {
            const eps=new Set();
            for (const member of g.zh.members) {
                need(isAddr(member?.deviceIeeeAddress) && int(member.ID,0,255),'Неизвестный формат участника.');
                if (lower(member.deviceIeeeAddress)===id) eps.add(member.ID);
            }
            if (eps.size) memberships.set(gid,[...eps].sort((a,b)=>a-b).map(n=>'EP'+n).join(', '));
        } catch {
            out.push('! Состав группы #'+gid+' недоступен. Результат неполный.');
        }
    }
    let grouped=false;
    const devices=[...index.devices.values()].filter(d=>!index.coords.includes(addr(d)))
        .sort((a,b)=>fmt(a).localeCompare(fmt(b),'ru',{numeric:true}));
    for (const d of devices) {
        try {
            const matching=cache(d).filter(r=>r.mode===3 ? r.dest===id : memberships.has(r.dest));
            if (!matching.length) continue;
            const lines=merge(d,index,matching).map(r=>{
                if (r.mode===3) return '  Напрямую'+line(d,r,index,null);
                grouped=true;
                return '  Через группу'+line(d,r,index,null)+'  ·  получатель на '+memberships.get(r.dest);
            });
            session.ids.push(addr(d));
            out.push(session.ids.length+') '+heading(d)+'  ·  use '+session.ids.length,...lines);
        } catch (e) {
            out.push('! Пропущен источник '+heading(d)+' — '+clean(e.message));
        }
    }
    if (grouped) out.push('Отвязка от группы затронет всех её участников для этой привязки.');
    out.push(session.ids.length?'Для сверки выбери источник через use НОМЕР, затем выполни check.':
        'В доступном кеше совпадений нет. На самих устройствах могут быть другие записи.');
    return out.join('\n');
}

// Чтение через Mgmt_Bind_req не меняет кеш. Метод bindingTable() у herdsman
// записал бы результат во все endpoints до того, как пользователь увидит разницу.
async function zdo(ext,d,clusterKey,zdoParams) {
    const networkAddress=d.zh.networkAddress;
    need(ext.running && int(networkAddress,1,0xfff7),'Источник отключён или адрес недоступен.');
    const reply=await ext.zigbee.zhController.sendRaw({
        ieeeAddress:d.zh.ieeeAddr,networkAddress,profileId:0,clusterKey,zdoParams,disableResponse:false
    });
    need(Array.isArray(reply) && int(reply[0],0,255),'Нет ответа ZDO.');
    return reply;
}
async function read(ext,d) {
    const rows=[];
    let total;
    do {
        const [status,page]=await zdo(ext,d,0x33,[rows.length]);
        need(status===0,status===0x84?'Устройство не поддерживает чтение таблицы.':
            'Чтение таблицы отклонено, код ZDO '+hex(status)+'.');
        need(page && page.startIndex===rows.length && Array.isArray(page.entryList),'Неверная страница таблицы.');
        total ??= page.bindingTableEntries;
        need(int(total,0,255) && total===page.bindingTableEntries && rows.length+page.entryList.length<=total &&
            (total===0 || page.entryList.length>0),'Устройство вернуло неполную или изменившуюся таблицу.');
        for (const r of page.entryList) {
            need(lower(r.sourceEui64)===addr(d),'Источник в таблице не совпадает с выбранным IEEE.');
            rows.push(makeRow(r.sourceEndpoint,r.clusterId,r.destAddrMode,r.dest,r.destEndpoint));
        }
    } while (rows.length<total);
    return rows;
}
function unbindParams(d,r) {
    return [d.zh.ieeeAddr,r.ep,r.c,r.mode,...(r.mode===1?[EMPTY,r.dest,255]:[r.dest,0,r.end])];
}
function snapshot(s,d,index,live,all) {
    const local=cache(d);
    const rows=merge(d,index,local,live,all);
    s.view={id:addr(d),zh:d.zh,coord:index.coords.join(),rows,stored:fingerprint(local),
        actual:fingerprint(live),until:Date.now()+10*MINS,all};
    return table(d,index,rows,true,all);
}
function validate(ext,s,view) {
    need(ext.running && view && view.id===s.id && view.until>Date.now(),'Сначала выполни свежий check.');
    const index=directory(ext.zigbee);
    const d=source(index,s.id);
    need(index.coords.length===1 && index.coords[0]===view.coord && d.zh===view.zh,
        'Состав сети изменился или координатор не определён. Повтори check.');
    need(view.stored===fingerprint(cache(d)),'Кеш изменился. Повтори check.');
    return {d,index};
}
function labels(d,index,rows) {
    return JSON.stringify([fmt(d), ...rows.map(r=>destination(r,index,true))]);
}
function preview(ext,s,arg) {
    need(!READ_ONLY,'Включён режим только чтения.');
    const view=s.view;
    const {d,index}=validate(ext,s,view);
    const ids=arg.split(/\s*,\s*|\s+/);
    need(ids.length>0 && ids.every(v=>number(v) && Number(v)<=view.rows.length) &&
        ids.length===new Set(ids).size,'Укажи уникальные номера строк из check, например rm 1,3.');
    const selected=ids.map(n=>view.rows[Number(n)-1]);
    const lines=['Предпросмотр. Ничего ещё не удалено.',heading(d)];
    for (const [i,r] of selected.entries()) {
        need(!r.protected && !locked(r,index),'Строка '+ids[i]+' защищена. Весь выбор отменён.');
        if (r.local) need(typeof d.zh.getEndpoint(r.ep)?.saveBindings==='function','Версия кеша не поддерживается.');
        lines.push(line(d,r,index,ids[i],true));
        lines.push(r.live?'     Удалить на устройстве'+(r.local?' и в кеше.':'.'):
            '     Убрать только из кеша, без Unbind.');
    }
    const code=randomBytes(6).toString('hex');
    s.pending={code,view,selected,labels:labels(d,index,selected),until:Math.min(view.until,Date.now()+2*MINS)};
    lines.push('Остальные привязки и состав групп сохранятся. Для отмены — cancel.',
        'Подтверждение на '+Math.ceil((s.pending.until-Date.now())/1000)+' с. Если нужно, разбуди источник.',
        'confirm '+code);
    return lines.join('\n');
}
function updateCache(d,keys) {
    let count=0;
    for (const ep of d.zh.endpoints) {
        const before=records(ep);
        const after=before.filter(b=>!keys.has(fromCache(ep.ID,b).key));
        if (before.length===after.length) continue;
        ep.saveBindings(after);
        count+=before.length-after.length;
    }
    return count;
}
async function apply(ext,s,ticket,arg) {
    need(!READ_ONLY && ticket && ticket.code===arg && Date.now()<ticket.until,
        'Неверное или просроченное подтверждение. Запроси новый план через rm.');
    s.view=null;
    const {view,selected}=ticket;
    const {d}=validate(ext,s,view);
    const before=await read(ext,d);
    need(fingerprint(before)===view.actual,'Таблица изменилась. Удаление отменено, повтори check.');
    const keys=new Set(selected.map(r=>r.key));
    const expected=before.filter(r=>!keys.has(r.key));
    let attempted=0;
    try {
        for (const r of selected) {
            const {index}=validate(ext,s,view);
            need(!r.protected && !locked(r,index),'Защищённая запись. Повтори check.');
            need(labels(d,index,selected)===ticket.labels,'Источник или цель изменились. Повтори check.');
            if (!r.live) continue;
            attempted++;
            const [status]=await zdo(ext,d,0x22,unbindParams(d,r));
            need(status===0 || status===0x88,'Отказ Unbind, EP'+r.ep+', код ZDO '+hex(status)+'.');
        }
        const after=attempted?await read(ext,d):before;
        need(fingerprint(after)===fingerprint(expected),'Контрольная таблица отличается от ожидаемой.');
        const {index}=validate(ext,s,view);
        need(labels(d,index,selected)===ticket.labels,'Источник или цель изменились. Повтори check.');
        const saved=updateCache(d,keys);
        ext.eventBus.emitDevicesChanged();
        const remainder=cache(d);
        need(!remainder.some(r=>keys.has(r.key)),'Кеш не обновился.');
        ext.logger.info('[BindConsole] '+addr(d)+' · проверено удаление '+[...keys].join(', '));
        return 'Готово. Удалено на устройстве '+(before.length-after.length)+', из кеша '+saved+
            '. Остальные записи на устройстве сверены.\n'+
            table(d,index,merge(d,index,remainder,after,view.all),true,view.all)+
            '\nДля нового удаления сначала выполни check.';
    } catch (e) {
        throw new Error(clean(e?.message??e)+' Попыток Unbind — '+attempted+
            '. Возможны частичные изменения. Сначала выполни check.');
    }
}

export default class BindConsole {
    constructor(zigbee,mqtt,_state,_pub,eventBus,_enable,_restart,_add,settings,logger) {
        Object.assign(this,{zigbee,mqtt,eventBus,settings,logger});
        this.sessions=new Map();
        this.running=false;
        this.busy=false;
    }
    async start() {
        this.base=this.settings.get().mqtt.base_topic;
        this.request=this.base+'/bind-console/request';
        this.running=true;
        this.eventBus.onMQTTMessage(this,msg=>this.message(msg));
        this.logger.info('[BindConsole] Для справки отправь help в '+this.request);
    }
    async stop() {
        this.running=false;
        this.eventBus.removeListeners(this);
        this.sessions.clear();
    }
    session(key) {
        const now=Date.now();
        for (const [k,v] of this.sessions) if (now-v.time>30*MINS) this.sessions.delete(k);
        if (!this.sessions.has(key)) {
            if (this.sessions.size>=64) this.sessions.delete(this.sessions.keys().next().value);
            this.sessions.set(key,{ids:[],id:null,view:null,pending:null});
        }
        const s=this.sessions.get(key);
        s.time=now;
        return s;
    }
    async message({topic,message}) {
        if (!this.running || !topic.startsWith(this.request)) return;
        const suffix=topic.slice(this.request.length);
        if (suffix && !/^\/[A-Za-z0-9_-]{1,48}$/.test(suffix)) return;
        let cmd=String(message).trim();
        if (!cmd || cmd.length>2048) return;
        let prefix='';
        if (cmd.startsWith('{')) {
            let packet;
            try {packet=JSON.parse(cmd);} catch {return;}
            if (!packet || typeof packet.cmd!=='string' || typeof packet.id!=='string' ||
                !/^[a-f0-9]{1,24}$/.test(packet.id)) return;
            prefix=packet.id+'\n';
            cmd=packet.cmd.trim();
        }
        let answer;
        if (this.busy) answer='Консоль занята. Дождись ответа и повтори команду.';
        else {
            this.busy=true;
            try {
                answer=await this.run(this.session(suffix),cmd);
            } catch (e) {
                answer='Ошибка. '+clean(e?.message??e);
                if (/^(check|confirm)\b/i.test(cmd)) answer+='\nПри таймауте разбуди источник и выполни check.';
            } finally { this.busy=false; }
        }
        if (this.running) {
            try {
                await this.mqtt.publish('bind-console/result'+suffix,prefix+answer,
                    {clientOptions:{retain:false,qos:0},skipLog:true,skipReceive:false});
            } catch(e) {this.logger.error('[BindConsole] Не удалось отправить ответ. '+clean(e?.message??e));}
        }
    }
    async run(s,cmd) {
        need(cmd && !/[\r\n\0]/.test(cmd),'Отправляй по одной команде.');
        const [,name,tail]=/^(\S+)(?:\s+(.*))?$/u.exec(cmd) ?? [];
        const op=lower(name), arg=(tail??'').trim();
        const ticket=s.pending;
        if (op!=='help' && op!=='?') s.pending=null;
        if (op==='help' || op==='?') return help;
        if (op==='cancel') return ticket?'План отменён. Ничего не удалено.':'Нет ожидающего плана.';
        if (op==='confirm') return apply(this,s,ticket,arg);
        if (op==='rm' || op==='del') return preview(this,s,arg);
        if (op==='refresh') {
            this.eventBus.emitDevicesChanged();
            return 'Запрошено обновление '+this.base+'/bridge/devices. Если вкладка устарела, обнови страницу.';
        }
        s.view=null;
        const index=directory(this.zigbee);
        if (op==='incoming') return incoming(s,index,arg);
        if (['list','all','scan','ls'].includes(op)) {
            s.ids=[];
            return list(s,index,op==='ls'?'list':op,arg);
        }
        if (op==='use') {
            s.id=null;
            const d=select(s,index,arg);
            s.id=addr(d);
            return table(d,index,merge(d,index,cache(d)),false,false);
        }
        if (op==='check' || op==='show') {
            const all=lower(arg)==='all';
            need(all || !arg,'Допустим только параметр all. Для выбора источника — use.');
            const d=source(index,s.id);
            if (op==='show') return table(d,index,merge(d,index,cache(d),null,all),false,all);
            const live=await read(this,d);
            const fresh=directory(this.zigbee);
            need(this.running && source(fresh,s.id).zh===d.zh,'Устройство изменилось, повтори выбор.');
            return snapshot(s,d,fresh,live,all);
        }
        throw new Error('Неизвестная команда. Справка — help.');
    }
}
