'use strict';
// Запускаем обработчики из самой страницы. Браузер и брокер не нужны.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  value = '';
  textContent = '';
  children = [];
  setAttribute(name, value) { this[name] = value; }
  replaceChildren(...items) { this.children = items; }
  append(...items) { this.children.push(...items); }
  insertRow() { const e = new Element(); this.append(e); return e; }
  insertCell() { return this.insertRow(); }
  click() { if (!this.disabled) this.onclick?.(); }
  remove() {}
}

function loadPage() {
  const file = path.join(__dirname, '..', 'z2m-bindings.html');
  const html = fs.readFileSync(file, 'utf8');
  assert.match(html, /connect-src 'none'/);
  const elements = Object.fromEntries([...html.matchAll(/\bid="([^"]+)"/g)]
    .map(([, id]) => [id, new Element()]));
  elements.base.value = 'zigbee2mqtt.2';
  const document = {
    body: new Element(),
    createElement() { return new Element(); },
    getElementById(id) { assert.ok(elements[id], id); return elements[id]; },
  };
  let download;
  const URL = {
    createObjectURL(blob) { download = blob; return 'blob:local'; },
    revokeObjectURL() {}
  };
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  vm.runInNewContext(script, { document, URL, Blob, setTimeout: fn => fn() });
  async function snapshot() {
    download = null;
    elements.snapshot.click();
    assert.equal(download.type, 'application/json');
    return JSON.parse(await download.text());
  }
  return { elements, snapshot };
}

const address = n => '0x' + String(n).padStart(16, '0');
const direct = (n, endpoint) => ({
  cluster: 'genOnOff', target: { type: 'endpoint', ieee_address: address(n), endpoint }
});
const group = id => ({ cluster: 'genOnOff', target: { type: 'group', id } });
const device = (n, friendly_name, type, ep, bindings) => ({
  ieee_address: address(n), friendly_name, type, endpoints: { [ep]: { bindings } }
});
const devices = [
  device(1, 'Координатор', 'Coordinator', 1, []),
  device(2, 'Реле А', 'Router', 1, [
    direct(3, 4), direct(3, 4), direct(1, 1), direct(9, 1), direct(3, 99), group(901)
  ]),
  device(3, 'Реле Б', 'Router', 4, [direct(2, 1)]),
  device(4, 'Кнопка', 'EndDevice', 2, [group(17)]),
  device(5, 'Лампа', 'Router', 3, [])
];
const member = { ieee_address: address(5), endpoint: 3 };
const groups = [
  { id: 17, friendly_name: 'Свет', members: [member, member] },
  { id: 901, friendly_name: 'default_bind_group', members: [] },
  { id: 18, friendly_name: 'Пустая', members: [] }
];

async function run() {
  const { elements: e, snapshot } = loadPage();
  function parse(input, list) {
    e.raw.value = JSON.stringify(input);
    e.groupsRaw.value = list === undefined ? '' : JSON.stringify(list);
    e.parse.click();
  }
  function select(text) {
    e.none.click();
    e.filter.value = text;
    e.filter.oninput();
    e.all.click();
    assert.ok(e.yaml.value);
    const script = e.yaml.value;
    assert.match(script, /^sequence:$/m);
    assert.doesNotMatch(script, /^(actions|triggers):$/m);
    e.mode.value = 'automation';
    e.mode.onchange();
    const automation = e.yaml.value;
    assert.match(automation, /^triggers:$/m);
    assert.match(automation, /^actions:$/m);
    assert.doesNotMatch(automation, /^sequence:$/m);
    e.mode.value = 'script';
    e.mode.onchange();
    return { script, automation };
  }
  parse(devices, groups);
  assert.equal(e.errors.textContent, '');
  assert.equal(e.results.children.length, 4);
  assert.equal(e.copy.disabled, true);
  const paired = select('Реле');
  assert.equal(e.results.children.length, 2);
  assert.equal((paired.script.match(/mqtt\.publish/g) || []).length, 2);
  const grouped = select('Группа 17');
  assert.equal(e.results.children.length, 2);
  assert.match(grouped.script, /group\/members\/add[\s\S]*device\/bind/);
  assert.deepEqual(e.groupList.value.split('\n').map(s => JSON.parse(s)), [
    { id: 17, friendly_name: 'Свет' }, { id: 18, friendly_name: 'Пустая' }
  ]);

  // Фильтр и галочки влияют на YAML, но не на полноту снимка.
  e.none.click();
  assert.equal(e.yaml.value, '');
  const saved = await snapshot();
  assert.equal(saved.format, 'zigbee-binds-v2');
  assert.equal(saved.base, 'zigbee2mqtt.2');
  assert.equal(saved.devices.length, 4);
  assert.deepEqual(saved.groups, [{ ...groups[0], members: [member] }, groups[2]]);
  assert.ok(!JSON.stringify(saved).includes(address(1)));
  assert.ok(!JSON.stringify(saved).includes(address(9)));
  e.clear.click();
  e.base.value = 'other';
  parse(saved);
  assert.equal(e.base.value, saved.base);
  assert.equal(e.results.children.length, 4);
  assert.deepEqual(await snapshot(), saved);
  assert.deepEqual(select('Реле'), paired);

  e.base.value = 'invalid/#';
  e.base.oninput();
  assert.equal(e.save.disabled, true);
  assert.equal(e.yaml.value, '');
  e.base.value = saved.base;
  for (const [input, list] of [[saved, []], [devices, [...groups, groups[0]]],
    [[...devices, devices[1]], groups]]) {
    parse(input, list);
    assert.ok(e.errors.textContent);
    assert.equal(e.links.hidden, true);
    assert.equal(e.yaml.value, '');
  }
  e.raw.value = '[broken';
  e.parse.click();
  assert.ok(e.errors.textContent);
  assert.equal(e.output.hidden, true);

  parse(devices);
  assert.equal(e.results.children.length, 2);
  assert.equal((await snapshot()).groups, null);
  parse([devices[0]], [groups[2]]);
  assert.equal(e.links.hidden, false);
  assert.equal(e.output.hidden, true);
  const empty = await snapshot();
  parse(empty);
  assert.deepEqual(await snapshot(), empty);
  return { paired, grouped };
}

run().then(result => {
  console.log(process.argv.includes('--yaml') ? JSON.stringify(result) :
    'OK. Импорт, фильтр, снимок, повторное открытие, выбор связей и два режима HA.');
}).catch(error => { console.error(error); process.exitCode = 1; });
