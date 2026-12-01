package frida

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// oracleHarness exercises the pure JS logic of oracle.js under node with a mock Java
// global: class loading (jadx fix, loader order), overload selection, argument and
// return conversion, main-thread dispatch, sniffing and the Java-unavailable guard.
const oracleHarness = `
'use strict';
const fs = require('fs');
const assert = require('assert');
const oraclePath = process.argv[2];

const sent = [];
globalThis.send = (m) => sent.push(m);

// ---- mock Java bridge -------------------------------------------------------
const classes = {};
const loaders = {};
const instances = [];
const parents = { app: 'boot', sdk: 'app' }; // loader delegation
function loader(id) {
  return loaders[id] || (loaders[id] = { id, classes: new Set() });
}
const MAIN = { main: true };
let onMainThread = false;
let scheduled = 0;

function makeOverload(types, fn) {
  const ov = function (...a) {
    return ov.implementation ? ov.implementation.apply(this, a) : fn.apply(this, a);
  };
  ov.argumentTypes = types.map((t) => ({ className: t }));
  ov.call = function (self, ...a) { return fn.apply(self, a); }; // always the original
  return ov;
}
function makeWrapper(ovs) {
  const W = function (...a) {
    const ov = ovs.find((o) => o.argumentTypes.length === a.length) || ovs[0];
    return ov.apply(this, a);
  };
  W.overloads = ovs;
  return W;
}
// Overload entries are either [types, fn] or a flat list of parameter types followed by fn.
function overloadOf(entry) {
  return Array.isArray(entry[0]) ? entry : [entry.slice(0, -1), entry[entry.length - 1]];
}
function makeClass(name, spec, loaderIds) {
  const Parent = spec.extends ? classes[spec.extends] : null;
  const K = function () {};
  K.$className = name;
  K.prototype.$className = name;
  K.prototype.toString = function () { return name + '@1'; };
  const methods = Object.keys(spec.methods || {});
  K.class = { getName: () => name, getDeclaredMethods: () => methods.map((n) => ({ getName: () => n })), getSuperclass: () => (Parent ? Parent.class : null) };
  for (const m of methods) {
    const W = makeWrapper(spec.methods[m].map(overloadOf).map(([types, fn]) => makeOverload(types, fn)));
    K[m] = W;
    K.prototype[m] = W;
  }
  for (const [f, v] of Object.entries(spec.fields || {})) K[f] = { value: v };
  if (Parent) {
    // Inherited methods are reachable through instances and through the class wrapper, as in the bridge.
    Object.setPrototypeOf(K.prototype, Parent.prototype);
    for (const m of Object.getOwnPropertyNames(Parent)) {
      if (typeof Parent[m] === 'function' && m !== '$new' && m !== '$init') K[m] = Parent[m];
    }
  }
  const ctors = spec.ctors || [];
  K.$new = makeWrapper(ctors.map(overloadOf).map(([types, fn]) => makeOverload(types, function (...a) {
    const inst = Object.create(K.prototype);
    fn.apply(inst, a);
    return inst;
  })));
  K.$init = K.$new;
  classes[name] = K;
  (loaderIds || ['app']).forEach((id) => loader(id).classes.add(name));
  return K;
}
function useIn(l, n) {
  if (l.loaded && l.loaded.has(n)) return classes[n];
  if (!l.classes.has(n)) {
    if (l.parent) return useIn(l.parent, n);
    if (parents[l.id]) return useIn(loader(parents[l.id]), n);
    throw new Error("ClassNotFoundException: '" + n + "'");
  }
  return classes[n];
}

const appLoader = loader('app');
const Java = {
  available: true,
  classFactory: { loader: appLoader, use: (n) => useIn(appLoader, n) },
  ClassFactory: { get: (l) => ({ use: (n) => useIn(l, n) }) },
  use: (n) => useIn(appLoader, n),
  array: (t, arr) => { arr.$arrayType = t; return arr; },
  perform: (fn) => fn(),
  scheduleOnMainThread: (fn) => { scheduled++; fn(); },
  enumerateClassLoaders: ({ onMatch, onComplete }) => {
    for (const l of Object.values(loaders)) { if (l.classes.size && onMatch(l) === 'stop') return; }
    onComplete();
  },
  choose: (name, { onMatch, onComplete }) => {
    for (const inst of instances) if (classes[name] && classes[name].prototype.isPrototypeOf(inst)) onMatch(inst);
    onComplete();
  },
};
globalThis.Java = Java;
globalThis.Frida = { version: '17.2.1' };
globalThis.Int64 = class { constructor(s) { this.s = String(s); } toString() { return this.s; } };

makeClass('android.os.Looper', { methods: {
  getMainLooper: [[[], () => MAIN]],
  myLooper: [[[], () => (onMainThread ? MAIN : null)]],
  equals: [['java.lang.Object', (o) => o === MAIN]],
} }, ['boot']);
makeClass('java.lang.ClassLoader', { methods: { getSystemClassLoader: [[[], () => loader('boot')]] } }, ['boot']);
makeClass('android.os.Build', { fields: { SUPPORTED_ABIS: ['arm64-v8a', 'armeabi-v7a'] } }, ['boot']);
makeClass('android.os.Build$VERSION', { fields: { RELEASE: '14', SDK_INT: 34 } }, ['boot']);
makeClass('android.app.ActivityThread', { methods: { currentApplication: [[[], () => ({ getPackageName: () => 'com.demo' })]] } });
makeClass('dalvik.system.DexClassLoader', { ctors: [[['java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.Object'], function () { this.parent = arguments[3]; this.loaded = new Set(['sdk.Only']); }]] }, ['boot']);
const NOTNULL = 'java.lang.String';
makeClass('android.content.Intent', { methods: {
  getStringExtra: [[NOTNULL, () => null]], getAction: [[[], () => null]], getType: [[[], () => null]],
} }, ['boot']);

const Wallet = makeClass('com.demo.Wallet', {
  ctors: [[[ 'int'], function (n) { this.balance = n; }]],
  methods: {
    debit: [['int', function (n) { this.balance -= n; return this.balance; }]],
    wide: [[[], () => new Int64('4294967296')]],
    huge: [[[], () => new Int64('9007199254740993')]],
  },
});
const NM = makeClass('android.app.NotificationManager', {});
makeClass('android.app.Activity', { ctors: [[[], function () {}]], methods: {
  getIntent: [[[], function () { return this.intent; }]],
  isFinishing: [[[], () => false]],
  isDestroyed: [[[], () => false]],
  getSystemService: [[NOTNULL, (name) => (name === 'missing' ? null : nmInstance)]],
} });
const nmInstance = { $className: 'android.app.NotificationManager' };
makeClass('com.demo.Pay', { methods: {
  pay: [['int', (n) => n * 2], ['java.lang.String', (s) => 'str:' + s]],
  all: [['java.lang.String[]', 'boolean', 'int', 'long', 'double', 'char', (...a) => Array.from(a).join(',')]],
  boom: [[[], () => { throw new Error('java.lang.IllegalStateException: nope\n\tat com.demo.Pay.boom(Pay.java:12)'); }]],
  same: [['com.demo.Wallet', (x) => !!x && typeof x.balance === 'number'], ['java.lang.Object', (x) => !!x && typeof x.balance === 'number']],
  bundle: [[[], () => bundle]],
  list: [[[], () => ({ $className: 'java.util.ArrayList', size: () => 2, get: (i) => i + 1 })]],
  intent: [[[], () => ({ $className: 'android.content.Intent', getAction: () => 'com.demo.PAY', getData: () => 'demo://offer/1', getType: () => 'text/plain', getPackage: () => 'com.demo' })]],
  big: [[[], () => { const o = { $className: 'java.util.HashMap' }; for (let i = 0; i < 60; i++) o['k' + i] = i; o.keySet = () => ({ toArray: () => Object.keys(o).filter((k) => k.startsWith('k')) }); o.get = (k) => o[k]; return o; }]],
} });
makeClass('com.demo.Inner', {});
makeClass('Foo', {});
makeClass('sdk.Only', {}, []);
// As on a device: the keyed get/put methods are declared in BaseBundle, not in Bundle.
makeClass('android.os.BaseBundle', { methods: {
  get: [[NOTNULL, function (k) { const v = this.map[k]; return v === undefined ? null : v; }]],
  getString: [[NOTNULL, function (k) { return this.map[k] === undefined ? null : this.map[k]; }]],
  putString: [[NOTNULL, NOTNULL, function (k, v) { this.map[k] = v; return undefined; }]],
  putInt: [[NOTNULL, 'int', function (k, v) { this.map[k] = v; }]],
  keySet: [[[], function () { return { toArray: () => Object.keys(this.map) }; }]],
} }, ['boot']);
makeClass('android.os.Bundle', { extends: 'android.os.BaseBundle', methods: {
  getBundle: [[NOTNULL, function (k) { return this.map[k] === undefined ? null : this.map[k]; }]],
} });
makeClass('org.json.JSONObject', { methods: {
  put: [[NOTNULL, 'java.lang.Object', function (k, v) { this.map[k] = v; }]],
  getString: [[NOTNULL, function (k) { return this.map[k]; }]],
  optString: [[NOTNULL, NOTNULL, function (k, d) { return this.map[k] === undefined ? d : this.map[k]; }], [NOTNULL, function (k) { return this.map[k] === undefined ? '' : this.map[k]; }]],
  optInt: [[NOTNULL, 'int', function (k, d) { return this.map[k] === undefined ? d : this.map[k]; }]],
  optJSONObject: [[NOTNULL, function (k) { return this.map[k]; }]],
} });
const bundle = Object.create(classes['android.os.Bundle'].prototype);
bundle.map = { sku: 'premium', count: 3, nested: null };

(0, eval)(fs.readFileSync(oraclePath, 'utf8'));
const ex = globalThis.rpc.exports;

async function rejects(p, re) {
  try { await p; } catch (e) { assert.match(String(e && e.message), re); return; }
  throw new Error('expected rejection matching ' + re);
}

async function main() {
  assert.deepStrictEqual(Object.keys(ex).sort(), ['activities', 'call', 'classLoaders', 'findLoader', 'loadDex', 'newInstance', 'ping', 'resolve', 'service', 'sniff', 'sniffOff', 'sniffed'].sort());

  // T1 jadx fix + loader labels
  assert.deepStrictEqual(await ex.resolve('p000.Foo'), { found: true, name: 'Foo', loader: 'app' });
  assert.deepStrictEqual(await ex.resolve('com.demo.p000.Inner'), { found: true, name: 'com.demo.Inner', loader: 'app' });
  assert.deepStrictEqual(await ex.resolve('nope.Cls', 'boot'), { found: false, name: 'nope.Cls', loader: null });

  // T2 loader order: app, sdk, boot; explicit loader restricts
  assert.deepStrictEqual(await ex.resolve('java.lang.ClassLoader', 'boot'), { found: true, name: 'java.lang.ClassLoader', loader: 'boot' });
  assert.deepStrictEqual(await ex.resolve('sdk.Only'), { found: false, name: 'sdk.Only', loader: null });
  assert.deepStrictEqual(await ex.loadDex('/data/a.apk', '/data/o'), { index: 0, cls: 'dalvik.system.DexClassLoader', loader: 'sdk:0' });
  assert.deepStrictEqual(await ex.resolve('sdk.Only'), { found: true, name: 'sdk.Only', loader: 0 });
  assert.deepStrictEqual(await ex.resolve('sdk.Only', 'app'), { found: false, name: 'sdk.Only', loader: null });
  assert.deepStrictEqual(await ex.resolve('sdk.Only', 0), { found: true, name: 'sdk.Only', loader: 0 });
  assert.deepStrictEqual(await ex.resolve('sdk.Only', 'sdk:0'), { found: true, name: 'sdk.Only', loader: 'sdk:0' });
  await rejects(ex.resolve('sdk.Only', 7), /unknown loader/);
  const found = await ex.classLoaders(2);
  assert.strictEqual(found.length, 2);
  assert.deepStrictEqual(found.map((l) => l.index), [0, 1]);
  assert.deepStrictEqual(found.map((l) => l.loader), ['loader:0', 'loader:1']);
  assert.ok(found.every((l) => typeof l.cls === 'string'));
  assert.deepStrictEqual(await ex.findLoader('com.demo.Pay'), { found: true, index: 0, loader: 'loader:0' });
  assert.deepStrictEqual(await ex.findLoader('sdk.Only'), { found: false, index: -1 });
  // The enumerated loaders and the sdk loaders are two name spaces (P2-1): a bare 0
  // names the dex loader once there is one, "loader:0" still names the app loader.
  assert.deepStrictEqual(await ex.resolve('com.demo.Pay', 'loader:0'), { found: true, name: 'com.demo.Pay', loader: 'loader:0' });
  assert.deepStrictEqual(await ex.resolve('sdk.Only', 'loader:0'), { found: false, name: 'sdk.Only', loader: null });
  await rejects(ex.resolve('com.demo.Pay', 'loader:9'), /unknown loader/);
  await rejects(ex.resolve('com.demo.Pay', 'sdk:9'), /unknown loader/);
  await rejects(ex.resolve('com.demo.Pay', 'bogus:0'), /unknown loader/);
  assert.deepStrictEqual(await ex.findLoader('sdk.Only'), { found: false, index: -1 });

  // T3 overload selection by argument count and type
  assert.strictEqual(await ex.call('p000.com.demo.Pay', 'pay', [21]), 42);
  assert.strictEqual(await ex.call('com.demo.Pay', 'pay', ['x']), 'str:x');
  await rejects(ex.call('com.demo.Pay', 'pay', [1, 2]), /no overload of com.demo.Pay.pay takes 2 argument\(s\)/);
  await rejects(ex.call('com.demo.Pay', 'nope', []), /no method nope on com.demo.Pay/);
  await rejects(ex.call('ghost.Cls', 'pay', []), /class not found: ghost.Cls/);
  await rejects(ex.call('com.demo.Pay', 'boom', []), /IllegalStateException: nope[\s\S]*Pay\.java:12/);

  // T4 argument conversion driven by parameter types
  assert.strictEqual(await ex.call('com.demo.Pay', 'all', [['a', 'b'], true, 2, 3, 4.5, 'zz']), 'a,b,true,2,3,4.5,z');
  assert.strictEqual(await ex.call('com.demo.Pay', 'all', [null, false, 0, 0, 0, 'c']), ',false,0,0,0,c');
  await rejects(ex.call('com.demo.Pay', 'all', ['notanarray', true, 1, 1, 1, 'c']), /no overload|cannot convert/);

  // T5 newInstance, instance handle, {__handle} argument
  const w = await ex.newInstance('com.demo.Wallet', [100]);
  assert.deepStrictEqual(w, { handle: 1, cls: 'com.demo.Wallet' });
  assert.strictEqual(await ex.call('com.demo.Wallet', 'debit', [5], { instance: w.handle }), 95);
  assert.strictEqual(await ex.call('com.demo.Pay', 'same', [{ __handle: 1 }]), true);
  assert.strictEqual(await ex.call('com.demo.Pay', 'same', [{ __handle: 1 }], { loader: 'app', main: false }), true);
  await rejects(ex.call('com.demo.Wallet', 'debit', [1], { instance: 999 }), /unknown instance handle/);
  await rejects(ex.call('com.demo.Pay', 'same', [{ __handle: 42 }]), /unknown instance handle 42/);
  await rejects(ex.call('com.demo.Pay', 'same', [{ a: 1 }]), /cannot convert/);
  await rejects(ex.newInstance('com.demo.Wallet', ['x']), /no constructor of com.demo.Wallet takes 1 argument/);

  // T6 return conversion
  assert.deepStrictEqual(await ex.call('com.demo.Pay', 'bundle', []), { sku: 'premium', count: 3, nested: null });
  assert.deepStrictEqual(await ex.call('com.demo.Pay', 'list', []), [1, 2]);
  assert.deepStrictEqual(await ex.call('com.demo.Pay', 'intent', []), { action: 'com.demo.PAY', data: 'demo://offer/1', type: 'text/plain', package: 'com.demo' });
  // 64-bit integers: a number while exact, else the decimal string
  assert.strictEqual(await ex.call('com.demo.Wallet', 'wide', []), 4294967296);
  assert.strictEqual(await ex.call('com.demo.Wallet', 'huge', []), '9007199254740993');
  const opaque = await ex.newInstance('com.demo.Wallet', [1]);
  assert.deepStrictEqual(opaque.cls, 'com.demo.Wallet');
  assert.strictEqual(typeof opaque.handle, 'number');
  const big = await ex.call('com.demo.Pay', 'big', []);
  assert.deepStrictEqual(Object.keys(big).sort(), ['cls', 'handle']);

  // T7 main looper: inline when already on the main thread, scheduled otherwise
  onMainThread = true;
  assert.strictEqual(await ex.call('com.demo.Pay', 'pay', [1], { main: true }), 2);
  assert.strictEqual(scheduled, 0);
  onMainThread = false;
  assert.strictEqual(await ex.call('com.demo.Pay', 'pay', [2], { main: true }), 4);
  assert.strictEqual(scheduled, 1);
  await rejects(ex.call('com.demo.Pay', 'boom', [], { main: true }), /IllegalStateException/);

  // T8 activities and service (handles returned)
  const Activity = classes['android.app.Activity'];
  const a1 = Activity.$new(); a1.mResumed = { value: true };
  const a0 = Activity.$new(); a0.mResumed = { value: false };
  a0.intent = { getAction: () => 'android.intent.action.MAIN', getData: () => null, getType: () => null };
  instances.push(a0, a1);
  const acts = await ex.activities();
  assert.strictEqual(acts.length, 2);
  assert.ok(acts[0].resumed === true && acts[1].resumed === false, 'resumed first');
  assert.deepStrictEqual(acts[1].intent, { action: 'android.intent.action.MAIN', data: null, type: null });
  assert.ok(acts.every((a) => a.cls === 'android.app.Activity' && typeof a.handle === 'number'));
  assert.strictEqual(scheduled, 3);
  const svc = await ex.service('notification');
  assert.strictEqual(scheduled, 4);
  assert.deepStrictEqual(svc, { handle: svc.handle, cls: 'android.app.NotificationManager' });
  assert.ok(await ex.call('com.demo.Wallet', 'debit', [1], { instance: w.handle }) === 94);
  // A service the activity does not have is an error, not a null handle (P2-2).
  await rejects(ex.service('missing'), /service not available: missing/);
  const again = await ex.service('notification');
  // Each lookup first describes the two live activities (two handles) and then
  // keeps the service: the failed one took two, not three.
  assert.strictEqual(again.handle, svc.handle + 5, 'a failed service lookup must not keep a handle');

  // T9 sniff
  const b = Object.create(classes['android.os.Bundle'].prototype); b.map = {};
  const sniffed = await ex.sniff('sku');
  assert.ok(sniffed.hooked.indexOf('android.os.Bundle.putString') !== -1, 'hooked ' + sniffed.hooked);
  assert.ok(sniffed.hooked.indexOf('org.json.JSONObject.put') !== -1, 'hooked ' + sniffed.hooked);
  assert.ok(sniffed.hooked.indexOf('android.content.Intent.getStringExtra') !== -1, 'hooked ' + sniffed.hooked);
  b.putString('sku_id', 'x');
  b.putString('other', 'y');
  assert.strictEqual(b.getString('sku_id'), 'x');
  b.putInt('sku_count', 3);
  b.putInt('count', 9);
  const recs = await ex.sniffed(0);
  assert.deepStrictEqual(recs.map((r) => [r.cls, r.method, r.key, r.value]), [
    ['android.os.Bundle', 'putString', 'sku_id', 'x'],
    ['android.os.Bundle', 'getString', 'sku_id', 'x'],
    ['android.os.Bundle', 'putInt', 'sku_count', '3'],
  ]);
  assert.ok(recs[0].t > 0 && recs[1].t >= recs[0].t, 't is monotonic');
  assert.deepStrictEqual(await ex.sniffed(recs[0].t - 1), recs, 'since is exclusive on t');
  assert.deepStrictEqual(sent.map((m) => [m.type, m.key]), [['sniff', 'sku_id'], ['sniff', 'sku_id'], ['sniff', 'sku_count']]);
  const jo = Object.create(classes['org.json.JSONObject'].prototype); jo.map = {};
  jo.put('sku_token', 'tok');
  b.putString('sku_long', 'L'.repeat(600));
  assert.strictEqual((await ex.sniffed(0)).pop().value.length, 512);
  // Android code mostly reads JSON through opt*: those calls are captured too,
  // with the value the app was handed back (P2-2).
  assert.ok(sniffed.hooked.indexOf('org.json.JSONObject.optString') !== -1, 'hooked ' + sniffed.hooked);
  jo.optString('sku_token', 'none');
  jo.optInt('sku_count', 7);
  jo.optJSONObject('sku_obj');
  const opts = (await ex.sniffed(0)).slice(-3).map((r) => [r.method, r.key, r.value]);
  assert.deepStrictEqual(opts, [['optString', 'sku_token', 'tok'], ['optInt', 'sku_count', '7'], ['optJSONObject', 'sku_obj', 'undefined']]);
  assert.deepStrictEqual(await ex.sniffOff(), { hooked: [] });
  b.putString('sku_id', 'after');
  assert.strictEqual((await ex.sniffed(0)).length, 8);
  assert.strictEqual(b.getString('sku_id'), 'after');

  // default pattern
  const dflt = await ex.sniff();
  assert.strictEqual(dflt.pattern, 'sku|offer|plan|price|trial|tier|promo|token|entitle|subscri|product|pay|purchase|currency|period');
  b.putString('offer_id', 'o1');
  assert.strictEqual((await ex.sniffed(0)).pop().key, 'offer_id');
  await ex.sniffOff();
  await rejects(ex.sniff('('), /Invalid regular expression|Regular expression|Invalid RegExp/);

  // T10 ping
  assert.deepStrictEqual(await ex.ping(), { frida: '17.2.1', release: '14', sdk: 34, arch: 'arm64-v8a', pkg: 'com.demo' });

  // T11 Java unavailable
  Java.available = false;
  assert.deepStrictEqual(await ex.ping(), { error: 'java unavailable' });
  assert.deepStrictEqual(await ex.call('com.demo.Pay', 'pay', [1]), { error: 'java unavailable' });
  assert.deepStrictEqual(await ex.sniffOff(), { error: 'java unavailable' });
  Java.available = true;
  assert.strictEqual(await ex.call('com.demo.Pay', 'pay', [4]), 8);
  assert.strictEqual(onMainThread, false);

  // T12 ring buffer cap, read page by page
  await ex.sniff('k');
  for (let i = 0; i < 2005; i++) b.putString('k' + i, i);
  const first = await ex.sniffed(0);
  assert.ok(first.length > 1 && first.length < 200, 'a page is bounded: ' + first.length);
  const ring = [];
  let since = 0;
  for (let page = first; page.length > 0; page = await ex.sniffed(since)) {
    ring.push(...page);
    since = page[page.length - 1].t;
  }
  assert.strictEqual(ring.length, 2000);
  assert.strictEqual(ring[0].key, 'k5');
  assert.ok(ring.every((r, i) => i === 0 || r.t > ring[i - 1].t), 'pages are ordered and do not overlap');
  await ex.sniffOff();
}

main().then(() => console.log('oracle harness ok'), (e) => { console.error(e && e.stack || e); process.exit(1); });
`

func TestOracleJS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(oracleHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	oracle, err := filepath.Abs(filepath.Join("assets", "oracle.js"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, harness, oracle).CombinedOutput()
	if err != nil {
		t.Fatalf("node harness: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func TestOracleSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	oracle, err := filepath.Abs(filepath.Join("assets", "oracle.js"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, "--check", oracle).CombinedOutput(); err != nil {
		t.Fatalf("node --check: %v\n%s", err, out)
	}
}
