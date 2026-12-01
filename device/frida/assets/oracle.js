'use strict';

// ARTEX oracle agent. Loaded into every attached Android process by the frida driver.
// rpc.export names are frozen (documented in the frida_session tool description):
//   ping, activities, classLoaders, findLoader, loadDex, resolve, call,
//   newInstance, service, sniff, sniffOff, sniffed
//
// Frida 17+ ships the Java bridge separately: the driver prepends it to this file and
// exposes it as the global `Java`. Nothing here may declare a top-level `bridge`;
// that name belongs to the bridge bundle.

const SNIFF_DEFAULT = 'sku|offer|plan|price|trial|tier|promo|token|entitle|subscri|product|pay|purchase|currency|period';
const SNIFF_CAP = 2000;
const SNIFF_VALUE_MAX = 512;
const SNIFF_PAGE_MAX = 8000;
const HANDLE_CAP = 256;
const MAIN_WAIT_MS = 5000;
const PERFORM_WAIT_MS = 15000;
const JSON_MAX_ITEMS = 50;
const JSON_MAX_DEPTH = 4;
const PRIMITIVES = ['int', 'long', 'short', 'byte', 'char', 'float', 'double', 'boolean'];
const BOXED = /^java\.lang\.(Integer|Long|Short|Byte|Float|Double)$/;

const state = {
  handles: new Map(),
  nextHandle: 1,
  sdkLoaders: [],
  loaders: [],
  sniff: { hooks: [], re: null, buf: [], lastT: 0, busy: false },
};

// The Java bridge, or null when the driver loaded this agent without it.
function javaApi() {
  return typeof globalThis.Java === 'undefined' ? null : globalThis.Java;
}

function guard(work) {
  const J = javaApi();
  if (J === null) {
    return { error: 'java unavailable: the agent was loaded without the Java bridge (install frida-tools on the host)' };
  }
  return perform(J, work);
}

// A Java exception surfaces as a JS Error; keep whatever trace text the bridge attached.
function wrapError(e) {
  if (e instanceof Error && e.artexWrapped === true) return e;
  const err = new Error(String((e && e.stack) || e));
  err.artexWrapped = true;
  return err;
}

// Runs work inside Java.perform. Returns a promise so rpc callers can await it.
// An app process forks from the zygote, so its VM is up before the agent loads:
// `available` false means this process has no VM at all.
// The bridge can defer the callback until the app class loader exists, so the wait
// is bounded by PERFORM_WAIT_MS.
function perform(J, work) {
  return new Promise((resolve, reject) => {
    if (!J.available) {
      resolve({ error: 'java unavailable' });
      return;
    }
    let settled = false;
    let timer;
    const settle = (fn, v) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { fn(v); } catch (_) { /* ignore */ }
    };
    timer = setTimeout(() => settle(reject, new Error('Java.perform timed out: app not ready')), PERFORM_WAIT_MS);
    J.perform(() => {
      try { settle(resolve, work()); } catch (e) { settle(reject, wrapError(e)); }
    });
  });
}

// Runs fn on the main looper. Inline when already on the main thread (no deadlock),
// otherwise bounded by MAIN_WAIT_MS so a busy main thread cannot hang the caller.
function onMain(fn) {
  const J = javaApi();
  return new Promise((resolve, reject) => {
    let inline = false;
    try {
      const Looper = J.use('android.os.Looper');
      const mine = Looper.myLooper();
      inline = mine !== null && Looper.equals(mine, Looper.getMainLooper());
    } catch (_) { /* no looper yet: schedule */ }
    if (inline) {
      try { resolve(fn()); } catch (e) { reject(wrapError(e)); }
      return;
    }
    let settled = false;
    const settle = (f, v) => {
      if (settled) return;
      settled = true;
      try { f(v); } catch (_) { /* ignore */ }
    };
    const timer = setTimeout(() => settle(reject, new Error('main thread busy: timed out after ' + MAIN_WAIT_MS + 'ms')), MAIN_WAIT_MS);
    J.scheduleOnMainThread(() => {
      if (settled) return;
      clearTimeout(timer);
      try { settle(resolve, fn()); } catch (e) { settle(reject, wrapError(e)); }
    });
  });
}

// ---- class names and loaders -------------------------------------------------

// jadx renames the default package to `p000`: `p000.Foo` -> `Foo`, `a.b.p000.Bar` -> `a.b.Bar`.
function jadxCandidates(name) {
  const out = [name];
  if (name.indexOf('p000.') === 0 || name.indexOf('.p000.') !== -1) {
    const fixed = name.replace(/^p000\./, '').replace(/\.p000\./g, '.');
    if (fixed !== name) out.push(fixed);
  }
  return out;
}

function appLoader(J) {
  return J.classFactory.loader;
}

function bootLoader(J) {
  return J.use('java.lang.ClassLoader').getSystemClassLoader();
}

// Loader chain for a lookup: opts.loader if given, else app, then the sdk loaders
// registered by loadDex, then the boot loader. Explicit names: "app", "boot", "sdk"
// (every sdk loader), "sdk:<n>" (loadDex's nth) and "loader:<n>" (the nth of the
// last classLoaders()/findLoader() enumeration). A bare number keeps its original
// meaning — the nth sdk loader, else the nth enumerated one — so it can name
// either; the two name spaces are told apart by the prefixed names.
function loaderChain(want) {
  const J = javaApi();
  const chain = [];
  const add = (label, get) => chain.push({ label, get });
  if (want === undefined || want === null || want === '') {
    add('app', () => appLoader(J));
    state.sdkLoaders.forEach((l, i) => add(i, () => l));
    add('boot', () => bootLoader(J));
  } else if (want === 'app') {
    add('app', () => appLoader(J));
  } else if (want === 'boot') {
    add('boot', () => bootLoader(J));
  } else if (want === 'sdk') {
    state.sdkLoaders.forEach((l, i) => add(i, () => l));
  } else if (typeof want === 'string' && /^(sdk|loader):\d+$/.test(want)) {
    const [space, n] = want.split(':');
    const list = space === 'sdk' ? state.sdkLoaders : state.loaders;
    const i = Number(n);
    if (i >= list.length) throw new Error('unknown loader ' + JSON.stringify(want));
    add(want, () => list[i]);
  } else if (typeof want === 'number' && want >= 0 && want < state.sdkLoaders.length) {
    add(want, () => state.sdkLoaders[want]);
  } else if (typeof want === 'number' && want >= 0 && want < state.loaders.length) {
    add(want, () => state.loaders[want]);
  } else {
    throw new Error('unknown loader ' + JSON.stringify(want));
  }
  return chain;
}

function factoryFor(loader) {
  const J = javaApi();
  return loader === appLoader(J) ? J.classFactory : J.ClassFactory.get(loader);
}

function loaderClass(loader) {
  try { return String(loader.getClass().getName()); } catch (_) { return String((loader && loader.$className) || loader); }
}

// -> {cls, name, label} or null.
function findClass(className, want) {
  const names = jadxCandidates(String(className));
  for (const link of loaderChain(want)) {
    let factory;
    try { factory = factoryFor(link.get()); } catch (_) { continue; }
    for (const name of names) {
      try {
        const cls = factory.use(name);
        let real = name;
        try { real = String(cls.class.getName()); } catch (_) { /* keep the lookup name */ }
        return { cls, name: real, label: link.label };
      } catch (_) { /* try next */ }
    }
  }
  return null;
}

// ---- handles ------------------------------------------------------------------

function keep(obj) {
  const id = state.nextHandle++;
  state.handles.set(id, obj);
  while (state.handles.size > HANDLE_CAP) state.handles.delete(state.handles.keys().next().value);
  return id;
}

function getHandle(id) {
  if (typeof id !== 'number' || !state.handles.has(id)) throw new Error('unknown instance handle ' + JSON.stringify(id));
  return state.handles.get(id);
}

function isHandle(value) {
  return value !== null && typeof value === 'object' && Object.prototype.hasOwnProperty.call(value, '__handle');
}

// ---- argument conversion --------------------------------------------------------

function isPrimitive(type) {
  return PRIMITIVES.indexOf(type) !== -1;
}

// 'java.lang.String[]' -> 'java.lang.String'; '[Ljava.lang.String;' -> 'java.lang.String'; '[I' -> 'int'.
function arrayElemType(type) {
  if (type.endsWith('[]')) return type.slice(0, -2);
  if (type.charAt(0) !== '[') return null;
  let inner = type.slice(1);
  const prim = { I: 'int', J: 'long', S: 'short', B: 'byte', C: 'char', F: 'float', D: 'double', Z: 'boolean' };
  while (inner.charAt(0) === '[') inner = inner.slice(1);
  if (inner.charAt(0) === 'L' && inner.endsWith(';')) return inner.slice(1, -1);
  return prim[inner] || inner;
}

function isArrayType(type) {
  return arrayElemType(type) !== null;
}

function describe(value) {
  const s = JSON.stringify(value);
  return s === undefined ? String(value) : (s.length > 60 ? s.slice(0, 57) + '...' : s);
}

function box(n) {
  const J = javaApi();
  if (!Number.isInteger(n)) return J.use('java.lang.Double').valueOf(n);
  return (n >= -2147483648 && n <= 2147483647) ? J.use('java.lang.Integer').valueOf(n) : J.use('java.lang.Long').valueOf(n);
}

// JSON -> Java, driven by the parameter type.
function toJava(value, type) {
  if (value === null || value === undefined) return null;
  if (type === 'boolean') return value === true || value === 'true' || value === 1;
  if (type === 'char') return String(value).charAt(0);
  if (isPrimitive(type)) return Number(value);
  if (type === 'java.lang.String' || type === 'java.lang.CharSequence') return String(value);
  if (isArrayType(type)) {
    if (!Array.isArray(value)) throw new Error('cannot convert ' + describe(value) + ' to ' + type);
    const elem = arrayElemType(type);
    return javaApi().array(elem, value.map((v) => toJava(v, elem)));
  }
  if (isHandle(value)) return getHandle(value.__handle);
  if (type === 'java.lang.Object') {
    const t = typeof value;
    if (t === 'boolean' || t === 'string') return value;
    if (t === 'number') return box(value);
    throw new Error('cannot convert ' + describe(value) + ' to java.lang.Object; pass {__handle:n}');
  }
  throw new Error('cannot convert ' + describe(value) + ' to ' + type + '; pass {__handle:n} from newInstance/activities/service');
}

// How well an argument fits a parameter type; negative = never.
function fitScore(type, arg) {
  if (arg === null || arg === undefined) return 1;
  const t = typeof arg;
  if (type === 'boolean') return t === 'boolean' ? 3 : -1;
  if (isPrimitive(type)) return t === 'number' ? 3 : (type === 'char' && t === 'string' ? 2 : -1);
  if (type === 'java.lang.String' || type === 'java.lang.CharSequence') return t === 'string' ? 3 : -1;
  if (isArrayType(type)) return Array.isArray(arg) ? 3 : -1;
  if (isHandle(arg)) return 3;
  if (type === 'java.lang.Object') return 2;
  return -1;
}

// Overload selection by argument count, then by how well the JSON types fit.
function pickOverload(overloads, args) {
  let best = null;
  let bestScore = -1;
  for (const ov of overloads) {
    const types = ov.argumentTypes;
    if (types.length !== args.length) continue;
    let total = 0;
    let ok = true;
    for (let i = 0; i < types.length; i++) {
      const s = fitScore(types[i].className, args[i]);
      if (s < 0) { ok = false; break; }
      total += s;
    }
    if (ok && total > bestScore) { best = ov; bestScore = total; }
  }
  return best;
}

function overloadSignature(overloads) {
  return overloads.map((ov) => '(' + ov.argumentTypes.map((t) => t.className).join(', ') + ')').join(' ');
}

// ---- return conversion ----------------------------------------------------------

function strOrNull(v) {
  return v === null || v === undefined ? null : String(v);
}

// Primitives and strings as-is; Bundle/Map/List/Intent as plain JSON when cheap; else {cls, handle}.
function toJson(v, depth) {
  if (v === null || v === undefined) return null;
  const t = typeof v;
  if (t === 'number' || t === 'boolean' || t === 'string') return v;
  if (t !== 'object') return String(v);
  // frida hands 64-bit integers back as Int64/Uint64 objects, not numbers.
  if (typeof Int64 !== 'undefined' && v instanceof Int64) return wideToJson(v);
  if (typeof Uint64 !== 'undefined' && v instanceof Uint64) return wideToJson(v);
  const cls = v.$className || '';
  const opaque = () => ({ cls, handle: keep(v) });
  if (Array.isArray(v)) return (depth >= JSON_MAX_DEPTH || v.length > JSON_MAX_ITEMS) ? opaque() : v.map((e) => toJson(e, depth + 1));
  if (cls === 'java.lang.String' || cls === 'java.lang.CharSequence') return String(v);
  if (BOXED.test(cls)) return Number(String(v));
  if (cls === 'java.lang.Boolean') return String(v) === 'true';
  if (depth >= JSON_MAX_DEPTH) return opaque();
  if (typeof v.keySet === 'function' && typeof v.get === 'function') return mapToJson(v, cls, depth, opaque);
  if (typeof v.size === 'function' && typeof v.get === 'function') return listToJson(v, cls, depth, opaque);
  if (typeof v.getAction === 'function' && typeof v.getType === 'function') {
    const out = { action: strOrNull(v.getAction()), data: strOrNull(v.getData()), type: strOrNull(v.getType()) };
    try { out.package = strOrNull(v.getPackage()); } catch (_) { /* older platforms */ }
    return out;
  }
  return opaque();
}

// A 64-bit integer as a number while exact, else as its decimal string.
function wideToJson(v) {
  const n = Number(String(v));
  return Number.isSafeInteger(n) ? n : String(v);
}

function mapToJson(v, cls, depth, opaque) {
  let keys;
  try { keys = v.keySet(); } catch (_) { return opaque(); }
  const arr = keys === null ? [] : keys.toArray();
  if (arr.length > JSON_MAX_ITEMS) return opaque();
  const out = {};
  for (const k of arr) out[String(k)] = toJson(v.get(k), depth + 1);
  return out;
}

function listToJson(v, cls, depth, opaque) {
  let n;
  try { n = Number(v.size()); } catch (_) { return opaque(); }
  if (!(n >= 0) || n > JSON_MAX_ITEMS) return opaque();
  const out = [];
  for (let i = 0; i < n; i++) out.push(toJson(v.get(i), depth + 1));
  return out;
}

// ---- invocation -------------------------------------------------------------------

function callMethod(target, method, list) {
  const owner = target.$className || String(target);
  const holder = target[method];
  if (typeof holder !== 'function' || !holder.overloads) throw new Error('no method ' + method + ' on ' + owner);
  const ov = pickOverload(holder.overloads, list);
  if (!ov) throw new Error('no overload of ' + owner + '.' + method + ' takes ' + list.length + ' argument(s); have ' + overloadSignature(holder.overloads));
  const jargs = list.map((a, i) => toJava(a, ov.argumentTypes[i].className));
  let ret;
  try { ret = ov.call(target, ...jargs); } catch (e) { throw wrapError(e); }
  return toJson(ret, 0);
}

function selectCtor(cls, owner, list) {
  const ctor = cls.$new;
  const ov = ctor && ctor.overloads ? pickOverload(ctor.overloads, list) : null;
  if (!ov) {
    const have = ctor && ctor.overloads ? overloadSignature(ctor.overloads) : '';
    throw new Error('no constructor of ' + owner + ' takes ' + list.length + ' argument(s); have ' + have);
  }
  return ov;
}

function invoke(className, method, args, opts) {
  const o = opts || {};
  const list = Array.isArray(args) ? args : [];
  const body = () => {
    let target;
    if (o.instance !== undefined && o.instance !== null) {
      target = getHandle(o.instance);
    } else {
      const hit = findClass(className, o.loader);
      if (!hit) throw new Error('class not found: ' + className);
      target = hit.cls;
    }
    return callMethod(target, String(method), list);
  };
  return o.main === true ? onMain(body) : body();
}

function construct(className, args, opts) {
  const o = opts || {};
  const list = Array.isArray(args) ? args : [];
  const hit = findClass(className, o.loader);
  if (!hit) throw new Error('class not found: ' + className);
  const ov = selectCtor(hit.cls, hit.name, list);
  const jargs = list.map((a, i) => toJava(a, ov.argumentTypes[i].className));
  let obj;
  try { obj = ov.call(hit.cls, ...jargs); } catch (e) { throw wrapError(e); }
  return { handle: keep(obj), cls: obj.$className || hit.name };
}

// ---- activities --------------------------------------------------------------------

function describeActivity(a) {
  let resumed = false;
  try {
    resumed = a.mResumed ? a.mResumed.value === true : (!a.isFinishing() && !a.isDestroyed());
  } catch (_) { /* not resumed */ }
  const intent = a.getIntent();
  const info = intent ? { action: strOrNull(intent.getAction()), data: strOrNull(intent.getData()), type: strOrNull(intent.getType()) } : null;
  return { cls: a.$className, handle: keep(a), resumed, intent: info };
}

// Live Activity instances, resumed ones first.
function liveActivities() {
  const found = [];
  javaApi().choose('android.app.Activity', {
    onMatch(a) { try { found.push(describeActivity(a)); } catch (_) { /* skip */ } },
    onComplete() {},
  });
  return found.sort((x, y) => Number(y.resumed) - Number(x.resumed));
}

// The most recent resumed Activity (as an instance handle).
function currentActivity() {
  const list = liveActivities();
  if (!list.length) throw new Error('no live Activity');
  return list[0].handle;
}

// ---- sniff ----------------------------------------------------------------------------

function capture(cls, method, key, value) {
  const s = state.sniff;
  if (s.re === null || s.busy || !s.re.test(String(key))) return;
  const now = Date.now();
  s.lastT = now > s.lastT ? now : s.lastT + 1; // strictly increasing cursor for sniffed(since)
  const rec = { t: s.lastT, cls: String(cls), method, key: String(key), value: truncValue(value) };
  s.busy = true;
  try {
    s.buf.push(rec);
    if (s.buf.length > SNIFF_CAP) s.buf.splice(0, s.buf.length - SNIFF_CAP);
    if (typeof send === 'function') {
      send({ type: 'sniff', t: rec.t, cls: rec.cls, method: rec.method, key: rec.key, value: rec.value });
    }
  } finally {
    s.busy = false;
  }
}

function truncValue(v) {
  let s;
  try { s = String(v); } catch (_) { s = '<unprintable ' + ((v && v.$className) || typeof v) + '>'; }
  return s.length > SNIFF_VALUE_MAX ? s.slice(0, SNIFF_VALUE_MAX - 3) + '...' : s;
}

const BUNDLE_METHODS = ['get', 'getString', 'getStringArrayList', 'getInt', 'getIntArrayList', 'getLong', 'getBoolean', 'getFloat', 'getDouble', 'getShort', 'getByte', 'getChar', 'getCharSequence', 'getCharSequenceArrayList', 'getBundle', 'getParcelable', 'getParcelableArrayList', 'getSerializable', 'getIntegerArrayList', 'putAll', 'putBoolean', 'putBooleanArray', 'putBundle', 'putByte', 'putByteArray', 'putChar', 'putCharArray', 'putCharSequence', 'putCharSequenceArrayList', 'putDouble', 'putDoubleArray', 'putFloat', 'putFloatArray', 'putInt', 'putIntArray', 'putIntegerArrayList', 'putLong', 'putLongArray', 'putParcelable', 'putParcelableArrayList', 'putSerializable', 'putShort', 'putShortArray', 'putString', 'putStringArrayList', 'putStringArray'];
const INTENT_METHODS = ['getExtra', 'getBooleanArrayExtra', 'getBooleanExtra', 'getBundleExtra', 'getByteArrayExtra', 'getByteExtra', 'getCharArrayExtra', 'getCharExtra', 'getCharSequenceArrayExtra', 'getCharSequenceArrayListExtra', 'getCharSequenceExtra', 'getDoubleArrayExtra', 'getDoubleExtra', 'getFloatArrayExtra', 'getFloatExtra', 'getIntArrayExtra', 'getIntArrayListExtra', 'getIntExtra', 'getLongArrayExtra', 'getLongExtra', 'getParcelableArrayExtra', 'getParcelableArrayListExtra', 'getParcelableExtra', 'getSerializableExtra', 'getShortArrayExtra', 'getShortExtra', 'getStringArrayListExtra', 'getStringArrayExtra', 'getStringExtra'];
const JSON_METHODS = ['get', 'getBoolean', 'getDouble', 'getInt', 'getJSONArray', 'getJSONObject', 'getLong', 'getString', 'has', 'isNull', 'opt', 'optBoolean', 'optDouble', 'optInt', 'optJSONArray', 'optJSONObject', 'optLong', 'optString', 'put', 'putOpt'];

// Declared method names of the class and of its superclasses up to Object: on a
// device Bundle keeps getString/putString in BaseBundle. A class wrapper reaches
// those through its prototype chain, so the caller keeps hooking through K.
function methodNames(K, fallback) {
  const names = [];
  try {
    for (let c = K.class; c !== null && String(c.getName()) !== 'java.lang.Object'; c = c.getSuperclass()) {
      for (const m of c.getDeclaredMethods()) names.push(String(m.getName()));
    }
  } catch (_) { fallback.forEach((n) => names.push(n)); }
  const unique = names.filter((n, i) => names.indexOf(n) === i);
  return unique.length ? unique : fallback;
}

// Hooks every overload of the selected methods whose first parameter is the key (a String).
function hookClass(clsName, selector, fallback) {
  const K = javaApi().use(clsName);
  const hooked = [];
  for (const name of methodNames(K, fallback)) {
    if (!selector(name)) continue;
    const holder = K[name];
    if (typeof holder !== 'function' || !holder.overloads) continue;
    for (const ov of holder.overloads) {
      if (ov.argumentTypes.length < 1 || ov.argumentTypes[0].className !== 'java.lang.String') continue;
      const isGet = /^(get|opt)/.test(name);
      ov.implementation = function () {
        const ret = ov.call(this, ...arguments);
        capture(this.$className, name, arguments[0], isGet ? ret : arguments[1]);
        return ret;
      };
      state.sniff.hooks.push(ov);
      hooked.push(clsName + '.' + name);
    }
  }
  return hooked;
}

function sniffOffNow() {
  for (const ov of state.sniff.hooks) {
    try { ov.implementation = null; } catch (_) { /* class got unloaded */ }
  }
  state.sniff.hooks = [];
  state.sniff.re = null;
}

// Upper bound of a record's JSON size: the UTF-8 length of its text, doubled for escapes.
function sniffCost(rec) {
  return 64 + 2 * (utf8Length(rec.cls) + utf8Length(rec.method) + utf8Length(rec.key) + utf8Length(rec.value));
}

function utf8Length(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    n += c < 0x80 ? 1 : (c < 0x800 ? 2 : 4);
  }
  return n;
}

// ---- exports -----------------------------------------------------------------------------

const RPC = typeof globalThis.rpc !== 'undefined' ? globalThis.rpc : (globalThis.rpc = {});

RPC.exports = {
  ping() {
    return guard(() => {
      const J = javaApi();
      let pkg = '';
      let arch = '';
      try { pkg = String(J.use('android.app.ActivityThread').currentApplication().getPackageName()); } catch (_) { /* not an app process */ }
      try {
        const abis = J.use('android.os.Build').SUPPORTED_ABIS.value;
        if (abis && abis.length) arch = String(abis[0]);
      } catch (_) { /* keep '' */ }
      const version = J.use('android.os.Build$VERSION');
      return {
        frida: typeof Frida === 'undefined' ? '' : Frida.version,
        release: String(version.RELEASE.value),
        sdk: Number(version.SDK_INT.value),
        arch,
        pkg,
      };
    });
  },

  activities() {
    return guard(() => onMain(() => liveActivities()));
  },

  classLoaders(limit) {
    return guard(() => {
      const max = Number(limit) || 0;
      const found = [];
      javaApi().enumerateClassLoaders({
        onMatch(l) {
          if (max > 0 && found.length >= max) return 'stop';
          found.push(l);
        },
        onComplete() {},
      });
      state.loaders = found;
      return found.map((l, i) => ({ index: i, cls: loaderClass(l), loader: 'loader:' + i }));
    });
  },

  findLoader(className) {
    return guard(() => {
      const names = jadxCandidates(String(className));
      const found = [];
      javaApi().enumerateClassLoaders({ onMatch(l) { found.push(l); }, onComplete() {} });
      state.loaders = found;
      for (let i = 0; i < found.length; i++) {
        for (const name of names) {
          try { factoryFor(found[i]).use(name); return { found: true, index: i, loader: 'loader:' + i }; } catch (_) { /* next */ }
        }
      }
      return { found: false, index: -1 };
    });
  },

  loadDex(apkPath, optDir) {
    return guard(() => {
      const J = javaApi();
      const loader = J.use('dalvik.system.DexClassLoader').$new(String(apkPath), optDir ? String(optDir) : null, null, appLoader(J));
      state.sdkLoaders.push(loader);
      return { index: state.sdkLoaders.length - 1, cls: loaderClass(loader), loader: 'sdk:' + (state.sdkLoaders.length - 1) };
    });
  },

  resolve(className, loader) {
    return guard(() => {
      const hit = findClass(className, loader);
      return hit ? { found: true, name: hit.name, loader: hit.label } : { found: false, name: String(className), loader: null };
    });
  },

  call(className, method, args, opts) {
    return guard(() => invoke(className, method, args, opts));
  },

  newInstance(className, args, opts) {
    return guard(() => construct(className, args, opts));
  },

  service(name) {
    return guard(() => onMain(() => {
      const a = getHandle(currentActivity());
      const nm = String(name);
      const svc = nm.indexOf('.') !== -1 ? a.getSystemService(javaApi().use(nm).class) : a.getSystemService(nm);
      if (svc === null || svc === undefined) throw new Error('service not available: ' + nm);
      return { handle: keep(svc), cls: svc.$className };
    }));
  },

  sniff(pattern) {
    return guard(() => {
      sniffOffNow();
      const re = new RegExp(pattern || SNIFF_DEFAULT, 'i');
      state.sniff.re = re;
      const hooked = []
        .concat(hookClass('android.os.Bundle', (n) => /^(get|put)/.test(n), BUNDLE_METHODS))
        .concat(hookClass('android.content.Intent', (n) => /^get/.test(n) && n.indexOf('Extra') !== -1, INTENT_METHODS))
        .concat(hookClass('org.json.JSONObject', (n) => n === 'put' || n === 'putOpt' || /^(get|opt)/.test(n), JSON_METHODS));
      return { hooked, pattern: re.source };
    });
  },

  sniffOff() {
    return guard(() => {
      sniffOffNow();
      return { hooked: [] };
    });
  },

  // Captures newer than `since`, oldest first. One answer stays under the tool's
  // output limit: keep calling with the last record's t until an empty page comes back.
  sniffed(since) {
    const from = Number(since) || 0;
    const page = [];
    let cost = 0;
    for (const rec of state.sniff.buf) {
      if (rec.t <= from) continue;
      if (page.length > 0 && cost + sniffCost(rec) > SNIFF_PAGE_MAX) break;
      page.push(rec);
      cost += sniffCost(rec);
    }
    return page;
  },
};
