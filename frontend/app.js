'use strict';

// ---------- tiny DOM helper (never uses innerHTML, so snippet text is always inert) ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (s) => document.querySelector(s);
const clear = (el) => { el.replaceChildren(); return el; };

const TYPES = ['init', 'recv', 'hash', 'hit', 'miss', 'pass', 'fetch', 'error', 'deliver', 'log', 'none'];
const COLORS = ['', 'red', 'orange', 'green', 'blue', 'purple'];
const ENVS = {
  production: { label: 'Production', short: 'PROD', badge: 'err' },
  staging: { label: 'Staging', short: 'STAGE', badge: 'warn' },
  development: { label: 'Development', short: 'DEV', badge: 'info' },
};
const envBadge = (a) => a && ENVS[a.env] && h('span', { class: 'badge env ' + ENVS[a.env].badge, title: ENVS[a.env].label + ' environment' }, ENVS[a.env].short);
const acctLabel = (a) => a.name + (ENVS[a.env] ? ' · ' + ENVS[a.env].label : '') + (a.read_only ? ' (read-only)' : '');
// Accounts grouped by client, in the order the backend sorted them; "Ungrouped" last.
function acctGroups(list) {
  const groups = new Map();
  for (const a of list) {
    const k = (a.client || '').toLowerCase();
    if (!groups.has(k)) groups.set(k, { client: a.client || '', accounts: [] });
    groups.get(k).accounts.push(a);
  }
  const out = [...groups.values()];
  const loose = out.findIndex((g) => !g.client);
  if (loose >= 0) out.push(...out.splice(loose, 1));
  return out;
}
// Fills a <select> with accounts, as optgroups per client when any account has one.
function fillAccountOptions(sel, list, selected) {
  const groups = acctGroups(list);
  const opt = (a) => h('option', { value: a.id, selected: a.id === selected }, acctLabel(a));
  if (groups.length === 1 && !groups[0].client) { sel.append(...list.map(opt)); return; }
  for (const g of groups) sel.append(h('optgroup', { label: g.client || 'Ungrouped' }, g.accounts.map(opt)));
}
const NEW = '\u0000new';
const isDyn = (s) => String(s.dynamic) === '1' || s.dynamic === true;

// Desktop (Wails) exposes Go methods on window.go.main.App; the web build uses fetch.
const desktop = () => window.go && window.go.main && window.go.main.App;

const S = {
  accounts: [], vault: '', vaultWarning: '', canManage: true,
  aid: null, services: [], sid: null, versions: [], v: null, snippets: [], sel: null,
  readOnly: false, dirty: false, tab: 'editor', view: 'snippets',
  acls: [], acl: null, // ACLs of the selected version; acl = selected ACL name
  aclCache: {},     // version number -> ACL list (locked versions only)
  dicts: [], dict: null, dictCache: {}, // the same for edge dictionaries
  cache: {},        // version number -> snippet list (locked versions only)
  dyn: {},          // dynamic snippet id -> live content
  changesBase: null, changesMode: 'snippets',
  changesWhere: 'service', // 'service': another version of this service; 'other': a version of another account/service (port.js)
  cmp: null,
  editor: null,     // current editor controller
};

const store = {
  get(k) { try { return localStorage.getItem('fsui:' + k); } catch { return null; } },
  set(k, v) { try { v == null ? localStorage.removeItem('fsui:' + k) : localStorage.setItem('fsui:' + k, v); } catch { /* ignore */ } },
};

// ---------- Theme ----------
// 'system' follows the OS (prefers-color-scheme); 'light' / 'dark' force it via data-theme on <html>.
const THEMES = ['system', 'light', 'dark'];
function applyTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
  const b = document.getElementById('theme');
  if (b) b.textContent = 'Theme: ' + (THEMES.includes(t) ? t : 'system');
}
function initTheme() {
  let t = store.get('theme');
  applyTheme(t);
  document.getElementById('theme').addEventListener('click', () => {
    t = THEMES[(THEMES.indexOf(t) + 1) % THEMES.length];
    store.set('theme', t === 'system' ? null : t);
    applyTheme(t);
  });
}
// Apply the saved theme at once to avoid a flash of the wrong one.
applyTheme(store.get('theme'));

// ---------- API ----------
async function api(method, path, body) {
  const payload = body === undefined ? '' : JSON.stringify(body);
  let status, text;
  if (desktop()) {
    const r = await desktop().Call(method, '/api' + path, payload);
    status = r.status; text = r.body;
  } else {
    const opts = { method, headers: { 'X-Requested-By': 'fastman' } };
    if (payload) { opts.headers['Content-Type'] = 'application/json'; opts.body = payload; }
    const res = await fetch('/api' + path, opts);
    status = res.status; text = await res.text();
  }
  let data = text;
  try { data = JSON.parse(text); } catch { /* not JSON */ }
  if (status < 200 || status >= 300) {
    const msg = (data && typeof data === 'object')
      ? [data.msg, data.detail].filter(Boolean).join(': ')
      : String(text).slice(0, 300);
    throw new Error(msg || `HTTP ${status}`);
  }
  return data;
}
const acctPath = () => '/accounts/' + encodeURIComponent(S.aid);
const svc = () => acctPath() + '/services/' + encodeURIComponent(S.sid);
const ver = (n) => svc() + '/versions/' + n;
const snipPath = (n, name) => ver(n) + '/snippets/' + encodeURIComponent(name);

// ---------- feedback ----------
function toast(msg, kind = 'ok') {
  const t = h('div', { class: 'toast ' + kind, role: kind === 'err' ? 'alert' : 'status', onclick: () => t.remove() }, msg);
  $('#toasts').append(t);
  while ($('#toasts').children.length > 4) $('#toasts').firstElementChild.remove();
  setTimeout(() => t.remove(), kind === 'err' ? 10000 : 4000);
}
async function guarded(fn, btn) {
  if (btn) btn.disabled = true;
  try { return await fn(); }
  catch (e) { toast(e.message, 'err'); console.error(e); }
  finally { if (btn) btn.disabled = false; }
}

function modal(title, body, buttons) {
  const d = $('#modal');
  const close = () => d.close();
  const head = h('div', { class: 'm-head' }, title);
  const bodyEl = h('div', { class: 'm-body' }, body);
  const foot = h('div', { class: 'm-foot' });
  const setButtons = (btns) => clear(foot).append(...btns.map((b) => {
    const el = h('button', { class: b.class || '', disabled: !!b.disabled }, b.label);
    el.addEventListener('click', () => (b.onclick ? b.onclick(el, close) : close()));
    return el;
  }));
  setButtons(buttons);
  clear(d).append(h('div', { class: 'm-wrap' }, head, bodyEl, foot));
  if (!d.open) d.showModal();
  return { foot, head, body: bodyEl, setButtons };
}

// In-page replacements for confirm()/prompt(), which some desktop webviews do not support.
function ask(message, { title = 'Please confirm', ok = 'OK', cancel = 'Cancel', danger = false, input = null } = {}) {
  return new Promise((resolve) => {
    const d = $('#ask');
    let field = null;
    if (input) field = h('input', { type: 'text', value: input.value || '', spellcheck: false, 'aria-label': input.label || title });
    const done = (v) => { d.onclose = null; d.close(); resolve(v); };
    const okBtn = h('button', { class: danger ? 'danger solid' : 'primary', onclick: () => done(field ? field.value : true) }, ok);
    clear(d).append(h('div', { class: 'm-wrap' },
      h('div', { class: 'm-head' }, title),
      h('div', { class: 'm-body' }, h('div', { style: 'white-space:pre-wrap' }, message), field),
      h('div', { class: 'm-foot' }, h('button', { onclick: () => done(field ? null : false) }, cancel), okBtn)));
    d.onclose = () => resolve(field ? null : false); // Esc
    if (field) field.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); okBtn.click(); } });
    d.showModal();
    (field || okBtn).focus();
  });
}

function setDirty(v) {
  if (S.dirty === v) return;
  S.dirty = v;
  try { desktop() && desktop().SetDirty(v); } catch { /* ignore */ }
}
async function confirmDiscard() {
  if (!S.dirty) return true;
  if (!(await ask('You have unsaved changes in the editor. Discard them?', { title: 'Unsaved changes', ok: 'Discard', danger: true }))) return false;
  S.aclDraft = null;
  S.dictDraft = null;
  setDirty(false);
  return true;
}
window.addEventListener('beforeunload', (e) => { if (S.dirty && !desktop()) { e.preventDefault(); e.returnValue = ''; } });

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return; } catch { /* fall through */ }
  if (window.runtime && window.runtime.ClipboardSetText && await window.runtime.ClipboardSetText(text)) return;
  throw new Error('Clipboard is not available');
}
async function saveText(name, text) {
  if (desktop()) {
    const path = await desktop().SaveTextFile(name, text);
    if (path) toast('Saved to ' + path);
    return;
  }
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ---------- helpers ----------
const acct = () => S.accounts.find((a) => a.id === S.aid);
const svcName = () => ((S.services.find((s) => s.id === S.sid) || {}).name || S.sid);
const cur = () => S.versions.find((v) => v.number === S.v);
const active = () => S.versions.find((v) => v.active);
const editable = () => !S.readOnly && cur() && !cur().locked;
const drafts = () => {
  const a = active();
  return S.versions.filter((v) => !v.locked && (!a || v.number > a.number));
};
function fmtDate(s) {
  if (!s) return '';
  const d = new Date(s);
  return isNaN(d) ? s : d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
// The selection as one value: a snippet name, or "acl:<name>" for an ACL.
const selToken = () => (S.acl ? 'acl:' + S.acl : S.dict ? 'dict:' + S.dict : S.sel);
function setHash() {
  const parts = [S.aid, S.sid, S.v, S.sel === NEW ? null : selToken()].filter((x) => x != null);
  history.replaceState(null, '', '#/' + parts.map((p) => encodeURIComponent(p)).join('/'));
  if (S.aid) store.set('account', S.aid);
  if (S.aid && S.sid) store.set('service:' + S.aid, S.sid);
  const a = acct();
  const title = ['Fastly Manager', a && a.name, S.sid && svcName()].filter(Boolean).join(' — ');
  document.title = title;
  try { window.runtime && window.runtime.WindowSetTitle && window.runtime.WindowSetTitle(title); } catch { /* ignore */ }
  document.body.dataset.color = (a && a.color) || '';
}
function readHash() {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map((p) => { try { return decodeURIComponent(p); } catch { return ''; } });
  return { aid: parts[0] || null, sid: parts[1] || null, v: parts[2] ? Number(parts[2]) : null, sel: parts[3] || null };
}
async function dictsOf(n) {
  const v = S.versions.find((x) => x.number === n);
  if (v && v.locked && S.dictCache[n]) return S.dictCache[n];
  const list = await api('GET', ver(n) + '/dictionaries');
  if (v && v.locked) S.dictCache[n] = list;
  return list;
}
async function aclsOf(n) {
  const v = S.versions.find((x) => x.number === n);
  if (v && v.locked && S.aclCache[n]) return S.aclCache[n];
  const list = await api('GET', ver(n) + '/acls');
  if (v && v.locked) S.aclCache[n] = list;
  return list;
}
async function snippetsOf(n) {
  const v = S.versions.find((x) => x.number === n);
  if (v && v.locked && S.cache[n]) return S.cache[n];
  const list = await api('GET', ver(n) + '/snippets');
  if (v && v.locked) S.cache[n] = list;
  return list;
}
function sortSnippets(list) {
  return [...list].sort((a, b) =>
    TYPES.indexOf(a.type) - TYPES.indexOf(b.type) ||
    Number(a.priority) - Number(b.priority) ||
    a.name.localeCompare(b.name));
}
async function dynContent(s, force) {
  if (!force && s.id in S.dyn) return S.dyn[s.id];
  const d = await api('GET', svc() + '/dynamic-snippets/' + encodeURIComponent(s.id));
  S.dyn[s.id] = d.content ?? '';
  return S.dyn[s.id];
}

// ---------- line diff ----------
function diffOps(aText, bText) {
  const A = aText === '' ? [] : aText.split('\n');
  const B = bText === '' ? [] : bText.split('\n');
  let s = 0;
  while (s < A.length && s < B.length && A[s] === B[s]) s++;
  let ea = A.length, eb = B.length;
  while (ea > s && eb > s && A[ea - 1] === B[eb - 1]) { ea--; eb--; }
  const a = A.slice(s, ea), b = B.slice(s, eb), n = a.length, m = b.length;
  const mid = [];
  if (n * m > 4e6) {
    a.forEach((l) => mid.push(['-', l])); b.forEach((l) => mid.push(['+', l]));
  } else {
    const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--)
      for (let j = m - 1; j >= 0; j--)
        dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) { mid.push([' ', a[i]]); i++; j++; }
      else if (dp[i + 1][j] >= dp[i][j + 1]) mid.push(['-', a[i++]]);
      else mid.push(['+', b[j++]]);
    }
    while (i < n) mid.push(['-', a[i++]]);
    while (j < m) mid.push(['+', b[j++]]);
  }
  const ops = [...A.slice(0, s).map((l) => [' ', l]), ...mid, ...A.slice(ea).map((l) => [' ', l])];
  let ai = 1, bi = 1;
  return ops.map(([t, l]) => {
    const o = { t, l, a: t !== '+' ? ai : null, b: t !== '-' ? bi : null };
    if (t !== '+') ai++;
    if (t !== '-') bi++;
    return o;
  });
}

// ---------- word diff inside changed lines ----------
// Words, runs of spaces, and single punctuation characters, so a regex
// change like `^/(foo|bar)/` -> `^/(foo|baz)/` marks just `bar`/`baz`.
const WD_TOKEN = /[A-Za-z0-9_]+|\s+|[^A-Za-z0-9_\s]/g;

// Token LCS of two lines. Returns segments [[text, changed], ...] for each
// side, or null when the lines share too little to be worth highlighting.
function wordDiff(aLine, bLine) {
  const a = aLine.match(WD_TOKEN) || [], b = bLine.match(WD_TOKEN) || [];
  const n = a.length, m = b.length;
  if (!n || !m || n * m > 250000) return null;
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--)
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const ops = []; // [kind, token]: '=' both sides, '-' a only, '+' b only
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { ops.push(['=', a[i]]); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) ops.push(['-', a[i++]]);
    else ops.push(['+', b[j++]]);
  }
  while (i < n) ops.push(['-', a[i++]]);
  while (j < m) ops.push(['+', b[j++]]);
  // Similarity on non-blank characters: below 40% the lines are unrelated.
  const len = (t) => t.replace(/\s+/g, '').length;
  const denom = len(aLine) + len(bLine);
  const same = ops.reduce((acc, [k, t]) => acc + (k === '=' ? 2 * len(t) : 0), 0);
  if (!denom || same / denom < 0.4) return null;
  // Absorb tiny equal runs (1-2 chars) sandwiched between changes, so the
  // highlight reads as one block instead of confetti.
  const out = [];
  for (let x = 0; x < ops.length;) {
    if (ops[x][0] !== '=') { out.push(ops[x++]); continue; }
    let y = x;
    while (y < ops.length && ops[y][0] === '=') y++;
    const run = ops.slice(x, y), chars = run.reduce((c, [, t]) => c + t.length, 0);
    if (out.length && y < ops.length && chars <= 2) {
      run.forEach(([, t]) => out.push(['-', t]));
      run.forEach(([, t]) => out.push(['+', t]));
    } else out.push(...run);
    x = y;
  }
  const side = (skip) => {
    const segs = [];
    for (const [k, t] of out) {
      if (k === skip) continue;
      const ch = k !== '=';
      if (segs.length && segs[segs.length - 1][1] === ch) segs[segs.length - 1][0] += t;
      else segs.push([t, ch]);
    }
    return segs;
  };
  return { a: side('+'), b: side('-') };
}

// Pair the removed and added lines of each change block (a run of '-'
// followed by a run of '+') by position and attach word segments.
function addWordDiffs(ops) {
  for (let i = 0; i < ops.length;) {
    if (ops[i].t !== '-') { i++; continue; }
    let d = i; while (d < ops.length && ops[d].t === '-') d++;
    let e = d; while (e < ops.length && ops[e].t === '+') e++;
    const pairs = Math.min(d - i, e - d);
    for (let k = 0; k < pairs; k++) {
      const w = wordDiff(ops[i + k].l, ops[d + k].l);
      if (w) { ops[i + k].w = w.a; ops[d + k].w = w.b; }
    }
    i = e;
  }
  return ops;
}

function diffText(o) {
  if (!o.w) return o.l || ' ';
  return o.w.map(([t, ch]) => ch ? h('span', { class: 'w' }, t) : t);
}

function diffView(aText, bText, ctx = 3) {
  const ops = addWordDiffs(diffOps(aText ?? '', bText ?? ''));
  const box = h('div', { class: 'diff' });
  if (!ops.some((o) => o.t !== ' ')) {
    box.append(h('div', { class: 'none' }, 'No differences.'));
    return box;
  }
  const keep = new Array(ops.length).fill(false);
  ops.forEach((o, i) => {
    if (o.t === ' ') return;
    for (let k = Math.max(0, i - ctx); k <= Math.min(ops.length - 1, i + ctx); k++) keep[k] = true;
  });
  let prevKept = true;
  ops.forEach((o, i) => {
    if (!keep[i]) { prevKept = false; return; }
    if (!prevKept || i === 0) box.append(h('div', { class: 'hunk' }, `@@ line ${o.a ?? o.b ?? 1} @@`));
    prevKept = true;
    box.append(h('div', { class: 'ln ' + (o.t === '+' ? 'add' : o.t === '-' ? 'del' : 'ctx') },
      h('span', { class: 'n' }, o.a ?? ''), h('span', { class: 'n' }, o.b ?? ''),
      h('span', { class: 'm' }, o.t), h('span', {}, diffText(o))));
  });
  return box;
}

// compareSnippets lists added, removed and modified snippets. With dyn, the
// content of dynamic snippets is compared too (callers load it first).
function compareSnippets(base, target, dyn = false) {
  const bm = new Map(base.map((s) => [s.name, s]));
  const tm = new Map(target.map((s) => [s.name, s]));
  const changes = [];
  let unchanged = 0;
  for (const t of sortSnippets(target)) {
    const b = bm.get(t.name);
    if (!b) { changes.push({ kind: 'added', name: t.name, b: null, t }); continue; }
    const meta = [];
    if (b.type !== t.type) meta.push(`type ${b.type} → ${t.type}`);
    if (String(b.priority) !== String(t.priority)) meta.push(`priority ${b.priority} → ${t.priority}`);
    if (isDyn(b) !== isDyn(t)) meta.push(isDyn(t) ? 'now dynamic' : 'no longer dynamic');
    const contentChanged = (dyn || !isDyn(t)) && (b.content ?? '') !== (t.content ?? '');
    if (meta.length || contentChanged) changes.push({ kind: 'modified', name: t.name, b, t, meta, contentChanged });
    else unchanged++;
  }
  for (const b of sortSnippets(base)) if (!tm.has(b.name)) changes.push({ kind: 'removed', name: b.name, b, t: null });
  return { changes, unchanged, dyn };
}

function changesView(cmp, baseLabel, targetLabel) {
  const counts = { added: 0, removed: 0, modified: 0 };
  cmp.changes.forEach((c) => counts[c.kind]++);
  const wrap = h('div', { class: 'change-list', style: 'display:flex;flex-direction:column;gap:14px' });
  wrap.append(h('div', { class: 'summary' },
    h('span', {}, `${targetLabel} compared with ${baseLabel}:`),
    h('span', { class: 'badge ok' }, `${counts.added} added`),
    h('span', { class: 'badge info' }, `${counts.modified} modified`),
    h('span', { class: 'badge err' }, `${counts.removed} removed`),
    h('span', { class: 'badge' }, `${cmp.unchanged} unchanged`)));
  if (!cmp.changes.length) {
    wrap.append(h('p', { class: 'sub' }, 'No snippet differences. (Other config such as backends or headers is only visible in the Generated VCL comparison.)'));
  }
  for (const c of cmp.changes) {
    const s = c.t || c.b;
    const badge = { added: 'ok', modified: 'info', removed: 'err' }[c.kind];
    const block = h('div', { class: 'change' },
      h('div', { class: 'change-head' },
        h('span', { class: 'badge ' + badge }, c.kind),
        h('span', { class: 'name' }, c.name),
        h('span', { class: 'badge' }, s.type), h('span', { class: 'meta' }, 'priority ' + s.priority),
        isDyn(s) && h('span', { class: 'badge warn' }, 'dynamic'),
        c.meta && c.meta.length > 0 && h('span', { class: 'meta' }, '· ' + c.meta.join(', '))));
    if (isDyn(s) && !cmp.dyn) block.append(h('div', { class: 'sub' }, 'Dynamic snippet: its content is live and shared across versions, so it is not diffed here.'));
    else if (c.kind !== 'modified' || c.contentChanged) {
      block.append(diffView(c.b ? c.b.content ?? '' : '', c.t ? c.t.content ?? '' : ''));
    }
    wrap.append(block);
  }
  return wrap;
}

// ---------- code editor (textarea + line-number gutter) ----------
function codeEditor(value, { readOnly, onInput, onSave }) {
  const gutter = h('div', { class: 'gutter', 'aria-hidden': 'true' });
  const ta = h('textarea', { class: 'code', spellcheck: false, autocapitalize: 'off', autocomplete: 'off', wrap: 'off', 'aria-label': 'VCL content' });
  ta.value = value;
  ta.readOnly = !!readOnly;
  let lines = -1;
  const sync = () => {
    const n = ta.value.split('\n').length;
    if (n !== lines) { lines = n; gutter.textContent = Array.from({ length: n }, (_, i) => i + 1).join('\n'); }
    gutter.scrollTop = ta.scrollTop;
  };
  const insert = (text) => {
    if (!document.execCommand('insertText', false, text)) {
      ta.setRangeText(text, ta.selectionStart, ta.selectionEnd, 'end');
      ta.dispatchEvent(new Event('input'));
    }
  };
  ta.addEventListener('scroll', () => { gutter.scrollTop = ta.scrollTop; });
  ta.addEventListener('input', () => { sync(); onInput && onInput(); });
  ta.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); e.stopPropagation(); onSave && onSave(); return; }
    if (ta.readOnly) return;
    if (e.key === 'Tab' && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) { e.preventDefault(); insert('  '); }
    else if (e.key === 'Enter' && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
      const start = ta.value.lastIndexOf('\n', ta.selectionStart - 1) + 1;
      const indent = (ta.value.slice(start, ta.selectionStart).match(/^[ \t]*/) || [''])[0];
      e.preventDefault();
      insert('\n' + indent);
    }
  });
  sync();
  return { el: h('div', { class: 'editor' }, gutter, ta), ta };
}

function codeViewer(text) {
  const n = text.split('\n').length;
  return h('div', { class: 'viewer' },
    h('pre', { class: 'gutter', 'aria-hidden': 'true' }, Array.from({ length: n }, (_, i) => i + 1).join('\n')),
    h('pre', {}, text));
}

// ---------- rendering: top bar ----------
function renderAccountSelect() {
  const sel = clear($('#account'));
  if (!S.accounts.length) sel.append(h('option', { value: '' }, '— no accounts —'));
  fillAccountOptions(sel, S.accounts, S.aid);
  sel.disabled = !S.accounts.length;
  const a = acct();
  const badge = clear($('#env-badge'));
  badge.hidden = !(a && (ENVS[a.env] || a.client));
  if (a) badge.append(a.client ? h('span', { class: 'sub' }, a.client) : null, envBadge(a));
}

// ---------- rendering: versions ----------
function renderVersions() {
  const ul = clear($('#versions'));
  if (!S.versions.length) { ul.append(h('li', { class: 'empty' }, S.sid ? 'No versions.' : S.aid ? 'Pick a service.' : 'Add an account to start.')); return; }
  for (const v of S.versions) {
    ul.append(h('li', {
      class: 'item' + (v.number === S.v ? ' sel' : ''), tabIndex: 0,
      onclick: () => guarded(() => selectVersion(v.number)),
      onkeydown: (e) => { if (e.key === 'Enter') guarded(() => selectVersion(v.number)); },
    },
    h('div', { class: 'row' },
      h('span', { class: 'vnum grow' }, 'v' + v.number),
      v.active && h('span', { class: 'badge ok' }, 'ACTIVE'),
      v.staging && h('span', { class: 'badge warn' }, 'staging'),
      !v.locked ? h('span', { class: 'badge info' }, 'draft') : !v.active && h('span', { class: 'badge' }, 'locked')),
    h('div', { class: 'sub', title: v.comment || '' }, v.comment || '—'),
    h('div', { class: 'sub' }, fmtDate(v.updated_at))));
  }
}

// ---------- rendering: version actions + snippet list ----------
function renderVersionActions() {
  const box = clear($('#version-actions'));
  const v = cur();
  if (!v) return;
  const ro = S.readOnly;
  box.append(...[
    !ro && h('button', { class: 'small', title: 'Create a new editable draft copied from this version', onclick: (e) => cloneVersion(v.number, e.currentTarget) }, 'Clone'),
    h('button', { class: 'small', onclick: (e) => validateVersion(v.number, e.currentTarget) }, 'Validate'),
    !ro && !v.active && h('button', { class: 'small primary', onclick: () => openActivate(v.number) }, 'Activate…'),
    !ro && h('button', { class: 'small ghost', onclick: (e) => editComment(v, e.currentTarget) }, 'Comment'),
    S.accounts.length && h('button', { class: 'small ghost', title: 'Copy snippets, ACLs and dictionaries to or from another environment (e.g. staging to production)', onclick: () => guarded(() => openPort(null)) }, 'Port…'),
  ].filter(Boolean));
  if (v.locked && !ro) {
    const d = drafts().filter((x) => x.number !== v.number);
    box.append(h('div', { class: 'hint' },
      `v${v.number} is locked. Clone it to change snippets.`,
      d.length ? [' Draft ', h('button', { class: 'link', onclick: () => guarded(() => selectVersion(d[0].number)) }, 'v' + d[0].number), ' already exists.'] : null));
  }
  if (ro) box.append(h('div', { class: 'hint' }, 'Read-only account: changes are disabled.'));
}

// ---------- snippet pane: collapsible groups + fuzzy search ----------
const collapsed = new Set((() => { try { return JSON.parse(store.get('collapsed') || '[]'); } catch { return []; } })());
function toggleGroup(id) {
  if (collapsed.has(id)) collapsed.delete(id); else collapsed.add(id);
  store.set('collapsed', JSON.stringify([...collapsed]));
  renderSnippets();
}

// Fuzzy match of q against text: a plain substring scores highest, otherwise
// every character of q must appear in order. Returns { score, at } (matched
// positions) or null.
function fuzzy(q, text) {
  const t = text.toLowerCase();
  q = q.toLowerCase();
  const i = t.indexOf(q);
  if (i >= 0) return { score: 1000 - i - t.length / 100, at: Array.from({ length: q.length }, (_, k) => i + k) };
  const at = [];
  let score = 0, from = 0;
  for (const ch of q) {
    if (ch === ' ') continue;
    const j = t.indexOf(ch, from);
    if (j < 0) return null;
    score += 1 + (at.length && j === at[at.length - 1] + 1 ? 4 : 0) + (j === 0 || /[\s_\-.:]/.test(t[j - 1]) ? 3 : 0);
    at.push(j);
    from = j + 1;
  }
  return { score, at };
}
function highlight(text, at) {
  if (!at || !at.length) return text;
  const set = new Set(at), out = [];
  let run = '', marked = false;
  const flush = () => { if (run) out.push(marked ? h('mark', {}, run) : run); run = ''; };
  [...text].forEach((ch, i) => { const m = set.has(i); if (m !== marked) { flush(); marked = m; } run += ch; });
  flush();
  return out;
}

// One entry per snippet, ACL and dictionary of the selected version.
function paneGroups() {
  const groups = [];
  for (const s of sortSnippets(S.snippets)) {
    const id = 'type:' + s.type;
    let g = groups[groups.length - 1];
    if (!g || g.id !== id) groups.push(g = { id, label: s.type === 'none' ? 'none (manual include)' : 'vcl_' + s.type, items: [] });
    g.items.push({
      name: s.name, sel: s.name === S.sel && !S.acl && !S.dict, open: () => selectSnippet(s.name), content: snippetText(s),
      badges: [isDyn(s) && h('span', { class: 'badge warn', title: 'Dynamic: content can be changed without a new version' }, 'dynamic')],
      sub: 'priority ' + s.priority,
    });
  }
  groups.push({
    id: 'acls', label: 'ACLs (IP lists)', error: S.aclError && 'Could not list ACLs: ' + S.aclError, empty: 'No ACLs in this version.',
    action: editable() && h('button', { class: 'link', title: 'Add an ACL to this draft version', onclick: (e) => { e.stopPropagation(); newACL(e.currentTarget); } }, '+ New ACL'),
    items: [...S.acls].sort((x, y) => x.name.localeCompare(y.name)).map((a) => ({
      name: a.name, sel: a.name === S.acl, open: () => selectACL(a.name), sub: 'IP / CIDR list',
      badges: [h('span', { class: 'badge warn', title: 'Entries change live traffic without a new version' }, 'live entries')],
    })),
  });
  groups.push({
    id: 'dicts', label: 'Dictionaries', error: S.dictError && 'Could not list dictionaries: ' + S.dictError, empty: 'No dictionaries in this version.',
    action: editable() && h('button', { class: 'link', title: 'Add an edge dictionary to this draft version', onclick: (e) => { e.stopPropagation(); newDict(e.currentTarget); } }, '+ New dictionary'),
    items: [...S.dicts].sort((x, y) => x.name.localeCompare(y.name)).map((d) => ({
      name: d.name, sel: d.name === S.dict, open: () => selectDict(d.name), sub: isEdgeSecurity(d) ? 'Next-Gen WAF edge settings' : 'key / value table',
      badges: [isWriteOnly(d) && h('span', { class: 'badge', title: 'Values cannot be read back' }, 'write-only'),
        h('span', { class: 'badge warn', title: 'Items change live traffic without a new version' }, 'live items')],
    })),
  });
  return groups;
}

function renderSnippets() {
  $('#snippets-title').textContent = S.v ? `Snippets · v${S.v}` : 'Snippets';
  $('#new-snippet').hidden = S.readOnly || !S.v;
  $('#new-snippet').disabled = !editable();
  $('#new-snippet').title = editable() ? 'Add a snippet to this draft version' : 'This version is locked: clone it first';
  $('#snippet-search-box').hidden = !S.v;
  const ul = clear($('#snippets'));
  if (!S.v) return;
  const q = ($('#snippet-search').value || '').trim();
  let groups = paneGroups();
  if (q) {
    // Names match fuzzily; snippet content matches as plain text.
    groups = groups.map((g) => ({ ...g, items: g.items.map((it) => {
      const m = fuzzy(q, it.name);
      if (m) return { ...it, score: m.score + 100, at: m.at };
      if (it.content && it.content.toLowerCase().includes(q.toLowerCase())) return { ...it, score: 1, inContent: true };
      return null;
    }).filter(Boolean).sort((a, b) => b.score - a.score) })).filter((g) => g.items.length);
    if (!groups.length) { ul.append(h('li', { class: 'empty' }, `Nothing matches "${q}".`)); return; }
  } else if (!S.snippets.length) {
    ul.append(h('li', { class: 'empty' }, 'No VCL snippets in this version.'));
  }
  for (const g of groups) {
    const shut = !q && collapsed.has(g.id);
    ul.append(h('li', {
      class: 'group row toggle', tabIndex: 0, role: 'button', 'aria-expanded': String(!shut),
      title: shut ? 'Show' : 'Hide', onclick: () => !q && toggleGroup(g.id),
      onkeydown: (e) => { if ((e.key === 'Enter' || e.key === ' ') && !q) { e.preventDefault(); toggleGroup(g.id); } },
    },
    h('span', { class: 'chev', 'aria-hidden': 'true' }, shut ? '▸' : '▾'),
    h('span', { class: 'grow' }, g.label, h('span', { class: 'count' }, ` ${g.items.length}`)),
    g.action));
    if (shut) continue;
    if (g.error) { ul.append(h('li', { class: 'empty' }, g.error)); continue; }
    if (!g.items.length && g.empty) { ul.append(h('li', { class: 'empty' }, g.empty)); continue; }
    for (const it of g.items) {
      ul.append(h('li', {
        class: 'item' + (it.sel ? ' sel' : ''), tabIndex: 0,
        onclick: it.open, onkeydown: (e) => { if (e.key === 'Enter') it.open(); },
      },
      h('div', { class: 'row' }, h('span', { class: 'grow', title: it.name }, highlight(it.name, it.at)), it.badges),
      h('div', { class: 'sub' }, it.sub, it.inContent && ' · matches content')));
    }
  }
}

// ---------- rendering: editor tab ----------
async function renderEditor() {
  const box = clear($('#tab-editor'));
  S.editor = null;
  if (!S.accounts.length) {
    box.append(h('div', { class: 'welcome' },
      h('h1', {}, 'Add a Fastly API token'),
      h('p', { class: 'sub', style: 'white-space:normal' }, 'Each token becomes a named account ("Client1", "Client2 Stage", …). Tokens are stored in ' + (S.vault || 'secure storage') + ' and never shown again.'),
      S.canManage ? h('button', { class: 'primary', onclick: () => openAccounts(true) }, 'Add account') : h('p', {}, 'Account management is disabled on this instance.')));
    return;
  }
  if (!S.v) { box.append(h('div', { class: 'placeholder' }, S.sid ? 'This service has no versions.' : 'Select a service.')); return; }
  if (S.acl) return renderACL(box);
  if (S.dict) return renderDict(box);
  if (!S.sel) {
    box.append(h('div', { class: 'placeholder' },
      h('p', {}, 'Select a snippet on the left to view or edit it.'),
      editable() ? h('p', {}, 'Or ', h('button', { class: 'link', onclick: () => selectSnippet(NEW) }, 'create a new snippet'), ' in this draft.')
        : !S.readOnly && h('p', {}, 'This version is locked. ', h('button', { class: 'link', onclick: (e) => cloneVersion(S.v, e.currentTarget) }, `Clone v${S.v}`), ' to get an editable draft.')));
    return;
  }
  const isNew = S.sel === NEW;
  const s = isNew ? { name: '', type: 'recv', priority: '100', dynamic: '0', content: '' } : S.snippets.find((x) => x.name === S.sel);
  if (!s) { box.append(h('div', { class: 'placeholder' }, `Snippet "${S.sel}" does not exist in v${S.v}.`)); return; }

  const dyn = isDyn(s);
  let content = s.content ?? '';
  if (dyn && !isNew) {
    box.append(h('div', { class: 'spin' }, 'Loading live content…'));
    try { content = await dynContent(s); } catch (e) { clear(box).append(h('div', { class: 'banner err' }, 'Could not load dynamic snippet: ' + e.message)); return; }
    if (S.sel !== s.name) return;
    clear(box);
  }

  const metaEditable = isNew || editable();
  const contentEditable = isNew || (dyn ? !S.readOnly : editable());
  const orig = { name: s.name, type: s.type, priority: String(s.priority), content };

  const fName = h('input', { type: 'text', value: s.name, disabled: !metaEditable, spellcheck: false, placeholder: 'e.g. Block bad bots' });
  const fType = h('select', { disabled: !metaEditable }, TYPES.map((t) => h('option', { value: t, selected: t === s.type }, t)));
  const fPrio = h('input', { type: 'number', value: s.priority, min: 0, step: 1, disabled: !metaEditable });
  const fDyn = h('input', { type: 'checkbox', checked: dyn, disabled: !isNew });

  const status = h('span', { class: 'status' });
  const saveBtn = h('button', { class: 'primary', disabled: true }, isNew ? 'Create snippet' : dyn ? 'Save (goes live)' : 'Save');
  const revertBtn = h('button', { disabled: true }, 'Revert');

  const current = () => ({ name: fName.value.trim(), type: fType.value, priority: fPrio.value.trim(), content: ed.ta.value });
  const changed = () => {
    const c = current();
    return { meta: c.name !== orig.name || c.type !== orig.type || c.priority !== orig.priority, content: c.content !== orig.content };
  };
  const onInput = () => {
    const ch = changed();
    setDirty(isNew ? !!(current().name || current().content) : ch.meta || ch.content);
    saveBtn.disabled = isNew ? !current().name : !S.dirty;
    revertBtn.disabled = isNew || !S.dirty;
    status.textContent = S.dirty ? 'Unsaved changes' : '';
    status.className = 'status' + (S.dirty ? ' dirty' : '');
  };
  const save = () => { if (!saveBtn.disabled) guarded(() => saveSnippet(s, isNew, dyn, current(), changed(), fDyn.checked), saveBtn); };
  const ed = codeEditor(content, { readOnly: !contentEditable, onInput, onSave: save });
  S.editor = { save };
  [fName, fPrio].forEach((f) => f.addEventListener('input', onInput));
  fType.addEventListener('change', onInput);
  saveBtn.addEventListener('click', save);
  revertBtn.addEventListener('click', () => {
    fName.value = orig.name; fType.value = orig.type; fPrio.value = orig.priority; ed.ta.value = orig.content;
    ed.ta.dispatchEvent(new Event('input'));
  });

  box.append(h('div', { class: 'title-row' },
    h('h1', {}, isNew ? 'New snippet' : s.name),
    h('span', { class: 'badge' }, 'v' + S.v),
    !isNew && dyn && h('span', { class: 'badge warn' }, 'dynamic'),
    !isNew && !metaEditable && !dyn && h('span', { class: 'badge' }, 'read-only')));

  if (!isNew && dyn && !S.readOnly) {
    box.append(h('div', { class: 'banner warn' },
      h('strong', {}, 'Dynamic snippet.'),
      h('span', { class: 'grow' }, 'Saving content changes live traffic immediately, without a new version or activation. It applies to every version that contains this snippet.')));
  }
  if (!isNew && cur().locked && !S.readOnly) {
    const d = drafts().filter((x) => x.number !== S.v);
    box.append(h('div', { class: 'banner info' },
      h('span', { class: 'grow' }, dyn ? `v${S.v} is locked: name, type and priority can only change in a draft.` : `v${S.v} is locked, so this snippet is read-only.`),
      d.length > 0 && h('button', { class: 'small', onclick: () => guarded(() => selectVersion(d[0].number, s.name)) }, `Open in draft v${d[0].number}`),
      h('button', { class: 'small', onclick: (e) => cloneVersion(S.v, e.currentTarget) }, `Clone v${S.v} to edit`)));
  }

  if (isNew && typeof TEMPLATES !== 'undefined') box.append(templatePicker({ fName, fType, fPrio, ta: ed.ta }));

  box.append(h('div', { class: 'fields' },
    h('label', {}, 'Name', fName), h('label', {}, 'Type (subroutine)', fType), h('label', {}, 'Priority', fPrio),
    h('label', { class: 'check', title: isNew ? 'Dynamic snippets can be edited later without creating a new version' : 'Cannot be changed after creation' }, fDyn, 'Dynamic')));
  box.append(ed.el);

  const a = active();
  const canCompare = !isNew && !dyn && a && a.number !== S.v;
  box.append(h('div', { class: 'actions' },
    (contentEditable || metaEditable) && saveBtn,
    (contentEditable || metaEditable) && !isNew && revertBtn,
    canCompare && h('button', { onclick: (e) => compareWithActive(s.name, ed.ta.value, e.currentTarget) }, `Diff vs active v${a.number}`),
    !isNew && h('button', { title: 'Copy this snippet to another environment', onclick: () => guarded(() => openPort(s.name)) }, 'Copy to…'),
    (contentEditable || metaEditable) && h('span', { class: 'sub' }, h('kbd', {}, 'Ctrl'), '+', h('kbd', {}, 'S'), ' to save'),
    status,
    h('span', { style: 'flex:1' }),
    !isNew && editable() && h('button', { class: 'danger', onclick: (e) => deleteSnippet(s, e.currentTarget) }, 'Delete'),
    isNew && h('button', { onclick: async () => { if (await confirmDiscard()) selectSnippet(null); } }, 'Cancel')));
  if (isNew) setTimeout(() => fName.focus(), 0);
  onInput();
}

// "Start from template" for a new snippet (templates.js).
function templatePicker({ fName, fType, fPrio, ta }) {
  let applied = null; // the template last filled in, to tell whether the user changed it
  const desc = h('span', { class: 'sub wrap' }, 'Starting points for bot blocking and wildcard purges. Nothing changes on Fastly until you create the snippet, and it only reaches traffic when you activate the version.');
  const sel = h('select', { 'aria-label': 'Start from template' },
    h('option', { value: '' }, 'Blank snippet'), TEMPLATES.map((t, i) => h('option', { value: String(i) }, t.label)));
  sel.addEventListener('change', async () => {
    const t = TEMPLATES[Number(sel.value)];
    if (!t) return;
    const untouched = !ta.value.trim() || (applied && ta.value === applied.content);
    if (!untouched && !(await ask('Replace the snippet content with this template?', { title: 'Use template', ok: 'Replace' }))) {
      sel.value = '';
      return;
    }
    const secret = Array.from(crypto.getRandomValues(new Uint8Array(24)), (b) => b.toString(16).padStart(2, '0')).join('');
    const content = t.content.replaceAll('{{acl}}', (S.acls[0] && S.acls[0].name) || 'my_blocklist').replaceAll('{{secret}}', secret);
    if (!fName.value.trim() || (applied && fName.value === applied.name)) fName.value = t.name;
    fType.value = t.type;
    fPrio.value = String(t.priority);
    ta.value = content;
    applied = { name: fName.value, content };
    ta.dispatchEvent(new Event('input'));
    desc.textContent = t.description;
  });
  return h('div', { class: 'template-row' }, h('label', {}, 'Start from template', sel), desc);
}

// ---------- rendering: ACL editor ----------
const aclPath = (a) => svc() + '/acls/' + encodeURIComponent(a.id) + '/entries';
const entryText = (e) => {
  const sub = e.subnet == null || e.subnet === '' ? '' : '/' + e.subnet;
  return e.ip + sub;
};
const entryNegated = (e) => String(e.negated) === '1' || e.negated === true;

// Entries of an ACL are shared by every version that has it, so they are
// live as soon as the active version has the ACL. Unknown counts as live.
async function aclIsLive(a) { return liveInActive(aclsOf, a); }
async function liveInActive(listOf, item) {
  const act = active();
  if (!act) return false;
  if (act.number === S.v) return true;
  try { return (await listOf(act.number)).some((x) => x.id === item.id); } catch { return true; }
}

async function renderACL(box) {
  const a = S.acls.find((x) => x.name === S.acl);
  if (!a) { box.append(h('div', { class: 'placeholder' }, `ACL "${S.acl}" does not exist in v${S.v}.`)); return; }
  const ro = S.readOnly;
  box.append(h('div', { class: 'title-row' }, h('h1', {}, a.name), h('span', { class: 'badge' }, 'ACL'), h('span', { class: 'badge' }, 'v' + S.v)));
  const live = await aclIsLive(a);
  if (S.acl !== a.name || !box.isConnected) return;
  if (!ro && live) {
    box.append(h('div', { class: 'banner warn' },
      h('strong', {}, 'Entries are live.'),
      h('span', { class: 'grow' }, 'Adding or removing an entry changes traffic immediately, without a new version, on every version that has this ACL.')));
  } else if (!ro) {
    box.append(h('div', { class: 'banner info' },
      h('span', { class: 'grow' }, `The active version does not have this ACL yet. Entries take effect when a version with it is activated; from then on, changes to them are live.`)));
  }
  box.append(h('p', { class: 'sub wrap' }, 'Match it in a snippet with ', h('code', {}, `client.ip ~ ${a.name}`),
    ' (see the "Block IPs listed in an ACL" template). An ', h('code', {}, 'acl { }'), ' block written inside a snippet is plain VCL and is edited in that snippet instead.'));
  const list = h('div', { class: 'spin' }, 'Loading entries…');
  box.append(list);
  let entries;
  try { entries = await api('GET', aclPath(a)); } catch (e) { list.replaceWith(h('div', { class: 'banner err' }, 'Could not load entries: ' + e.message)); return; }
  if (S.acl !== a.name || !box.isConnected) return;

  if (!ro) {
    const ta = h('textarea', { class: 'acl-input', spellcheck: false, placeholder: 'One IP or CIDR range per line, e.g.\n203.0.113.7\n198.51.100.0/24\n2001:db8::/48', 'aria-label': 'Entries to add' });
    const comment = h('input', { type: 'text', placeholder: 'Comment (optional), e.g. scraper seen 29 Nov', maxLength: 255, 'aria-label': 'Comment' });
    const neg = h('input', { type: 'checkbox' });
    const addBtn = h('button', { class: 'primary', disabled: true }, 'Add to live list…');
    // Keep what was typed across re-renders (e.g. after removing an entry).
    const draft = S.aclDraft && S.aclDraft.acl === a.name ? S.aclDraft : null;
    if (draft) { ta.value = draft.text; comment.value = draft.comment; addBtn.disabled = !ta.value.trim(); }
    const keep = () => { S.aclDraft = { acl: a.name, text: ta.value, comment: comment.value }; addBtn.disabled = !ta.value.trim(); setDirty(!!ta.value.trim()); };
    ta.addEventListener('input', keep);
    comment.addEventListener('input', keep);
    addBtn.textContent = live ? 'Add to live list…' : 'Add entries…';
    addBtn.addEventListener('click', () => guarded(() => addACLEntries(a, entries, ta.value, comment.value, neg.checked, live), addBtn));
    box.append(h('section', { class: 'acl-add' },
      h('h2', {}, 'Add entries'), ta,
      h('div', { class: 'actions' }, comment,
        h('label', { class: 'check', title: 'Negated entries are exceptions: they exclude an address from a wider range' }, neg, 'Negate (exception)'),
        addBtn)));
  }

  const filter = h('input', { type: 'search', placeholder: 'Filter', 'aria-label': 'Filter entries' });
  const rows = entries.map((e) => {
    const text = entryText(e);
    return h('tr', { 'data-q': (text + ' ' + (e.comment || '')).toLowerCase() },
      h('td', { class: 'mono' }, entryNegated(e) ? '!' + text : text, entryNegated(e) && h('span', { class: 'badge', style: 'margin-left:6px' }, 'exception')),
      h('td', {}, e.comment || ''),
      h('td', { class: 'sub' }, fmtDate(e.created_at)),
      h('td', {}, !ro && h('button', { class: 'small danger', onclick: (ev) => removeACLEntry(a, e, ev.currentTarget, live) }, 'Remove')));
  });
  filter.addEventListener('input', () => {
    const q = filter.value.trim().toLowerCase();
    rows.forEach((r) => { r.hidden = !!q && !r.dataset.q.includes(q); });
  });
  list.replaceWith(h('section', { class: 'acl-list' },
    h('div', { class: 'toolbar' }, h('h2', {}, `${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}`), entries.length > 8 && filter),
    entries.length
      ? h('div', { class: 'table-wrap' }, h('table', { class: 'acl-table' },
        h('thead', {}, h('tr', {}, h('th', {}, 'Address'), h('th', {}, 'Comment'), h('th', {}, 'Added'), h('th', {}, ''))), h('tbody', {}, rows)))
      : h('p', { class: 'sub' }, 'This ACL is empty.')));
  if (editable()) {
    box.append(h('div', { class: 'actions' }, h('span', { style: 'flex:1' }),
      h('button', { class: 'danger', onclick: (e) => deleteACL(a, e.currentTarget) }, `Delete ACL from draft v${S.v}`)));
  }
}

async function addACLEntries(a, entries, text, comment, negated, live) {
  const have = new Set(entries.map(entryText));
  const values = [...new Set(text.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];
  const fresh = values.filter((v) => !have.has(v));
  const skipped = values.length - fresh.length;
  if (!fresh.length) { toast('All of these are already in the list.'); return; }
  const n = fresh.length;
  const ok = await ask(`Add ${n} entr${n === 1 ? 'y' : 'ies'} to ACL "${a.name}" on ${acct().name} › ${svcName()}?\n\n` +
    `${fresh.slice(0, 8).join('\n')}${n > 8 ? `\n… and ${n - 8} more` : ''}\n\n` +
    (live ? 'This takes effect on live traffic immediately.' : 'The active version does not use this ACL yet.') +
    (skipped ? `\n${skipped} already listed, skipped.` : ''), live ? { title: 'Update live traffic', ok: 'Add live', danger: true } : { title: 'Add entries', ok: 'Add' });
  if (!ok) return;
  await api('PATCH', aclPath(a), { add: fresh.map((value) => ({ value, negated, comment })) });
  toast(`Added ${n} entr${n === 1 ? 'y' : 'ies'} to "${a.name}"${live ? ' (live)' : ''}`);
  S.aclDraft = null;
  setDirty(false);
  renderTab();
}

async function removeACLEntry(a, e, btn, live) {
  if (!(await ask(`Remove ${entryText(e)} from ACL "${a.name}" on ${acct().name} › ${svcName()}?` +
    (live ? '\n\nThis takes effect on live traffic immediately.' : ''),
  { title: live ? 'Update live traffic' : 'Remove entry', ok: live ? 'Remove live' : 'Remove', danger: true }))) return;
  await guarded(async () => {
    await api('PATCH', aclPath(a), { remove: [e.id] });
    toast(`Removed ${entryText(e)} from "${a.name}"${live ? ' (live)' : ''}`);
    renderTab();
  }, btn);
}

async function reloadACLs(selectName) {
  delete S.aclCache[S.v];
  S.acls = await aclsOf(S.v);
  S.acl = selectName && S.acls.some((x) => x.name === selectName) ? selectName : null;
  if (S.acl) { S.sel = null; S.dict = null; }
  setDirty(false);
  await loadVersions();
  renderAll();
}

async function newACL(btn) {
  if (!(await confirmDiscard())) return;
  const name = await ask(`Name of the new ACL in draft v${S.v}:\n\nLetters, digits and underscores, starting with a letter. Use it in VCL as client.ip ~ name.`,
    { title: 'New ACL', ok: 'Create', input: { value: 'blocked_ips', label: 'ACL name' } });
  if (name == null) return;
  await guarded(async () => {
    const n = name.trim();
    if (!/^[A-Za-z][A-Za-z0-9_]{0,254}$/.test(n)) throw new Error('Use letters, digits and underscores, starting with a letter.');
    await api('POST', ver(S.v) + '/acls', { name: n });
    toast(`Created ACL "${n}" in v${S.v}. It reaches traffic when you activate the version.`);
    await reloadACLs(n);
  }, btn);
}

async function deleteACL(a, btn) {
  if (!(await ask(`Delete ACL "${a.name}" from draft v${S.v}?\n\nOther versions keep their copy. A snippet in v${S.v} that still uses it will fail validation.`,
    { title: 'Delete ACL', ok: 'Delete', danger: true }))) return;
  await guarded(async () => {
    await api('DELETE', ver(S.v) + '/acls/' + encodeURIComponent(a.name));
    toast(`Deleted ACL "${a.name}" from v${S.v}`);
    await reloadACLs(null);
  }, btn);
}

// ---------- rendering: dictionary editor ----------
const dictPath = (d) => svc() + '/dictionaries/' + encodeURIComponent(d.id) + '/items';
const isWriteOnly = (d) => d.write_only === true || String(d.write_only) === 'true' || String(d.write_only) === '1';
const isEdgeSecurity = (d) => d.name.toLowerCase() === 'edge_security';
const escapeRe = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const snippetText = (s) => s.content ?? S.dyn[s.id] ?? '';
// Snippets of the selected version whose text matches re.
const snippetsMatching = (re) => sortSnippets(S.snippets).filter((s) => re.test(snippetText(s)));
const snippetLinks = (list) => list.map((s, i) => [i ? ', ' : '', h('button', { class: 'link', onclick: () => selectSnippet(s.name) }, s.name)]);

async function renderDict(box) {
  const d = S.dicts.find((x) => x.name === S.dict);
  if (!d) { box.append(h('div', { class: 'placeholder' }, `Dictionary "${S.dict}" does not exist in v${S.v}.`)); return; }
  const ro = S.readOnly, wo = isWriteOnly(d);
  box.append(h('div', { class: 'title-row' }, h('h1', {}, d.name), h('span', { class: 'badge' }, 'Dictionary'),
    h('span', { class: 'badge' }, 'v' + S.v), wo && h('span', { class: 'badge' }, 'write-only')));
  const live = await liveInActive(dictsOf, d);
  if (S.dict !== d.name || !box.isConnected) return;
  if (!ro && live) {
    box.append(h('div', { class: 'banner warn' }, h('strong', {}, 'Items are live.'),
      h('span', { class: 'grow' }, 'Changing an item changes traffic immediately, without a new version, on every version that has this dictionary.')));
  } else if (!ro) {
    box.append(h('div', { class: 'banner info' }, h('span', { class: 'grow' },
      'The active version does not have this dictionary yet. Items take effect when a version with it is activated; from then on, changes to them are live.')));
  }
  if (isEdgeSecurity(d)) {
    box.append(h('div', { class: 'banner err' }, h('strong', {}, 'Next-Gen WAF edge settings.'),
      h('span', { class: 'grow' }, 'This dictionary belongs to the Next-Gen WAF edge integration. Its "Enabled" item is the percentage of requests sent to the WAF; 0 stops WAF inspection for this service. Change it only together with whoever runs your WAF (Upsun).')));
  }
  const users = snippetsMatching(new RegExp('\\b' + escapeRe(d.name) + '\\b'));
  box.append(h('p', { class: 'sub wrap' }, users.length ? ['Used by ', snippetLinks(users), ` in v${S.v}. Read an item in VCL with `] : `No snippet in v${S.v} mentions it. Read an item in VCL with `,
    h('code', {}, `table.lookup(${d.name}, "key", "default")`), '.'));

  // Unsaved edits survive re-renders, and count as unsaved changes.
  if (!S.dictDraft || S.dictDraft.dict !== d.name) S.dictDraft = { dict: d.name, edits: {}, newKey: '', newValue: '' };
  const draft = S.dictDraft;
  const syncDirty = () => setDirty(Object.keys(draft.edits).length > 0 || !!draft.newKey.trim());

  // Fastly refuses to list a write-only dictionary (400 "Not allowed to read
  // contents of write_only dictionary"), so it gets a set/remove-by-key form.
  if (wo) {
    renderWriteOnlyDict(box, d, live, draft, syncDirty);
    if (editable()) box.append(dictActions(d));
    return;
  }

  const list = h('div', { class: 'spin' }, 'Loading items…');
  box.append(list);
  let items, loadErr = null;
  try { items = await api('GET', dictPath(d)); } catch (e) { items = []; loadErr = e; }
  if (S.dict !== d.name || !box.isConnected) return;
  if (loadErr) box.insertBefore(h('div', { class: 'banner err' }, 'Could not load items: ' + loadErr.message), list);
  items.sort((x, y) => String(x.item_key).localeCompare(String(y.item_key)));

  const filter = h('input', { type: 'search', placeholder: 'Filter', 'aria-label': 'Filter items' });
  const rows = items.map((it) => {
    const key = String(it.item_key), old = it.item_value == null ? null : String(it.item_value);
    const input = h('input', { type: 'text', class: 'mono', value: key in draft.edits ? draft.edits[key] : old ?? '', disabled: ro, spellcheck: false,
      placeholder: wo ? 'hidden (write-only): type a new value' : '', 'aria-label': `Value of ${key}` });
    const save = h('button', { class: 'small primary', disabled: !(key in draft.edits) }, 'Save');
    const changed = () => (wo ? input.value !== '' : input.value !== (old ?? ''));
    input.addEventListener('input', () => {
      if (changed()) draft.edits[key] = input.value; else delete draft.edits[key];
      save.disabled = !changed();
      syncDirty();
    });
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !save.disabled) save.click(); });
    save.addEventListener('click', () => guarded(() => setDictItem(d, key, wo ? null : old, input.value, live, false), save));
    const usedIn = snippetsMatching(new RegExp('["\']' + escapeRe(key) + '["\']'));
    return h('tr', { 'data-q': (key + ' ' + (old ?? '')).toLowerCase() },
      h('td', { class: 'mono' }, key),
      h('td', { class: 'dict-value' }, input),
      h('td', { class: 'sub wrap' }, usedIn.length ? snippetLinks(usedIn) : '—'),
      h('td', { class: 'nowrap' }, !ro && [save, ' ', h('button', { class: 'small danger', onclick: (ev) => removeDictItem(d, key, live, ev.currentTarget) }, 'Remove')]));
  });
  filter.addEventListener('input', () => {
    const q = filter.value.trim().toLowerCase();
    rows.forEach((r) => { r.hidden = !!q && !r.dataset.q.includes(q); });
  });
  if (!ro) {
    const k = h('input', { type: 'text', class: 'mono', placeholder: 'new key', value: draft.newKey, maxLength: 256, spellcheck: false, 'aria-label': 'New key' });
    const v = h('input', { type: 'text', class: 'mono', placeholder: 'value', value: draft.newValue, spellcheck: false, 'aria-label': 'New value' });
    const add = h('button', { class: 'small primary', disabled: !draft.newKey.trim() }, 'Add');
    const keep = () => { draft.newKey = k.value; draft.newValue = v.value; add.disabled = !k.value.trim(); syncDirty(); };
    k.addEventListener('input', keep);
    v.addEventListener('input', keep);
    add.addEventListener('click', () => guarded(async () => {
      const key = k.value.trim();
      const exists = items.find((it) => String(it.item_key) === key);
      await setDictItem(d, key, exists ? (exists.item_value ?? null) : undefined, v.value, live, true);
    }, add));
    rows.push(h('tr', { class: 'add-row' }, h('td', {}, k), h('td', { class: 'dict-value' }, v), h('td', { class: 'sub' }, 'new item'), h('td', {}, add)));
  }
  list.replaceWith(h('section', { class: 'acl-list' },
    h('div', { class: 'toolbar' }, h('h2', {}, loadErr ? 'Items' : `${items.length} item${items.length === 1 ? '' : 's'}`), items.length > 8 && filter),
    h('div', { class: 'table-wrap' }, h('table', { class: 'acl-table dict-table' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Key'), h('th', {}, 'Value'), h('th', {}, 'Used in'), h('th', {}, ''))),
      h('tbody', {}, rows)))));
  if (editable()) box.append(dictActions(d));
}

const dictActions = (d) => h('div', { class: 'actions' }, h('span', { style: 'flex:1' }),
  h('button', { class: 'danger', onclick: (e) => deleteDict(d, e.currentTarget) }, `Delete dictionary from draft v${S.v}`));

// Keys that snippets of the selected version read from dictionary name, e.g.
// "secret" from table.lookup(edge_challenge, "secret", "").
function dictKeysInSnippets(name) {
  const re = new RegExp('\\btable\\.[a-z_]+\\(\\s*' + escapeRe(name) + '\\s*,\\s*"([^"]{1,256})"', 'g');
  const keys = new Set();
  for (const s of S.snippets) for (const m of snippetText(s).matchAll(re)) keys.add(m[1]);
  return [...keys].sort();
}

// Write-only dictionary: no list (Fastly refuses it), only set or remove by key.
function renderWriteOnlyDict(box, d, live, draft, syncDirty) {
  const known = dictKeysInSnippets(d.name);
  box.append(h('p', { class: 'sub wrap' }, 'Write-only: Fastly does not list the keys or values of this dictionary. ' +
    'Set a key (this adds it, or replaces its value) or remove one by name.'));
  if (S.readOnly) return;
  const k = h('input', { type: 'text', class: 'mono', placeholder: 'key', value: draft.newKey, maxLength: 256, spellcheck: false, 'aria-label': 'Key' });
  const v = h('input', { type: 'text', class: 'mono', placeholder: 'new value (hidden once saved)', value: draft.newValue, spellcheck: false, autocomplete: 'off', 'aria-label': 'Value' });
  const set = h('button', { class: 'small primary' }, 'Set');
  const remove = h('button', { class: 'small danger' }, 'Remove key');
  const sync = () => { draft.newKey = k.value; draft.newValue = v.value; set.disabled = !k.value.trim(); remove.disabled = !k.value.trim(); syncDirty(); };
  const pick = (key) => { k.value = key; sync(); v.focus(); };
  k.addEventListener('input', sync);
  v.addEventListener('input', sync);
  v.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !set.disabled) set.click(); });
  set.addEventListener('click', () => guarded(() => setDictItem(d, k.value.trim(), null, v.value, live, true), set));
  remove.addEventListener('click', (e) => removeDictItem(d, k.value.trim(), live, e.currentTarget));
  sync();
  box.append(h('section', { class: 'acl-list' },
    h('div', { class: 'toolbar' }, h('h2', {}, 'Set or remove an item')),
    known.length > 0 && h('p', { class: 'sub wrap' }, `Keys read by snippets in v${S.v}: `,
      known.map((key, i) => [i ? ', ' : '', h('button', { class: 'link mono', onclick: () => pick(key) }, key)])),
    h('div', { class: 'table-wrap' }, h('table', { class: 'acl-table dict-table' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Key'), h('th', {}, 'Value'), h('th', {}, ''))),
      h('tbody', {}, h('tr', { class: 'add-row' }, h('td', {}, k), h('td', { class: 'dict-value' }, v), h('td', { class: 'nowrap' }, set, ' ', remove)))))));
}

// old: undefined = new key, null = hidden (write-only), else the current value.
async function setDictItem(d, key, old, value, live, isNew) {
  if (!key) throw new Error('Key is required.');
  const wo = isWriteOnly(d);
  const change = wo ? `${key}: new value (hidden; replaces the current value if the key exists)` : old === undefined ? `${key}: (new) → ${value}` : `${key}: ${old} → ${value}`;
  const ok = await ask(`Set an item in dictionary "${d.name}" on ${acct().name} › ${svcName()}?\n\n${change}\n\n` +
    (live ? 'This takes effect on live traffic immediately.' : 'The active version does not use this dictionary yet.') +
    (isEdgeSecurity(d) ? '\nThis dictionary controls the Next-Gen WAF edge integration.' : ''),
  live ? { title: 'Update live traffic', ok: 'Set live', danger: true } : { title: 'Set item', ok: 'Set' });
  if (!ok) return;
  await api('PATCH', dictPath(d), { upsert: [{ key, value }] });
  toast(`Set "${key}" in "${d.name}"${live ? ' (live)' : ''}`);
  if (S.dictDraft) {
    delete S.dictDraft.edits[key];
    if (isNew) { S.dictDraft.newKey = ''; S.dictDraft.newValue = ''; }
    setDirty(Object.keys(S.dictDraft.edits).length > 0 || !!S.dictDraft.newKey.trim());
  }
  renderTab();
}

async function removeDictItem(d, key, live, btn) {
  if (!(await ask(`Remove "${key}" from dictionary "${d.name}" on ${acct().name} › ${svcName()}?` +
    (live ? '\n\nThis takes effect on live traffic immediately. VCL that reads it gets its default value.' : ''),
  { title: live ? 'Update live traffic' : 'Remove item', ok: live ? 'Remove live' : 'Remove', danger: true }))) return;
  await guarded(async () => {
    await api('PATCH', dictPath(d), { delete: [key] });
    toast(`Removed "${key}" from "${d.name}"${live ? ' (live)' : ''}`);
    if (S.dictDraft) delete S.dictDraft.edits[key];
    renderTab();
  }, btn);
}

async function reloadDicts(selectName) {
  delete S.dictCache[S.v];
  S.dicts = await dictsOf(S.v);
  S.dict = selectName && S.dicts.some((x) => x.name === selectName) ? selectName : null;
  if (S.dict) { S.sel = null; S.acl = null; }
  setDirty(false);
  await loadVersions();
  renderAll();
}

function newDict(btn) {
  guarded(async () => {
    if (!(await confirmDiscard())) return;
    const name = h('input', { type: 'text', value: 'settings', spellcheck: false, 'aria-label': 'Dictionary name' });
    const wo = h('input', { type: 'checkbox' });
    modal(`New dictionary in draft v${S.v}`, [
      h('div', { class: 'form' },
        h('label', { class: 'f' }, 'Name', h('span', { class: 'sub' }, 'Letters, digits and underscores, starting with a letter. Read it in VCL with table.lookup(name, "key").'), name),
        h('label', { class: 'check' }, wo, 'Write-only: values can be set but never read back (for secrets). This cannot be changed later.')),
    ], [
      { label: 'Cancel' },
      { label: 'Create', class: 'primary', onclick: (b, close) => guarded(async () => {
        const n = name.value.trim();
        if (!/^[A-Za-z][A-Za-z0-9_]{0,254}$/.test(n)) throw new Error('Use letters, digits and underscores, starting with a letter.');
        await api('POST', ver(S.v) + '/dictionaries', { name: n, write_only: wo.checked });
        close();
        toast(`Created dictionary "${n}" in v${S.v}. It reaches traffic when you activate the version.`);
        await reloadDicts(n);
      }, b) },
    ]);
    setTimeout(() => name.focus(), 0);
  }, btn);
}

async function deleteDict(d, btn) {
  if (!(await ask(`Delete dictionary "${d.name}" from draft v${S.v}?\n\nOther versions keep their copy. A snippet in v${S.v} that still uses it will fail validation.`,
    { title: 'Delete dictionary', ok: 'Delete', danger: true }))) return;
  await guarded(async () => {
    await api('DELETE', ver(S.v) + '/dictionaries/' + encodeURIComponent(d.name));
    toast(`Deleted dictionary "${d.name}" from v${S.v}`);
    await reloadDicts(null);
  }, btn);
}

// ---------- rendering: changes tab ----------
async function renderChanges() {
  const box = clear($('#tab-changes'));
  if (!S.v) { box.append(h('div', { class: 'placeholder' }, 'Select a version.')); return; }
  const a = active();
  if (S.changesBase == null || !S.versions.some((v) => v.number === S.changesBase) || S.changesBase === S.v) {
    S.changesBase = a && a.number !== S.v ? a.number : (S.versions.find((v) => v.number < S.v) || {}).number ?? null;
  }
  const baseSel = h('select', { onchange: () => { S.changesBase = Number(baseSel.value); renderChanges(); } },
    S.versions.filter((v) => v.number !== S.v).map((v) =>
      h('option', { value: v.number, selected: v.number === S.changesBase }, `v${v.number}${v.active ? ' (active)' : ''}${v.comment ? ' · ' + v.comment.slice(0, 40) : ''}`)));
  const seg = h('span', { class: 'seg' },
    ['snippets', 'vcl'].map((m) => h('button', { class: S.changesMode === m ? 'on' : '', onclick: () => { S.changesMode = m; renderChanges(); } }, m === 'snippets' ? 'Snippets' : 'Full generated VCL')));
  const where = h('span', { class: 'seg' },
    [['service', 'This service'], ['other', 'Other environment']].map(([k, l]) => h('button', {
      class: S.changesWhere === k ? 'on' : '', title: k === 'other' ? 'Compare with a version of another account or service, e.g. production vs staging' : 'Compare with another version of this service',
      onclick: () => { S.changesWhere = k; store.set('changesWhere', k); renderChanges(); },
    }, l)));
  if (S.changesWhere === 'other') { await renderChangesOther(box, where, seg); return; }
  box.append(h('div', { class: 'toolbar' }, where, h('strong', {}, `v${S.v}`), 'compared with', baseSel, seg));
  if (S.changesBase == null) { box.append(h('p', { class: 'sub' }, 'There is no other version of this service to compare with. Try "Other environment".')); return; }

  const out = h('div', { class: 'spin' }, 'Loading…');
  box.append(out);
  const base = S.changesBase, target = S.v;
  try {
    let view;
    if (S.changesMode === 'snippets') {
      const [b, t] = await Promise.all([snippetsOf(base), snippetsOf(target)]);
      view = changesView(compareSnippets(b, t), 'v' + base, 'v' + target);
    } else {
      const [b, t] = await Promise.all([api('GET', ver(base) + '/vcl'), api('GET', ver(target) + '/vcl')]);
      view = diffView(b.content ?? '', t.content ?? '');
    }
    if (S.v === target && S.changesBase === base) out.replaceWith(view);
  } catch (e) {
    out.replaceWith(h('div', { class: 'banner err' }, e.message));
  }
}

// The Changes tab against a version of another account or service (pickers in port.js).
async function renderChangesOther(box, where, seg) {
  const rerender = () => { if (S.tab === 'changes' && S.changesWhere === 'other') renderChanges(); };
  box.append(h('div', { class: 'toolbar' }, where, h('strong', {}, `v${S.v}`), 'compared with', ...cmpPickers(rerender), seg));
  const c = cmpState();
  if (c.err) { box.append(h('div', { class: 'banner err' }, c.err)); return; }
  if (!c.aid || !c.sid || c.v == null) {
    box.append(h('p', { class: 'sub wrap' }, 'Pick the account, service and version to compare with, for example the active production version while you look at staging.'));
    return;
  }
  const out = h('div', { class: 'spin' }, 'Loading…');
  box.append(out);
  const key = [S.aid, S.sid, S.v, c.aid, c.sid, c.v, S.changesMode].join('|');
  const still = () => key === [S.aid, S.sid, S.v, c.aid, c.sid, c.v, S.changesMode].join('|');
  const label = cmpLabel();
  try {
    let view;
    if (S.changesMode === 'snippets') {
      const [b, t] = await Promise.all([portSideData(c.aid, c.sid, c.v, false), portSideData(S.aid, S.sid, S.v, false)]);
      view = h('div', { style: 'display:flex;flex-direction:column;gap:10px' },
        h('p', { class: 'sub wrap' }, 'Dynamic snippets are compared by their current live content.'),
        changesView(compareSnippets(b.snippets, t.snippets, true), label, `v${S.v}`));
    } else {
      const [b, t] = await Promise.all([api('GET', portPath(c.aid, c.sid, c.v) + '/vcl'), api('GET', ver(S.v) + '/vcl')]);
      view = h('div', { style: 'display:flex;flex-direction:column;gap:10px' },
        h('p', { class: 'sub wrap' }, 'Backends, domains and other per-environment settings show up as differences here.'),
        diffView(b.content ?? '', t.content ?? ''));
    }
    if (still()) out.replaceWith(view);
  } catch (e) {
    if (still()) out.replaceWith(h('div', { class: 'banner err' }, e.message));
  }
}

// ---------- rendering: VCL tab ----------
async function renderVCL() {
  const box = clear($('#tab-vcl'));
  if (!S.v) { box.append(h('div', { class: 'placeholder' }, 'Select a version.')); return; }
  const target = S.v;
  box.append(h('div', { class: 'spin' }, 'Loading generated VCL…'));
  try {
    const d = await api('GET', ver(target) + '/vcl');
    if (S.v !== target || S.tab !== 'vcl') return;
    const text = d.content ?? '';
    clear(box).append(
      h('div', { class: 'toolbar' },
        h('span', {}, `Generated VCL for v${target} · ${text.split('\n').length} lines`),
        h('button', { class: 'small', onclick: () => guarded(async () => { await copyText(text); toast('Copied to clipboard'); }) }, 'Copy'),
        h('button', { class: 'small', onclick: () => guarded(() => saveText(`${S.sid}-v${target}.vcl`, text)) }, 'Save as…')),
      codeViewer(text));
  } catch (e) {
    clear(box).append(h('div', { class: 'banner err' }, e.message));
  }
}

function renderTab() {
  document.querySelectorAll('.tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === S.tab));
  for (const t of ['editor', 'changes', 'vcl']) $('#tab-' + t).hidden = t !== S.tab;
  if (S.tab === 'editor') return renderEditor();
  if (S.tab === 'changes') return renderChanges();
  return renderVCL();
}
function renderView() {
  const traffic = S.view === 'traffic', purge = S.view === 'purge';
  $('.layout').hidden = traffic || purge;
  $('#dashboard').hidden = !traffic;
  $('#purge').hidden = !purge;
  document.querySelectorAll('#view-switch button').forEach((b) => {
    b.classList.toggle('on', b.dataset.view === S.view);
    b.setAttribute('aria-pressed', String(b.dataset.view === S.view));
  });
  if (traffic) renderDashboard();
  if (purge) renderPurge();
}
function renderAll() { renderAccountSelect(); renderVersions(); renderVersionActions(); renderSnippets(); renderTab(); setHash(); renderView(); }

// ---------- accounts manager ----------
async function loadAccounts() {
  const d = await api('GET', '/accounts');
  S.accounts = d.accounts || [];
  S.vault = d.vault || '';
  S.vaultWarning = d.warning || '';
  S.canManage = !!d.can_manage;
  if (d.version) { const v = $('#app-version'); v.textContent = /^\d/.test(d.version) ? 'v' + d.version : d.version; v.hidden = false; }
  $('#manage-accounts').hidden = !S.canManage && !S.accounts.length;
  renderAccountSelect();
}

function openAccounts(startWithForm) {
  const m = modal('Accounts', [], [{ label: 'Close' }]);
  const showList = () => {
    m.head.textContent = 'Accounts';
    const body = clear(m.body);
    body.append(h('p', { class: 'sub', style: 'white-space:normal' }, 'Each account is a named Fastly API token. Tokens are stored in ', h('strong', {}, S.vault || '?'), ' and are never displayed again after saving.'));
    if (S.vaultWarning) body.append(h('div', { class: 'banner warn' }, S.vaultWarning));
    const loose = S.accounts.filter((x) => x.managed && !x.client);
    if (S.canManage && loose.length) {
      body.append(h('div', { class: 'banner info' },
        h('span', { class: 'grow' }, `${loose.length} account${loose.length === 1 ? ' is' : 's are'} not in a client yet. Put the staging and production tokens of one client together to group them in the Account menu and port snippets between them.`),
        h('button', { class: 'small', onclick: () => showClient(null) }, 'Organize into clients…')));
    }
    if (!S.accounts.length) body.append(h('p', {}, 'No accounts yet.'));
    else body.append(h('ul', { class: 'acct-list' }, acctGroups(S.accounts).map((g) => [
      (g.client || S.accounts.some((x) => x.client)) && h('li', { class: 'acct-group' },
        h('span', { class: 'grow' }, g.client || 'Ungrouped'),
        g.client && S.canManage && g.accounts.some((x) => x.managed) && h('button', { class: 'small ghost', onclick: () => showClient(g.client) }, 'Edit client')),
      g.accounts.map((a) => h('li', {},
      h('span', { class: 'dot ' + (a.color || '') }),
      h('div', { class: 'grow' },
        h('div', { style: 'font-weight:600' }, a.name, ' ', envBadge(a)),
        h('div', { class: 'sub' }, `token ${a.token_hint} · `, a.service_ids && a.service_ids.length ? `${a.service_ids.length} service(s)` : 'all services the token can see')),
      a.read_only && h('span', { class: 'badge' }, 'read-only'),
      !a.managed && h('span', { class: 'badge info', title: 'Defined by environment variables' }, 'env'),
      h('button', { class: 'small', onclick: (e) => guarded(async () => { const r = await api('POST', `/accounts/${a.id}/check`); toast(tokenSummary(r)); }, e.currentTarget) }, 'Test'),
      a.managed && S.canManage && h('button', { class: 'small', onclick: () => showForm(a) }, 'Edit'),
      a.managed && S.canManage && h('button', { class: 'small danger', onclick: (e) => deleteAccount(a, e.currentTarget, showList) }, 'Delete')))])));
    m.setButtons([
      S.canManage && S.accounts.some((x) => x.managed) && { label: '+ New client', onclick: () => showClient(null) },
      S.canManage && { label: '+ Add account', class: 'primary', onclick: () => showForm(null) },
      { label: 'Close' },
    ].filter(Boolean));
  };

  // A client is the group of tokens that share its name. This form creates
  // one (or adds to one), edits its members and their environments, renames
  // it, or dissolves it, in a single backend call.
  const showClient = (name) => {
    const isNew = !name;
    m.head.textContent = isNew ? 'New client' : `Edit client "${name}"`;
    const clients = [...new Set(S.accounts.map((x) => x.client).filter(Boolean))].sort((x, y) => x.localeCompare(y));
    const fName = h('input', { type: 'text', value: name || '', placeholder: 'e.g. Acme', spellcheck: false, maxLength: 60, list: 'client-names' });
    const hint = h('span', { class: 'sub wrap' });
    const guessEnv = (a) => a.env || (/prod|live/i.test(a.name) ? 'production' : /stag|stage|uat|preprod/i.test(a.name) ? 'staging' : /\bdev|test|local/i.test(a.name) ? 'development' : '');
    const rows = S.accounts.map((a) => {
      const member = !isNew && (a.client || '').toLowerCase() === name.toLowerCase();
      const cb = h('input', { type: 'checkbox', checked: member, disabled: !a.managed, onchange: () => update() });
      const env = h('select', { disabled: !a.managed, 'aria-label': `Environment of ${a.name}` }, h('option', { value: '' }, '— none —'),
        Object.entries(ENVS).map(([k, e]) => h('option', { value: k, selected: guessEnv(a) === k }, e.label)));
      const li = h('li', {}, h('label', { class: 'check grow' }, cb,
        h('span', {}, h('strong', {}, a.name), ' ', h('span', { class: 'sub' }, a.client ? `in ${a.client}` : 'no client', a.managed ? '' : ' · defined by environment variables'))), env);
      return { a, cb, env, li };
    });
    const update = () => {
      const n = fName.value.trim();
      const other = clients.find((c) => c.toLowerCase() === n.toLowerCase() && (isNew || c.toLowerCase() !== name.toLowerCase()));
      const moving = rows.filter((r) => r.cb.checked && r.a.client && r.a.client.toLowerCase() !== n.toLowerCase() &&
        (isNew || r.a.client.toLowerCase() !== name.toLowerCase()));
      hint.textContent = [
        other ? `"${other}" already exists: the ticked accounts are added to it and its other accounts stay.` : '',
        moving.length ? `Moves ${moving.map((r) => `"${r.a.name}"`).join(', ')} out of ${[...new Set(moving.map((r) => r.a.client))].join(', ')}.` : '',
        !isNew && n && n.toLowerCase() !== name.toLowerCase() ? `Renames "${name}" to "${n}".` : '',
        !isNew ? 'Unticked accounts leave this client.' : '',
      ].filter(Boolean).join(' ');
    };
    fName.addEventListener('input', update);
    update();
    clear(m.body).append(h('div', { class: 'form' },
      h('label', { class: 'f' }, 'Client name', fName, h('datalist', { id: 'client-names' }, clients.map((c) => h('option', { value: c })))),
      h('div', { class: 'f', style: 'display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:600' }, 'Accounts (tokens) of this client',
        h('span', { class: 'sub wrap', style: 'font-weight:400' }, 'Tick each token that belongs to this client and set its environment. A client exists as long as at least one token is in it.'),
        h('ul', { class: 'acct-list client-pick' }, rows.map((r) => r.li))),
      hint));
    const save = (body, msg) => async (btn) => guarded(async () => {
      await api('PUT', '/clients', body);
      toast(msg);
      await loadAccounts();
      setHash();
      showList();
    }, btn);
    m.setButtons([
      { label: 'Back', onclick: showList },
      !isNew && { label: 'Dissolve client', class: 'danger', onclick: async (btn) => {
        if (!(await ask(`Dissolve client "${name}"?\n\nIts accounts stay, they just are no longer grouped. Nothing changes on Fastly.`, { title: 'Dissolve client', ok: 'Dissolve', danger: true }))) return;
        await save({ from: name, name: '', accounts: [] }, `Dissolved "${name}"`)(btn);
      } },
      { label: isNew ? 'Create client' : 'Save', class: 'primary', onclick: async (btn) => {
        const n = fName.value.trim();
        const picked = rows.filter((r) => r.cb.checked);
        if (!n) { toast('Enter a client name.', 'err'); fName.focus(); return; }
        if (!picked.length) { toast('Tick at least one account: a client is the group of its tokens.', 'err'); return; }
        await save({ from: isNew ? '' : name, name: n, accounts: picked.map((r) => ({ id: r.a.id, env: r.env.value })) },
          isNew ? `Client "${n}" now has ${picked.length} account${picked.length === 1 ? '' : 's'}` : `Saved client "${n}"`)(btn);
      } },
    ].filter(Boolean));
    setTimeout(() => fName.focus(), 0);
  };

  const showForm = (a) => {
    const isNew = !a;
    m.head.textContent = isNew ? 'Add account' : `Edit "${a.name}"`;
    const fName = h('input', { type: 'text', value: a ? a.name : '', placeholder: 'e.g. Client2 Stage', spellcheck: false, maxLength: 80 });
    const fToken = h('input', { type: 'password', autocomplete: 'off', spellcheck: false, placeholder: isNew ? 'Fastly API token' : `Leave empty to keep the current token (${a.token_hint})` });
    const fServices = h('textarea', { spellcheck: false, placeholder: 'One service ID per line (optional)' });
    fServices.value = a && a.service_ids ? a.service_ids.join('\n') : '';
    const fRO = h('input', { type: 'checkbox', checked: a ? a.read_only : false });
    const clients = [...new Set(S.accounts.map((x) => x.client).filter(Boolean))].sort((x, y) => x.localeCompare(y));
    const fClient = h('input', { type: 'text', value: a ? a.client || '' : '', placeholder: 'e.g. Acme (optional)', spellcheck: false, maxLength: 60, list: 'client-names' });
    const fEnv = h('select', {}, h('option', { value: '' }, '— none —'),
      Object.entries(ENVS).map(([k, e]) => h('option', { value: k, selected: a && a.env === k }, e.label)));
    const suggestName = () => {
      fName.placeholder = fClient.value.trim() && ENVS[fEnv.value] ? `${fClient.value.trim()} ${ENVS[fEnv.value].label}` : 'e.g. Client2 Stage';
    };
    fClient.addEventListener('input', suggestName);
    fEnv.addEventListener('change', () => {
      suggestName();
      if (fEnv.value === 'production' && !color) { color = 'red'; drawSwatches(); }
    });
    let color = a ? a.color || '' : '';
    const swatches = h('div', { class: 'swatches' });
    const drawSwatches = () => clear(swatches).append(...COLORS.map((c) => h('button', {
      type: 'button', class: 'small' + (c === color ? ' on' : ''), onclick: () => { color = c; drawSwatches(); },
    }, h('span', { class: 'dot ' + c }), c || 'none')));
    drawSwatches();
    suggestName();
    const checkOut = h('div', { class: 'check-result sub', style: 'white-space:normal' });
    const checkBtn = h('button', { type: 'button', class: 'small' }, 'Check token');
    checkBtn.addEventListener('click', () => guarded(async () => {
      const t = fToken.value.trim();
      if (!t && isNew) throw new Error('Paste a token first.');
      checkOut.textContent = 'Checking…';
      try {
        const r = t ? await api('POST', '/token-check', { token: t }) : await api('POST', `/accounts/${a.id}/check`);
        clear(checkOut).append(h('span', { class: 'badge ok' }, 'valid'), ' ', tokenSummary(r));
        if (r.services && r.services.length && !fServices.value.trim()) fServices.value = r.services.join('\n');
        if (r.scope && !/(^|\s)global(\s|$)/.test(r.scope)) fRO.checked = true;
        if (!fName.value.trim() && r.name) fName.value = r.name;
      } catch (e) {
        clear(checkOut).append(h('span', { class: 'badge err' }, 'invalid'), ' ', e.message);
      }
    }, checkBtn));

    clear(m.body).append(h('div', { class: 'form' },
      h('div', { class: 'two' },
        h('label', { class: 'f' }, 'Client', fClient, h('datalist', { id: 'client-names' }, clients.map((c) => h('option', { value: c })))),
        h('label', { class: 'f' }, 'Environment', fEnv)),
      h('span', { class: 'sub wrap', style: 'margin-top:-8px' }, 'Tokens of the same client are grouped together, and you can port snippets between their environments (for example staging to production).'),
      h('label', { class: 'f' }, 'Name', fName),
      h('label', { class: 'f' }, 'API token', h('div', { class: 'inline' }, fToken, checkBtn), checkOut),
      h('label', { class: 'f' }, 'Service IDs',
        h('span', { class: 'sub' }, 'Optional. Empty = every service the token can list. Needed for tokens that cannot list services (typical for Upsun-issued tokens); "Check token" fills it in when the token is limited to specific services.'),
        fServices),
      h('label', { class: 'check' }, fRO, 'Read-only: block every change made through this account'),
      h('div', { class: 'f', style: 'display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:600' }, 'Color', h('span', { class: 'sub', style: 'font-weight:400' }, 'Shown as a stripe at the top of the window, e.g. red for production.'), swatches)));
    m.setButtons([
      { label: 'Back', onclick: showList },
      { label: isNew ? 'Add account' : 'Save', class: 'primary', onclick: (btn) => guarded(async () => {
        const body = {
          name: fName.value.trim() || (fName.placeholder.startsWith('e.g.') ? '' : fName.placeholder),
          token: fToken.value.trim(), read_only: fRO.checked, color, client: fClient.value.trim(), env: fEnv.value,
          service_ids: fServices.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean),
        };
        const saved = isNew ? await api('POST', '/accounts', body) : await api('PUT', `/accounts/${a.id}`, body);
        toast(isNew ? `Added "${saved.name}"` : `Saved "${saved.name}"`);
        const first = !S.aid;
        await loadAccounts();
        if (first || saved.id === S.aid) await selectAccount(saved.id, saved.id === S.aid ? S.sid : null, S.v, S.sel, true);
        showList();
      }, btn) },
    ]);
    setTimeout(() => fName.focus(), 0);
  };

  if (startWithForm) showForm(null); else showList();
}

function tokenSummary(r) {
  const parts = [r.name ? `"${r.name}"` : 'token', `scope: ${r.scope || '?'}`];
  parts.push(r.services && r.services.length ? `limited to ${r.services.length} service(s)` : 'all services');
  parts.push(r.expires_at ? 'expires ' + fmtDate(r.expires_at) : 'no expiry');
  return parts.join(' · ');
}

async function deleteAccount(a, btn, after) {
  if (!(await ask(`Remove account "${a.name}"?\n\nIts token is deleted from ${S.vault}. Nothing changes on Fastly.`, { title: 'Remove account', ok: 'Remove', danger: true }))) return;
  await guarded(async () => {
    await api('DELETE', `/accounts/${a.id}`);
    toast(`Removed "${a.name}"`);
    await loadAccounts();
    if (S.aid === a.id) {
      setDirty(false);
      await selectAccount(S.accounts[0] ? S.accounts[0].id : null, null, null, null, true);
    }
    after();
  }, btn);
}

// ---------- navigation ----------
function resetService() {
  S.sid = null; S.versions = []; S.v = null; S.snippets = []; S.sel = null; S.cache = {}; S.dyn = {}; S.changesBase = null;
  S.acls = []; S.acl = null; S.aclCache = {}; S.aclError = '';
  S.dicts = []; S.dict = null; S.dictCache = {}; S.dictError = ''; S.dictDraft = null;
}

async function selectAccount(aid, sid, v, sel, force) {
  if (!force && !(await confirmDiscard())) { $('#account').value = S.aid || ''; return; }
  setDirty(false);
  S.aid = S.accounts.some((a) => a.id === aid) ? aid : null;
  S.services = [];
  resetService();
  $('#account').value = S.aid || '';
  const sSel = clear($('#service'));
  $('#notice').hidden = true;
  $('#manual-service').hidden = true;
  if (!S.aid) { sSel.append(h('option', { value: '' }, '—')); renderAll(); return; }
  sSel.append(h('option', { value: '' }, 'Loading…'));
  renderAll();
  let d;
  try { d = await api('GET', acctPath() + '/services'); } catch (e) {
    clear(sSel).append(h('option', { value: '' }, '— error —'));
    showNotice(e.message);
    return;
  }
  if (S.aid !== aid) return;
  S.services = d.services || [];
  S.readOnly = !!d.read_only;
  $('#ro-badge').hidden = !S.readOnly;
  clear(sSel).append(h('option', { value: '' }, S.services.length ? '— choose a service —' : '— none listed —'));
  for (const s of S.services) sSel.append(h('option', { value: s.id }, (s.name || '(unnamed)') + '  ·  ' + s.id + (s.error ? '  ⚠' : '')));
  const bad = S.services.filter((s) => s.error);
  if (d.list_error) showNotice(`This token cannot list services (${d.list_error}). Enter a service ID, or add the service IDs to this account in Accounts….`);
  else if (bad.length) showNotice(bad.map((s) => `${s.id}: ${s.error}`).join(' · '));
  $('#manual-service').hidden = d.restricted || (S.services.length > 0 && !d.list_error);
  const remembered = store.get('service:' + S.aid);
  const target = sid || (S.services.some((s) => s.id === remembered) ? remembered : null) || (S.services.length === 1 ? S.services[0].id : null);
  if (target) await selectService(target, v, sel, true);
  else renderAll();
}

function showNotice(text) {
  const n = $('#notice');
  n.textContent = text;
  n.hidden = !text;
}

async function selectService(sid, v, sel, force) {
  if (!force && !(await confirmDiscard())) { $('#service').value = S.sid || ''; return; }
  setDirty(false);
  resetService();
  S.sid = sid || null;
  $('#service').value = S.sid && S.services.some((s) => s.id === S.sid) ? S.sid : '';
  if (!S.sid) { renderAll(); return; }
  try {
    await loadVersions();
  } catch (e) {
    const failed = S.sid;
    resetService();
    renderAll();
    toast(`Cannot open service ${failed}: ${e.message}`, 'err');
    return;
  }
  const a = active();
  const target = S.versions.some((x) => x.number === v) ? v : a ? a.number : S.versions[0] && S.versions[0].number;
  if (target) await selectVersion(target, sel, true);
  else renderAll();
}

async function loadVersions() {
  const list = await api('GET', svc() + '/versions');
  S.versions = [...list].sort((a, b) => b.number - a.number);
}

async function selectVersion(n, sel, force) {
  if (!force && !(await confirmDiscard())) return;
  setDirty(false);
  S.v = n;
  const [snips, acls, dicts] = await Promise.all([snippetsOf(n), aclsOf(n).catch((e) => e), dictsOf(n).catch((e) => e)]);
  S.dicts = dicts instanceof Error ? [] : dicts;
  S.dictError = dicts instanceof Error ? dicts.message : '';
  const dictName = typeof sel === 'string' && sel.startsWith('dict:') ? sel.slice(5) : null;
  S.dict = dictName && S.dicts.some((d) => d.name === dictName) ? dictName : null;
  S.snippets = snips;
  S.acls = acls instanceof Error ? [] : acls;
  S.aclError = acls instanceof Error ? acls.message : '';
  const aclName = typeof sel === 'string' && sel.startsWith('acl:') ? sel.slice(4) : null;
  S.acl = aclName && S.acls.some((a) => a.name === aclName) ? aclName : null;
  if (S.acl) S.dict = null;
  S.sel = S.acl || S.dict ? null : sel === NEW ? (editable() ? NEW : null) : sel && S.snippets.some((s) => s.name === sel) ? sel : null;
  renderAll();
}

async function selectSnippet(name) {
  if (name === S.sel && !S.acl && !S.dict) return;
  if (!(await confirmDiscard())) return;
  S.aclDraft = null;
  S.dictDraft = null;
  S.sel = name;
  S.acl = null;
  S.dict = null;
  S.tab = 'editor';
  renderSnippets();
  renderTab();
  setHash();
}

async function selectACL(name) {
  if (name === S.acl) return;
  if (!(await confirmDiscard())) return;
  S.aclDraft = null;
  S.dictDraft = null;
  S.acl = name;
  S.dict = null;
  S.sel = null;
  S.tab = 'editor';
  renderSnippets();
  renderTab();
  setHash();
}

async function selectDict(name) {
  if (name === S.dict) return;
  if (!(await confirmDiscard())) return;
  S.aclDraft = null;
  S.dictDraft = null;
  S.dict = name;
  S.acl = null;
  S.sel = null;
  S.tab = 'editor';
  renderSnippets();
  renderTab();
  setHash();
}

async function refresh() {
  if (!(await confirmDiscard())) return;
  dashInvalidate();
  const keep = { aid: S.aid, sid: S.sid, v: S.v, sel: selToken() };
  await loadAccounts();
  await selectAccount(keep.aid, keep.sid, keep.v, keep.sel, true);
  toast('Reloaded from Fastly');
}

// ---------- actions ----------
async function reloadSnippets(selectName) {
  delete S.cache[S.v];
  S.snippets = await snippetsOf(S.v);
  S.sel = selectName;
  setDirty(false);
  await loadVersions();
  renderAll();
}

async function saveSnippet(s, isNew, dyn, c, ch, newDyn) {
  if (!c.name) throw new Error('Name is required.');
  if (c.priority !== '' && !/^\d+$/.test(c.priority)) throw new Error('Priority must be a whole number.');
  const prio = c.priority === '' ? 100 : Number(c.priority);
  if (isNew) {
    await api('POST', ver(S.v) + '/snippets', { name: c.name, type: c.type, priority: prio, dynamic: newDyn, content: c.content });
    toast(`Created "${c.name}" in v${S.v}`);
    return reloadSnippets(c.name);
  }
  if (dyn) {
    if (ch.content) {
      const ok = await ask(`Push the new content of dynamic snippet "${s.name}" to live traffic on ${acct().name} › ${svcName()} now?`, { title: 'Update live traffic', ok: 'Push live', danger: true });
      if (!ok) return;
      await api('PUT', svc() + '/dynamic-snippets/' + encodeURIComponent(s.id), { content: c.content });
      S.dyn[s.id] = c.content;
      toast(`"${s.name}" updated live`);
    }
    if (ch.meta) {
      if (!editable()) throw new Error(`Name/type/priority can only change in a draft version; v${S.v} is locked.`);
      await api('PUT', snipPath(S.v, s.name), { name: c.name, type: c.type, priority: prio });
      toast(`Updated "${c.name}" in v${S.v}`);
    }
    return reloadSnippets(c.name);
  }
  await api('PUT', snipPath(S.v, s.name), { name: c.name, type: c.type, priority: prio, content: c.content });
  toast(`Saved "${c.name}" in v${S.v}`);
  return reloadSnippets(c.name);
}

async function deleteSnippet(s, btn) {
  if (!(await ask(`Delete snippet "${s.name}" from v${S.v}?\n\nThis only affects draft v${S.v}; the active version is untouched until you activate.`, { title: 'Delete snippet', ok: 'Delete', danger: true }))) return;
  await guarded(async () => {
    await api('DELETE', snipPath(S.v, s.name));
    toast(`Deleted "${s.name}" from v${S.v}`);
    await reloadSnippets(null);
  }, btn);
}

async function cloneVersion(n, btn) {
  if (!(await confirmDiscard())) return;
  await guarded(async () => {
    const nv = await api('POST', ver(n) + '/clone');
    toast(`Cloned v${n} → draft v${nv.number}`);
    await loadVersions();
    await selectVersion(nv.number, selToken(), true);
  }, btn);
}

async function editComment(v, btn) {
  const c = await ask(`Comment for v${v.number}:`, { title: 'Version comment', ok: 'Save', input: { value: v.comment || '', label: 'Comment' } });
  if (c == null) return;
  await guarded(async () => {
    await api('PUT', ver(v.number), { comment: c });
    await loadVersions();
    renderVersions();
    toast(`Comment updated on v${v.number}`);
  }, btn);
}

function validationView(r) {
  if (r.status === 'ok') {
    return h('div', { class: 'banner ok' }, 'VCL is valid.', (r.warnings || []).length ? ` ${r.warnings.length} warning(s).` : '');
  }
  return h('div', { class: 'banner err', style: 'flex-direction:column;align-items:stretch' },
    h('strong', {}, r.msg || 'Validation failed'),
    h('ul', { class: 'errs' }, (r.errors || []).map((e) => h('li', {}, typeof e === 'string' ? e : JSON.stringify(e)))));
}

async function validateVersion(n, btn) {
  await guarded(async () => {
    const r = await api('GET', ver(n) + '/validate');
    modal(`Validation · v${n}`, [validationView(r), (r.warnings || []).length ? h('ul', { class: 'errs' }, r.warnings.map((w) => h('li', {}, typeof w === 'string' ? w : JSON.stringify(w)))) : null], [{ label: 'Close' }]);
  }, btn);
}

async function compareWithActive(name, currentContent, btn) {
  await guarded(async () => {
    const a = active();
    const list = await snippetsOf(a.number);
    const b = list.find((s) => s.name === name);
    modal(`"${name}" · active v${a.number} → v${S.v} (editor contents)`,
      [b ? null : h('div', { class: 'banner info' }, `No snippet named "${name}" in active v${a.number}; showing it as new.`),
        diffView(b ? b.content ?? '' : '', currentContent)],
      [{ label: 'Close' }]);
  }, btn);
}

async function openActivate(n) {
  if (!(await confirmDiscard())) return;
  const a = active();
  const account = acct();
  const valBox = h('div', { class: 'spin' }, 'Validating…');
  const diffBox = h('div', { class: 'spin' }, a ? `Comparing with active v${a.number}…` : '');
  const m = modal(`Activate v${n}?`, [
    h('div', { class: 'banner warn', style: 'flex-direction:column;align-items:flex-start;gap:2px' },
      h('div', {}, h('span', { class: 'dot ' + (account.color || ''), style: 'margin-right:6px' }), 'Account: ', h('strong', {}, account.name), ' ', envBadge(account)),
      h('div', {}, 'Service: ', h('strong', {}, svcName()), ` (${S.sid})`),
      h('div', {}, a ? `This replaces active v${a.number} on production traffic.` : `This service has no active version yet; v${n} will start serving traffic.`)),
    h('h2', {}, 'Validation'), valBox,
    a && h('h2', {}, `Snippet changes vs active v${a.number}`), a && diffBox,
  ], [
    { label: 'Cancel' },
    { label: `Activate v${n}`, class: 'danger solid', disabled: true, onclick: async (btn, close) => {
      await guarded(async () => {
        await api('POST', ver(n) + '/activate');
        close();
        toast(`v${n} is now active on ${account.name} › ${svcName()}. Open Traffic to watch it take effect.`);
        S.cache = {};
        dashInvalidate();
        await loadVersions();
        await selectVersion(n, selToken(), true);
      }, btn);
    } },
  ]);
  const goBtn = m.foot.lastElementChild;
  try {
    const r = await api('GET', ver(n) + '/validate');
    valBox.replaceWith(validationView(r));
    goBtn.disabled = r.status !== 'ok';
  } catch (e) {
    valBox.replaceWith(h('div', { class: 'banner err' }, 'Validation request failed: ' + e.message));
  }
  if (a) {
    try {
      const [b, t] = await Promise.all([snippetsOf(a.number), snippetsOf(n)]);
      diffBox.replaceWith(changesView(compareSnippets(b, t), 'v' + a.number, 'v' + n));
    } catch (e) {
      diffBox.replaceWith(h('div', { class: 'banner err' }, e.message));
    }
  }
}

// ---------- wiring ----------
document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', async () => {
  if (S.tab === b.dataset.tab) return;
  if (S.tab === 'editor' && !(await confirmDiscard())) return;
  S.tab = b.dataset.tab;
  renderTab();
}));
$('#account').addEventListener('change', (e) => guarded(() => selectAccount(e.target.value)));
$('#service').addEventListener('change', (e) => guarded(() => selectService(e.target.value)));
$('#manual-service').addEventListener('submit', (e) => {
  e.preventDefault();
  const id = $('#manual-sid').value.trim();
  if (id) guarded(() => selectService(id));
});
$('#new-snippet').addEventListener('click', () => selectSnippet(NEW));
$('#snippet-search').addEventListener('input', () => renderSnippets());
$('#snippet-search').addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { e.target.value = ''; renderSnippets(); }
  else if (e.key === 'Enter') { e.preventDefault(); const first = $('#snippets li.item'); if (first) first.click(); }
  else if (e.key === 'ArrowDown') { e.preventDefault(); const first = $('#snippets li.item'); if (first) first.focus(); }
});
$('#refresh').addEventListener('click', (e) => guarded(refresh, e.currentTarget));
initTheme();
$('#manage-accounts').addEventListener('click', () => openAccounts(false));
document.querySelectorAll('#view-switch button').forEach((b) => b.addEventListener('click', () => {
  if (S.view === b.dataset.view) return;
  S.view = b.dataset.view;
  store.set('view', S.view);
  renderView();
}));
document.addEventListener('keydown', (e) => {
  if (e.key === '/' && S.view === 'snippets' && S.v && !e.ctrlKey && !e.metaKey && !e.altKey &&
    !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement && document.activeElement.tagName) && !document.querySelector('dialog[open]')) {
    e.preventDefault();
    $('#snippet-search').focus();
    return;
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's' && S.tab === 'editor' && S.editor) { e.preventDefault(); S.editor.save(); }
});

(async function init() {
  S.view = ['traffic', 'purge'].includes(store.get('view')) ? store.get('view') : 'snippets';
  S.changesWhere = store.get('changesWhere') === 'other' ? 'other' : 'service';
  await guarded(async () => {
    await loadAccounts();
    if (!S.accounts.length) { renderAll(); if (S.canManage) openAccounts(true); return; }
    const hs = readHash();
    const remembered = store.get('account');
    const aid = [hs.aid, remembered, S.accounts[0].id].find((x) => x && S.accounts.some((a) => a.id === x));
    await selectAccount(aid, aid === hs.aid ? hs.sid : null, hs.v, hs.sel, true);
  });
})();
