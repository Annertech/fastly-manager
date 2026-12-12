'use strict';

// ---------- Traffic page ----------
// Fastly historical stats for the selected service, a live per-second view,
// version activation markers, a before/after comparison, and a map from each
// rule to the status code it returns. Fastly counts responses per status code,
// not per rule, so the status code is the closest signal of a rule firing.
//
// Loaded before app.js; everything here runs only when called from there.

const DASH_RANGES = [
  { id: '1h', label: '1 hour', secs: 3600, by: 'minute' },
  { id: '6h', label: '6 hours', secs: 6 * 3600, by: 'minute' },
  { id: '24h', label: '24 hours', secs: 86400, by: 'minute' },
  { id: '7d', label: '7 days', secs: 7 * 86400, by: 'hour' },
  { id: '30d', label: '30 days', secs: 30 * 86400, by: 'hour' },
];
const DASH_STEP = { minute: 60, hour: 3600, day: 86400 };
// Status codes Fastly counts individually (and the backend keeps).
const DASH_TRACKED = new Set([200, 301, 302, 304, 400, 401, 403, 404, 406, 416, 429, 500, 502, 503, 504]);
const DASH_SECURITY = [
  ['bot_requests_total_count', 'Bot requests'],
  ['bot_challenges_issued', 'Bot challenges issued'],
  ['bot_challenges_failed', 'Bot challenges failed'],
  ['ngwaf_requests_blocked_count', 'Next-Gen WAF blocked'],
  ['ddos_protection_requests_detect_count', 'DDoS detected'],
  ['ddos_protection_requests_detect_preview_count', 'DDoS detected (log mode, not blocked)'],
  ['waf_blocked', 'WAF blocked'],
];
const SVGNS = 'http://www.w3.org/2000/svg';

const D = {
  range: null,
  key: null, loadedAt: 0, grid: null, err: '', loading: false,
  acts: null, actsKey: null,
  rules: null, rulesKey: null,
  sec: null, secKey: null,   // security products (backend /security)
  split: null,           // comparison point (unix seconds), null = default
  splitPicked: false,    // true when clicked on a chart
  live: false, liveGen: 0, liveRunning: false, liveData: new Map(), liveEnd: 0, liveDelay: 0, liveErr: '',
  liveBox: null, liveHover: { at: null }, // hovered bucket, counted from the newest
};

function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null && v !== false) el.setAttribute(k, v);
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid);
  return el;
}

// ---------- formatting ----------
const dashNF = new Intl.NumberFormat();
const dashNFC = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
function fmtN(v) { v = Math.round(v || 0); return Math.abs(v) < 10000 ? dashNF.format(v) : dashNFC.format(v); }
function fmtRate(v) { return !isFinite(v) ? '—' : v >= 100 ? fmtN(v) : v >= 10 ? v.toFixed(1) : v.toFixed(2); }
function fmtPct(f) {
  if (!isFinite(f)) return '—';
  const p = f * 100;
  return (p >= 10 ? p.toFixed(1) : p >= 1 ? p.toFixed(2) : p.toFixed(3)) + '%';
}
function fmtBytes(b) { // decimal units, as Fastly bills
  if (b >= 1e12) return (b / 1e12).toFixed(2) + ' TB';
  if (b >= 1e9) return (b / 1e9).toFixed(b >= 1e11 ? 0 : 2) + ' GB';
  return (b / 1e6).toFixed(1) + ' MB';
}
function fmtDur(secs) {
  const d = Math.floor(secs / 86400), hh = Math.floor((secs % 86400) / 3600), mm = Math.round((secs % 3600) / 60);
  return [d && `${d} d`, hh && `${hh} h`, mm && !d && `${mm} min`].filter(Boolean).join(' ') || `${secs} s`;
}
// Time-axis ticks on round local times: at most 6, labelled with a time,
// or a date for whole days.
const DASH_TICK_STEPS = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 345600, 604800];
function dashTicks(t0, t1) {
  const span = Math.max(1, t1 - t0);
  const step = DASH_TICK_STEPS.find((c) => span / c <= 6) || 604800;
  const off = -new Date(t0 * 1000).getTimezoneOffset() * 60;
  const out = [];
  for (let t = Math.ceil((t0 + off) / step) * step - off; t <= t1; t += step) {
    const d = new Date(t * 1000);
    const midnight = d.getHours() === 0 && d.getMinutes() === 0 && d.getSeconds() === 0;
    const label = step >= 86400 || (midnight && step >= 3600)
      ? d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
      : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: step < 60 ? '2-digit' : undefined });
    out.push([t, label]);
  }
  return out;
}
function fmtWhen(t, step) {
  const d = new Date(t * 1000);
  const s = d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: step === 1 ? '2-digit' : undefined });
  return step >= 3600 ? `${s} (${step === 3600 ? 'hour' : 'day'})` : s;
}
function niceScale(max) {
  if (!(max > 0)) return { max: 1, step: 1 };
  const raw = max / 4, p = 10 ** Math.floor(Math.log10(raw)), m = raw / p;
  const step = (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
  return { max: Math.ceil(max / step) * step, step };
}
const dashSleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- data ----------
const dn = (r, k) => Number(r && r[k]) || 0;
const dcls = (r, c) => (r && r['all_status_' + c] != null ? dn(r, 'all_status_' + c) : dn(r, 'status_' + c));

function dashRange() {
  if (!D.range) D.range = store.get('dash-range') || '24h';
  return DASH_RANGES.find((r) => r.id === D.range) || DASH_RANGES[2];
}
const dashSvcKey = () => `${S.aid}|${S.sid}`;
const dashVerKey = () => { const a = active(); return `${dashSvcKey()}|${a ? a.number : ''}`; };

// Turn Fastly rows into a gap-free grid of complete buckets.
function dashGrid(rows, by, now) {
  const step = DASH_STEP[by];
  const map = new Map();
  for (const r of rows) map.set(Number(r.start_time), r);
  const starts = [...map.keys()].filter((t) => t + step <= now).sort((a, b) => a - b); // drop the bucket still filling
  if (!starts.length) return { step, times: [], rows: [] };
  const times = [], out = [];
  for (let t = starts[0]; t <= starts[starts.length - 1]; t += step) { times.push(t); out.push(map.get(t) || {}); }
  return { step, times, rows: out };
}

function dashSeries(grid, fn) { return grid.rows.map(fn); }
const dashSum = (a, lo = 0, hi = a.length) => { let s = 0; for (let i = lo; i < hi; i++) s += a[i]; return s; };

function dashMetrics(grid) {
  const req = dashSeries(grid, (r) => dn(r, 'requests') + dn(r, 'compute_requests'));
  return {
    req,
    s2: dashSeries(grid, (r) => dcls(r, '2xx')), s3: dashSeries(grid, (r) => dcls(r, '3xx')),
    s4: dashSeries(grid, (r) => dcls(r, '4xx')), s5: dashSeries(grid, (r) => dcls(r, '5xx')),
    b403: dashSeries(grid, (r) => dn(r, 'status_403')), b429: dashSeries(grid, (r) => dn(r, 'status_429')),
    hits: dashSeries(grid, (r) => dn(r, 'hits')), miss: dashSeries(grid, (r) => dn(r, 'miss')),
    pass: dashSeries(grid, (r) => dn(r, 'pass')), origin: dashSeries(grid, (r) => dn(r, 'origin_fetches')),
    bw: dashSeries(grid, (r) => dn(r, 'bandwidth')),
  };
}

// Activation markers: Fastly's event log when the token can read it,
// otherwise the active version's last-updated time (approximate).
function dashActivations() {
  const list = (D.acts && D.acts.activations || []).map((a) => ({ version: a.version, at: Date.parse(a.at) / 1000, approx: false, label: a.version ? 'v' + a.version : '?' }))
    .filter((a) => isFinite(a.at));
  if (list.length) return list.sort((a, b) => a.at - b.at);
  const a = active();
  if (a && a.updated_at && isFinite(Date.parse(a.updated_at))) return [{ version: a.number, at: Date.parse(a.updated_at) / 1000, approx: true, label: '≈v' + a.number }];
  return [];
}

// ---------- rule map ----------
function stripVclComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/.*$/gm, '$1').replace(/#.*$/gm, '');
}
function scanCodes(src) {
  const codes = new Set();
  const text = stripVclComments(src || '');
  for (const re of [/\berror\s+(\d{3})\b/g, /\b(?:resp|obj)\.status\s*=\s*(\d{3})\b/g]) {
    for (const m of text.matchAll(re)) codes.add(Number(m[1]));
  }
  return [...codes].sort((a, b) => a - b);
}
async function dashLoadRules() {
  const a = active();
  if (!a) return { version: null, rules: [], silent: 0 };
  const snips = await snippetsOf(a.number);
  const rules = [];
  let silent = 0;
  for (const s of sortSnippets(snips)) {
    let content = s.content ?? '';
    if (isDyn(s)) { try { content = await dynContent(s); } catch { content = ''; } }
    const codes = scanCodes(content);
    if (codes.length) rules.push({ name: s.name, type: s.type, dynamic: isDyn(s), codes });
    else silent++;
  }
  return { version: a.number, rules, silent };
}

// ---------- load ----------
async function dashLoad(force) {
  const range = dashRange();
  const key = `${dashSvcKey()}|${range.id}`;
  if (!force && D.key === key && D.grid && Date.now() - D.loadedAt < 60000) return;
  const svcKey = dashSvcKey(), verKey = dashVerKey();
  const step = DASH_STEP[range.by];
  const now = Math.floor(Date.now() / 1000);
  const from = Math.floor((now - range.secs) / step) * step;
  D.loading = true;
  const [st, acts, rules, sec] = await Promise.allSettled([
    api('GET', `${svc()}/stats?from=${from}&to=${now}&by=${range.by}`),
    !force && D.actsKey === verKey && D.acts ? D.acts : api('GET', svc() + '/activations'),
    !force && D.rulesKey === verKey && D.rules ? D.rules : dashLoadRules(),
    !force && D.secKey === verKey && D.sec ? D.sec : api('GET', svc() + '/security' + (force ? '?fresh=1' : '')),
  ]);
  if (dashSvcKey() !== svcKey || dashRange().id !== range.id) return;
  D.loading = false;
  D.key = key;
  D.loadedAt = Date.now();
  D.err = st.status === 'rejected' ? st.reason.message : '';
  D.grid = st.status === 'fulfilled' ? dashGrid(st.value.data || [], range.by, now) : null;
  if (D.grid) D.grid.to = now;
  if (acts.status === 'fulfilled') { D.acts = acts.value; D.actsKey = verKey; }
  else { D.acts = null; D.actsKey = null; }
  if (rules.status === 'fulfilled') { D.rules = rules.value; D.rulesKey = verKey; }
  else D.rules = { error: rules.reason.message, rules: [] };
  if (sec.status === 'fulfilled') { D.sec = sec.value; D.secKey = verKey; }
  else { D.sec = { error: sec.reason.message }; D.secKey = null; }
}

function dashInvalidate() { D.loadedAt = 0; D.actsKey = null; D.rulesKey = null; D.secKey = null; }

// ---------- render ----------
async function renderDashboard(force) {
  const root = $('#dashboard');
  if (!S.aid || !S.sid) {
    dashStopLive();
    clear(root).append(h('div', { class: 'placeholder' }, S.aid ? 'Select a service to see its traffic.' : 'Add an account and pick a service to see its traffic.'));
    return;
  }
  const svcKey = dashSvcKey();
  if (D.liveKey && D.liveKey !== svcKey) dashStopLive();
  if (D.actsKey && !D.actsKey.startsWith(svcKey + '|')) { D.split = null; D.splitPicked = false; }
  const range = dashRange();
  const stale = D.key && D.key.startsWith(svcKey + '|') && D.grid;
  dashDraw(stale ? 'stale' : 'loading');
  await dashLoad(force);
  if (dashSvcKey() !== svcKey || S.view !== 'traffic' || dashRange().id !== range.id) return;
  dashDraw();
  if (D.live && !D.liveRunning) dashStartLive();
}

function dashToolbar(state) {
  const range = dashRange();
  const seg = h('span', { class: 'seg', role: 'group', 'aria-label': 'Time range' },
    DASH_RANGES.map((r) => h('button', {
      type: 'button', class: r.id === range.id ? 'on' : '', 'aria-pressed': String(r.id === range.id),
      onclick: () => { if (r.id === D.range) return; D.range = r.id; store.set('dash-range', r.id); D.split = null; D.splitPicked = false; renderDashboard(); },
    }, r.label)));
  const liveBtn = h('button', {
    type: 'button', class: 'small live-toggle' + (D.live ? ' on' : ''), 'aria-pressed': String(D.live),
    title: 'Per-second traffic from Fastly\'s real-time API',
    onclick: () => { D.live = !D.live; if (D.live) dashStartLive(); else dashStopLive(); dashDraw(); },
  }, h('span', { class: 'live-dot', 'aria-hidden': 'true' }), D.live ? 'Live on' : 'Live');
  const status = state === 'loading' || state === 'stale' ? 'Loading…'
    : D.loadedAt ? `Updated ${new Date(D.loadedAt).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })} · per ${range.by}` : '';
  return h('div', { class: 'toolbar dash-toolbar' }, seg, liveBtn,
    h('button', { type: 'button', class: 'small', onclick: (e) => guarded(async () => { dashInvalidate(); await renderDashboard(true); }, e.currentTarget) }, 'Refresh'),
    h('span', { class: 'sub' }, status),
    range.by === 'minute' && h('span', { class: 'sub' }, '· the newest minutes can still grow for ~15 min'));
}

function dashDraw(state) {
  const root = clear($('#dashboard'));
  const a = acct();
  root.append(h('div', { class: 'title-row' },
    h('h1', {}, 'Traffic'), h('span', { class: 'sub' }, `${a ? a.name : ''} › ${svcName()}`)));
  root.append(dashToolbar(state));
  D.liveBox = h('section', { class: 'card live-card', hidden: !D.live, 'aria-live': 'off' });
  root.append(D.liveBox);
  if (D.live) dashDrawLive();
  if (state === 'loading') { root.append(h('div', { class: 'spin' }, 'Loading traffic from Fastly…')); return; }
  const body = h('div', { class: 'dash-body' + (state === 'stale' ? ' stale' : '') });
  root.append(body);
  if (D.err) {
    // Fastly answers this when the token's user has access to some services
    // only (e.g. tokens issued by Upsun): historical stats need account-wide access.
    const limited = /no service ids available/i.test(D.err);
    body.append(h('div', { class: 'banner err' }, `Fastly did not return stats for this service: ${D.err}`),
      h('p', { class: 'sub wrap' }, limited
        ? 'Fastly refuses historical stats to tokens whose user can see only some services (as with tokens issued by Upsun), although the same token can read and edit the service. Real-time data (Live) may still work. A token from a user with account-wide read access (or the Upsun Fastly dashboard) is needed for the charts.'
        : 'The token may not be allowed to read stats. Real-time data (Live) can still work.'));
    return;
  }
  const g = D.grid;
  if (!g || !g.times.length) { body.append(h('p', { class: 'placeholder' }, 'No traffic recorded in this range.')); return; }
  const m = dashMetrics(g);
  const lastEnd = g.times[g.times.length - 1] + g.step;
  const acts = dashActivations().filter((x) => x.at >= g.times[0] && x.at <= (g.to || lastEnd));
  const split = dashSplit(g, acts);
  body.append(dashKPIs(g, m));
  body.append(dashSecurity(g));
  body.append(dashCompare(g, m, acts, split));
  // Activations newer than the last complete bucket have no place on the charts yet.
  const markers = { acts: acts.filter((x) => x.at <= lastEnd), split: split && split.t <= lastEnd ? split.t : null };
  const charts = h('div', { class: 'charts' },
    dashChart(g, markers, { title: 'Requests', sub: 'Every request Fastly received for this service.', series: [{ label: 'Requests', values: m.req, area: true }] }),
    dashChart(g, markers, {
      title: 'Blocked responses', sub: 'What blocking and rate-limiting rules usually return. The rule table below maps rules to codes.',
      series: [{ label: '403 Forbidden', values: m.b403 }, { label: '429 Too Many Requests', values: m.b429 }],
    }),
    dashChart(g, markers, {
      title: 'Responses by status class', sub: 'More 5xx after an activation points at a broken rule or origin.',
      series: [{ label: '2xx', values: m.s2 }, { label: '3xx', values: m.s3 }, { label: '4xx', values: m.s4 }, { label: '5xx', values: m.s5 }],
    }),
    dashChart(g, markers, {
      title: 'Cache and origin', sub: 'Bots often bypass the cache, so a working block lowers origin fetches.',
      series: [{ label: 'Hits', values: m.hits }, { label: 'Misses', values: m.miss }, { label: 'Passes', values: m.pass }, { label: 'Origin fetches', values: m.origin }],
    }));
  const sec = DASH_SECURITY.map(([k, label]) => ({ label, values: dashSeries(g, (r) => dn(r, k)) })).filter((s) => dashSum(s.values) > 0).slice(0, 4);
  if (sec.length) charts.append(dashChart(g, markers, { title: 'Fastly security products', sub: 'Counters from bot management, Next-Gen WAF and DDoS protection.', series: sec }));
  body.append(charts);
  body.append(dashRules(g));
}

// ---------- stat tiles ----------
function dashKPIs(g, m) {
  const req = dashSum(m.req), secs = g.times.length * g.step;
  const blocked = dashSum(m.b403) + dashSum(m.b429);
  const hits = dashSum(m.hits), miss = dashSum(m.miss);
  const tile = (label, value, sub) => h('div', { class: 'kpi' }, h('div', { class: 'kpi-label' }, label), h('div', { class: 'kpi-value' }, value), h('div', { class: 'sub' }, sub));
  return h('div', { class: 'kpis' },
    tile('Requests', fmtN(req), `${fmtRate(req / secs)}/s on average`),
    tile('Blocked (403 + 429)', fmtN(blocked), `${fmtPct(blocked / req)} of requests`),
    tile('4xx responses', fmtPct(dashSum(m.s4) / req), `${fmtN(dashSum(m.s4))} responses`),
    tile('5xx responses', fmtPct(dashSum(m.s5) / req), `${fmtN(dashSum(m.s5))} responses`),
    tile('Cache hit ratio', fmtPct(hits / (hits + miss)), `${fmtN(dashSum(m.pass))} passed`),
    tile('Origin fetches', fmtN(dashSum(m.origin)), `${fmtPct(dashSum(m.origin) / req)} of requests`),
    tile('Bandwidth', fmtBytes(dashSum(m.bw)), `over ${fmtDur(secs)}`));
}

// ---------- before / after ----------
function dashSplit(g, acts) {
  const n = g.times.length;
  let t = D.split, label = '', approx = false;
  if (t == null) {
    const last = acts[acts.length - 1];
    if (!last) return null;
    t = last.at;
  }
  const act = acts.find((a) => Math.abs(a.at - t) < 1);
  if (act) { label = `${act.label.replace('≈', '')} went live`; approx = act.approx; } else label = 'the point picked on the chart';
  let idx = g.times.findIndex((x) => x + g.step > t); // first bucket containing t or after it
  if (idx < 0) idx = n;
  const after = g.times[idx] < t ? idx + 1 : idx; // skip the bucket that straddles t
  const len = Math.min(idx, n - after);
  return { t, label, approx, act, before: [idx - len, idx], after: [after, after + len], len };
}

function dashCompare(g, m, acts, sp) {
  const card = h('section', { class: 'card compare' });
  const opts = acts.slice().reverse().map((a) => h('option', { value: String(a.at), selected: sp && sp.act === a },
    `${a.label} · ${a.approx ? 'last updated' : 'activated'} ${fmtDate(new Date(a.at * 1000).toISOString())}`));
  if (D.splitPicked && sp && !sp.act) opts.unshift(h('option', { value: String(sp.t), selected: true }, `Point picked on a chart · ${fmtDate(new Date(sp.t * 1000).toISOString())}`));
  const sel = h('select', {
    'aria-label': 'Compare around', disabled: !opts.length,
    onchange: () => { D.split = Number(sel.value); D.splitPicked = false; dashDraw(); },
  }, opts.length ? opts : h('option', {}, 'No activation in this range'));
  card.append(h('div', { class: 'card-head' }, h('h2', {}, 'Before and after'), h('label', { class: 'inline-label' }, 'Compare around', sel)));
  if (!sp) {
    card.append(h('p', { class: 'sub wrap' }, 'No version was activated inside this range. Pick a longer range, or click any chart to compare before and after that point.'));
    return card;
  }
  if (sp.len < 2) {
    const recent = sp.t > g.times[g.times.length - 1] - 2 * g.step;
    card.append(h('p', { class: 'sub wrap' }, recent
      ? `${sp.act ? `${sp.act.label.replace('≈', '')} went live too recently to compare yet.` : 'This point is too recent to compare yet.'} Fastly's stats need a few more minutes. Turn on Live to watch it now.`
      : 'There is not enough data on both sides of this point. Pick a longer range.'));
    return card;
  }
  const mins = (sp.len * g.step) / 60;
  const win = ([lo, hi]) => {
    const req = dashSum(m.req, lo, hi), hits = dashSum(m.hits, lo, hi), miss = dashSum(m.miss, lo, hi);
    const blocked = dashSum(m.b403, lo, hi) + dashSum(m.b429, lo, hi);
    return {
      reqMin: req / mins, blockedMin: blocked / mins, blockedShare: blocked / req,
      s4: dashSum(m.s4, lo, hi) / req, s5: dashSum(m.s5, lo, hi) / req,
      originMin: dashSum(m.origin, lo, hi) / mins, originShare: dashSum(m.origin, lo, hi) / req,
      hit: hits / (hits + miss), bwMin: dashSum(m.bw, lo, hi) / mins,
    };
  };
  const b = win(sp.before), a = win(sp.after);
  const rel = (x, y) => (x > 0 ? (y - x) / x : y > 0 ? Infinity : 0);
  const arrow = (d) => (d > 0.0005 ? '▲ ' : d < -0.0005 ? '▼ ' : '');
  const rows = [
    ['Requests per minute', b.reqMin, a.reqMin, fmtRate, 'rel'],
    ['Blocked (403 + 429) per minute', b.blockedMin, a.blockedMin, fmtRate, 'rel'],
    ['Blocked share of requests', b.blockedShare, a.blockedShare, fmtPct, 'pp'],
    ['4xx share', b.s4, a.s4, fmtPct, 'pp'],
    ['5xx share', b.s5, a.s5, fmtPct, 'pp'],
    ['Origin fetches per minute', b.originMin, a.originMin, fmtRate, 'rel'],
    ['Origin fetches share of requests', b.originShare, a.originShare, fmtPct, 'pp'],
    ['Cache hit ratio', b.hit, a.hit, fmtPct, 'pp'],
    ['Bandwidth per minute', b.bwMin, a.bwMin, fmtBytes, 'rel'],
  ];
  card.append(h('p', { class: 'sub wrap' },
    `${fmtDur(sp.len * g.step)} before compared with ${fmtDur(sp.len * g.step)} after ${sp.label}`,
    sp.approx ? ' (time approximate: this token cannot read Fastly\'s event log, so the version\'s last-updated time is used. Click a chart to set the exact point.)' : '.',
    ' Traffic changes over the day, so shares are more reliable than raw rates.'));
  card.append(h('table', { class: 'cmp' },
    h('thead', {}, h('tr', {}, h('th', {}, ''), h('th', {}, 'Before'), h('th', {}, 'After'), h('th', {}, 'Change'))),
    h('tbody', {}, rows.map(([label, x, y, f, kind]) => {
      let change;
      if (kind === 'pp') { const d = (y - x) * 100; change = isFinite(d) ? `${arrow(d)}${d > 0 ? '+' : ''}${d.toFixed(Math.abs(d) >= 10 ? 1 : 2)} pts` : '—'; }
      else { const d = rel(x, y); change = d === Infinity ? '▲ new' : `${arrow(d)}${d > 0 ? '+' : ''}${(d * 100).toFixed(Math.abs(d) >= 0.1 ? 0 : 1)}%`; }
      return h('tr', {}, h('th', { scope: 'row' }, label), h('td', {}, f(x)), h('td', {}, f(y)), h('td', {}, change));
    }))));
  return card;
}

// ---------- charts ----------
// The SVG plot stretches to the card width (non-scaling strokes); axis
// labels, markers and the tooltip are HTML positioned in percent.
function dashChart(g, markers, { title, sub, series, pickable = true, hover = null }) {
  const n = g.times.length, W = 1000, H = 160;
  const { max, step } = niceScale(Math.max(...series.map((s) => Math.max(...s.values))));
  const x = (i) => (n > 1 ? (i / (n - 1)) * W : W / 2);
  const xt = (t) => (n > 1 ? ((t - g.times[0]) / (g.times[n - 1] - g.times[0])) * W : W / 2);
  const y = (v) => H - (v / max) * H;
  const pct = (px) => `${(px / W) * 100}%`;

  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', 'aria-hidden': 'true' });
  for (let v = 0; v <= max + step / 2; v += step) svg.append(svgEl('line', { class: v === 0 ? 'axis' : 'grid', x1: 0, x2: W, y1: y(v), y2: y(v) }));
  series.forEach((s, k) => {
    const d = s.values.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join('');
    if (s.area) svg.append(svgEl('path', { class: `area s${k + 1}`, d: `${d}L${x(n - 1)} ${H}L${x(0)} ${H}Z` }));
    svg.append(svgEl('path', { class: `line s${k + 1}`, d }));
  });
  const plot = h('div', { class: 'plot', tabIndex: 0 }, svg);
  for (const a of markers.acts) {
    svg.append(svgEl('line', { class: 'marker' + (a.approx ? ' approx' : ''), x1: xt(a.at), x2: xt(a.at), y1: 0, y2: H }));
  }
  let lastLabel = -1e9;
  for (const a of markers.acts) { // label each marker unless it would overlap the previous one
    const px = xt(a.at);
    if (px - lastLabel < 40) continue;
    lastLabel = px;
    plot.append(h('span', { class: 'mk' + (a.approx ? ' approx' : ''), style: `left:${pct(px)}`, title: `${a.label} ${a.approx ? 'last updated' : 'activated'} ${fmtDate(new Date(a.at * 1000).toISOString())}` }, a.label));
  }
  if (markers.split != null) svg.append(svgEl('line', { class: 'split', x1: xt(markers.split), x2: xt(markers.split), y1: 0, y2: H }));
  const cross = svgEl('line', { class: 'cross', x1: 0, x2: 0, y1: 0, y2: H, visibility: 'hidden' });
  svg.append(cross);

  const tip = h('div', { class: 'tip', hidden: true });
  plot.append(tip);
  let at = -1;
  const show = (i) => {
    at = Math.max(0, Math.min(n - 1, i));
    cross.setAttribute('x1', x(at)); cross.setAttribute('x2', x(at)); cross.setAttribute('visibility', 'visible');
    clear(tip).append(...[
      h('div', { class: 'tip-time' }, fmtWhen(g.times[at], g.step)),
      ...series.map((s, k) => h('div', { class: 'tip-row' }, h('span', { class: `key s${k + 1}` }), h('strong', {}, fmtN(s.values[at])), h('span', {}, s.label))),
      pickable && h('div', { class: 'tip-hint' }, 'Click to compare before and after this point'),
    ].filter(Boolean));
    tip.hidden = false;
    const left = x(at) / W > 0.6;
    tip.style.left = left ? '' : `calc(${pct(x(at))} + 10px)`;
    tip.style.right = left ? `calc(${100 - (x(at) / W) * 100}% + 10px)` : '';
  };
  const hide = () => { cross.setAttribute('visibility', 'hidden'); tip.hidden = true; };
  const idxAt = (e) => { const r = plot.getBoundingClientRect(); return Math.round(((e.clientX - r.left) / r.width) * (n - 1)); };
  const pick = (i) => { if (!pickable) return; D.split = g.times[i]; D.splitPicked = true; dashDraw(); };
  plot.addEventListener('pointermove', (e) => { const i = idxAt(e); show(i); if (hover) hover.at = (n - 1 - i); });
  plot.addEventListener('pointerleave', () => { hide(); if (hover) hover.at = null; });
  plot.addEventListener('click', (e) => pick(Math.max(0, Math.min(n - 1, idxAt(e)))));
  plot.addEventListener('blur', hide);
  plot.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); show((at < 0 ? n - 1 : at) + (e.key === 'ArrowLeft' ? -1 : 1) * (e.shiftKey ? 10 : 1)); }
    else if (e.key === 'Enter' && at >= 0) pick(at);
    else if (e.key === 'Escape') hide();
  });

  const yAxis = h('div', { class: 'y-axis', 'aria-hidden': 'true' });
  for (let v = 0; v <= max + step / 2; v += step) yAxis.append(h('span', { style: `top:${(1 - v / max) * 100}%` }, fmtN(v)));
  const xAxis = h('div', { class: 'x-axis', 'aria-hidden': 'true' });
  for (const [t, label] of dashTicks(g.times[0], g.times[n - 1])) {
    const px = xt(t);
    xAxis.append(h('span', { style: `left:${pct(px)}`, class: px < 40 ? 'first' : px > W - 40 ? 'last' : '' }, label));
  }
  if (hover && hover.at != null) show(n - 1 - hover.at); // keep the readout while live data redraws
  const totals = series.map((s) => dashSum(s.values));
  plot.setAttribute('role', 'img');
  plot.setAttribute('aria-label', `${title}: ${series.map((s, k) => `${s.label} ${fmtN(totals[k])} in total, peak ${fmtN(Math.max(...s.values))} per ${g.step === 60 ? 'minute' : g.step === 3600 ? 'hour' : 'day'}`).join('; ')}. Use the arrow keys to read values.`);

  const legend = series.length > 1
    ? h('ul', { class: 'legend' }, series.map((s, k) => h('li', {}, h('span', { class: `key s${k + 1}` }), s.label, h('span', { class: 'sub' }, fmtN(totals[k])))))
    : h('span', { class: 'sub' }, `${fmtN(totals[0])} in total`);
  const tableBox = h('div', { class: 'data-table', hidden: true });
  const tableBtn = h('button', {
    type: 'button', class: 'small ghost', 'aria-expanded': 'false',
    onclick: () => {
      const open = tableBox.hidden;
      tableBox.hidden = !open;
      tableBtn.setAttribute('aria-expanded', String(open));
      tableBtn.textContent = open ? 'Hide table' : 'Table';
      if (open && !tableBox.firstChild) {
        tableBox.append(h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, 'Time'), series.map((s) => h('th', {}, s.label)))),
          h('tbody', {}, g.times.map((t, i) => h('tr', {}, h('td', {}, fmtWhen(t, g.step)), series.map((s) => h('td', {}, dashNF.format(Math.round(s.values[i])))))).reverse())));
      }
    },
  }, 'Table');
  return h('section', { class: 'card chart' },
    h('div', { class: 'card-head' }, h('h2', {}, title), h('span', { class: 'grow' }), tableBtn),
    sub && h('p', { class: 'sub wrap' }, sub),
    legend,
    h('div', { class: 'chart-body' }, yAxis, plot),
    xAxis, tableBox);
}

function sparkline(values) {
  const n = values.length, W = 120, H = 24, max = Math.max(1, ...values);
  const d = values.map((v, i) => `${i ? 'L' : 'M'}${((i / Math.max(1, n - 1)) * W).toFixed(1)} ${(H - (v / max) * H).toFixed(1)}`).join('');
  return svgEl('svg', { class: 'spark', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', 'aria-hidden': 'true' }, svgEl('path', { d }));
}

// ---------- rule map ----------
function dashRules(g) {
  const card = h('section', { class: 'card rules' });
  card.append(h('div', { class: 'card-head' }, h('h2', {}, D.rules && D.rules.version ? `Rules in active v${D.rules.version} and their status codes` : 'Rules and their status codes')));
  card.append(h('p', { class: 'sub wrap' },
    'Fastly counts responses per status code, not per rule. A rule\'s count is every response with its code in this range, including any your origin sent. ',
    'To count a rule on its own, give it a status code no other rule uses (Fastly counts 400, 401, 403, 404, 406, 416 and 429 separately).'));
  const R = D.rules;
  if (!R) { card.append(h('div', { class: 'spin' }, 'Reading snippets…')); return card; }
  if (R.error) { card.append(h('div', { class: 'banner err' }, R.error)); return card; }
  if (!R.version) { card.append(h('p', { class: 'sub' }, 'This service has no active version.')); return card; }
  if (!R.rules.length) { card.append(h('p', { class: 'sub wrap' }, 'No snippet in the active version returns its own status code (no `error NNN` or `resp.status = NNN`).')); return card; }
  const byCode = new Map();
  for (const r of R.rules) for (const c of r.codes) byCode.set(c, [...(byCode.get(c) || []), r.name]);
  const field = (c) => (DASH_TRACKED.has(c) ? { key: 'status_' + c, exact: true } : c >= 100 && c < 600 ? { cls: `${Math.floor(c / 100)}xx`, exact: false } : null);
  const tbody = h('tbody');
  for (const r of R.rules) {
    const cells = r.codes.map((c) => {
      const f = field(c);
      const values = f ? dashSeries(g, (row) => (f.key ? dn(row, f.key) : dcls(row, f.cls))) : null;
      const others = byCode.get(c).filter((x) => x !== r.name);
      const notes = [];
      if (!f) notes.push('internal code: what the client gets depends on vcl_error');
      else if (!f.exact) notes.push(`not counted on its own: the count is all of ${f.cls}`);
      if (others.length) notes.push(`shared with ${others.map((x) => `"${x}"`).join(', ')}`);
      return { c, values, notes };
    });
    cells.forEach((cell, i) => {
      tbody.append(h('tr', {},
        i === 0 && h('th', { scope: 'row', rowSpan: cells.length },
          h('button', { class: 'link', onclick: () => dashOpenSnippet(R.version, r.name) }, r.name),
          h('div', { class: 'sub' }, `vcl_${r.type}`, r.dynamic ? ' · dynamic' : '')),
        h('td', {}, h('span', { class: 'badge' + (cell.notes.length ? ' warn' : ' info') }, String(cell.c))),
        h('td', { class: 'num' }, cell.values ? fmtN(dashSum(cell.values)) : '—'),
        h('td', {}, cell.values ? sparkline(cell.values) : null),
        h('td', { class: 'sub wrap' }, cell.notes.join('; ') || 'counted on its own')));
    });
  }
  card.append(h('table', { class: 'rule-table' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Rule'), h('th', {}, 'Code'), h('th', {}, 'Count in range'), h('th', {}, 'Over time'), h('th', {}, 'Notes'))), tbody));
  if (R.silent) card.append(h('p', { class: 'sub' }, `${R.silent} other snippet(s) return no status code of their own.`));
  return card;
}

// ---------- security products ----------
const SEC_STATUS = {
  enabled: ['ok', 'On'], not_enabled: ['', 'Off'], no_access: ['warn', 'No access'], error: ['err', 'Error'],
};
function secChip(st) {
  const [cls, label] = SEC_STATUS[st] || ['', st || '?'];
  return h('span', { class: 'badge ' + cls }, label);
}
const looksLikeTime = (v) => typeof v === 'string' && /^\d{4}-\d\d-\d\dT/.test(v);
// A small table of scalar records whose field names Fastly does not fully document.
function secTable(rows, prefer) {
  const keys = [...new Set([...prefer.filter((k) => rows.some((r) => k in r)), ...rows.flatMap((r) => Object.keys(r))])]
    .filter((k) => k !== 'service_id' && k !== 'id').slice(0, 7);
  return h('div', { class: 'table-wrap' }, h('table', { class: 'rule-table' },
    h('thead', {}, h('tr', {}, keys.map((k) => h('th', {}, k.replace(/_/g, ' '))))),
    h('tbody', {}, rows.map((r) => h('tr', {}, keys.map((k) => h('td', {}, r[k] == null ? '' : looksLikeTime(r[k]) ? fmtDate(r[k]) : String(r[k]))))))));
}

function dashSecurity(g) {
  const card = h('section', { class: 'card security' });
  const sec = D.sec;
  card.append(h('div', { class: 'card-head' }, h('h2', {}, 'Security products'),
    h('span', { class: 'sub' }, sec && sec.checked_at ? `checked ${fmtDate(sec.checked_at)}` : '')));
  if (!sec) { card.append(h('div', { class: 'spin' }, 'Checking…')); return card; }
  if (sec.error) { card.append(h('div', { class: 'banner err' }, 'Could not check security products: ' + sec.error)); return card; }
  const row = (name, st, ...detail) => h('li', {}, h('div', { class: 'sec-head' }, secChip(st), h('strong', {}, name)), ...detail);
  const why = (p) => p.msg && h('div', { class: 'sub wrap' }, p.msg);
  const ul = h('ul', { class: 'sec-list' });

  // Next-Gen WAF: the product on this service, or the legacy edge integration.
  const ng = sec.ngwaf || {}, legacy = ng.legacy_edge || {};
  const ngDetail = [];
  if (ng.status === 'enabled') {
    const cfg = ng.config || {}, ws = ng.workspace || {}, wd = ws.data || {};
    const ramp = cfg.traffic_ramp ?? cfg['configuration.traffic_ramp'];
    ngDetail.push(h('div', { class: 'wrap' }, ws.status === 'ok'
      ? `Workspace "${wd.name || cfg.workspace_id}" in ${wd.mode || '?'} mode${ramp != null ? `, inspecting ${ramp}% of requests` : ''}.`
      : `Enabled${ramp != null ? ` for ${ramp}% of requests` : ''}, but this token cannot read its workspace${ws.msg ? ` (${ws.msg})` : ''}.`));
    const ev = ng.events || {};
    if (ev.status === 'ok' && ev.data.length) {
      ngDetail.push(h('div', { class: 'sub' }, 'Flagged sources, last 7 days:'), secTable(ev.data.map((e) => ({
        ...e, signals: Object.keys(e).filter((k) => k.startsWith('reasons.')).map((k) => `${k.slice(8)} ${e[k]}`).join(', '),
      })).map((e) => Object.fromEntries(Object.entries(e).filter(([k]) => !k.startsWith('reasons.')))), ['source', 'country', 'signals', 'request_count', 'action', 'created_at', 'expires_at']));
    } else if (ev.status === 'ok') ngDetail.push(h('div', { class: 'sub' }, 'No flagged sources in the last 7 days.'));
    else if (ev.status) ngDetail.push(h('div', { class: 'sub wrap' }, `Events: ${SEC_STATUS[ev.status] ? SEC_STATUS[ev.status][1] : ev.status}${ev.msg ? ` (${ev.msg})` : ''}`));
  }
  if (legacy.detected) {
    const found = [...(legacy.snippets || []), legacy.dictionary].filter(Boolean).join(', ');
    ngDetail.push(h('div', { class: 'wrap' },
      'Runs through the Next-Gen WAF edge integration (found in active v', String(legacy.version), `: ${found}). `,
      legacy.enabled != null ? [`Edge_Security "Enabled" = ${legacy.enabled}: `, h('strong', {}, `${legacy.enabled}% of requests are sent to the WAF`), '. '] : '',
      'Its rules, signals and blocked requests live in the Signal Sciences dashboard, which a Fastly token cannot read. Ask Upsun for access to see them. ',
      legacy.dictionary && h('button', { class: 'link', onclick: () => dashOpenDict(legacy.version, legacy.dictionary) }, `Open ${legacy.dictionary}`)));
  }
  if (!ngDetail.length) {
    ngDetail.push(h('div', { class: 'wrap' }, ng.status === 'not_enabled' ? 'Not enabled on this service, and no edge integration found.'
      : ng.status === 'no_access' ? 'This token cannot check it.' : 'Could not check.'), why(ng));
  }
  ul.append(row('Next-Gen WAF', legacy.detected && ng.status !== 'enabled' ? 'enabled' : ng.status, ...ngDetail));

  // Bot Management.
  const bot = sec.bot_management || {};
  ul.append(row('Bot Management', bot.status,
    h('div', { class: 'wrap' }, bot.status === 'enabled'
      ? `Enabled. ContentGuard (pre-cache bot detection) is ${(bot.config || {}).contentguard || 'unknown'}.`
      : bot.status === 'not_enabled' ? 'Not enabled on this service. The bot-rule templates and IP lists are the alternative.' : 'This token cannot check it.'),
    bot.status !== 'enabled' && bot.status !== 'not_enabled' && why(bot)));

  // DDoS Protection: mode, events, and the log-mode counter from the stats.
  const dd = sec.ddos_protection || {};
  const preview = dashSum(dashSeries(g, (r) => dn(r, 'ddos_protection_requests_detect_preview_count')));
  const mode = (dd.config || {}).mode ?? (dd.config || {})['configuration.mode'];
  const ddDetail = [h('div', { class: 'wrap' }, dd.status === 'enabled'
    ? (mode === 'block' ? 'Mode: block. Detected attack traffic is mitigated.'
      : mode === 'log' ? ['Mode: ', h('strong', {}, 'log'), '. Attacks are detected and recorded, but not blocked.']
        : `Enabled, mode ${mode || 'unknown'}.`)
    : dd.status === 'not_enabled' ? 'Not enabled on this service.' : 'This token cannot check the product settings.')];
  if (preview > 0) ddDetail.push(h('div', { class: 'wrap' }, `In this range Fastly counted ${fmtN(preview)} requests as attack traffic without blocking them (log mode).`));
  const ev = dd.events || {};
  if (ev.status === 'ok' && ev.data.length) ddDetail.push(h('div', { class: 'sub' }, 'Attacks, last 30 days:'), secTable(ev.data, ['started_at', 'ended_at', 'max_rps', 'action']));
  else if (ev.status === 'ok') ddDetail.push(h('div', { class: 'sub' }, 'No attack events in the last 30 days.'));
  else if (ev.status) ddDetail.push(h('div', { class: 'sub wrap' }, `Attack events: ${SEC_STATUS[ev.status] ? SEC_STATUS[ev.status][1] : ev.status}${ev.msg ? ` (${ev.msg})` : ''}`));
  if (dd.status !== 'enabled' && dd.status !== 'not_enabled') ddDetail.push(why(dd));
  ul.append(row('DDoS Protection', dd.status, ...ddDetail));

  card.append(ul);
  return card;
}

async function dashOpenDict(version, name) {
  S.view = 'snippets';
  store.set('view', S.view);
  await guarded(() => selectVersion(version, 'dict:' + name));
  S.tab = 'editor';
  renderView();
  renderTab();
}

async function dashOpenSnippet(version, name) {
  S.view = 'snippets';
  store.set('view', S.view);
  await guarded(() => selectVersion(version, name));
  S.tab = 'editor';
  renderView();
  renderTab();
}

// ---------- live ----------
function dashStartLive() {
  if (D.liveRunning || !S.sid) return;
  if (D.liveKey !== dashSvcKey()) { D.liveData = new Map(); D.liveEnd = 0; }
  D.liveKey = dashSvcKey();
  D.liveGen++;
  dashLiveLoop(D.liveGen);
}
function dashStopLive() { D.liveGen++; D.liveRunning = false; }

async function dashLiveLoop(gen) {
  D.liveRunning = true;
  const key = dashSvcKey(), path = svc() + '/realtime/';
  let ts = D.liveEnd ? String(D.liveEnd) : 'h', fails = 0;
  try {
    while (D.live && gen === D.liveGen && dashSvcKey() === key) {
      if (document.hidden || S.view !== 'traffic') return; // resumed on visibilitychange / renderDashboard
      const started = Date.now();
      try {
        const r = await api('GET', path + ts);
        if (gen !== D.liveGen) return;
        fails = 0;
        D.liveErr = '';
        for (const d of r.Data || []) D.liveData.set(d.recorded, d.aggregated || {});
        if (r.Timestamp) { ts = String(r.Timestamp); D.liveEnd = r.Timestamp; }
        D.liveDelay = r.AggregateDelay || 0;
        for (const t of D.liveData.keys()) if (t <= D.liveEnd - 300) D.liveData.delete(t);
      } catch (e) {
        if (gen !== D.liveGen) return;
        fails++;
        D.liveErr = e.message;
        if (fails >= 3) { D.live = false; dashDrawLive(); toast('Live view stopped: ' + e.message, 'err'); dashDraw(); return; }
        dashDrawLive();
        await dashSleep(5000);
        continue;
      }
      dashDrawLive();
      await dashSleep(Math.max(0, 1000 - (Date.now() - started)));
    }
  } finally {
    if (gen === D.liveGen) D.liveRunning = false;
  }
}

function dashDrawLive() {
  const box = D.liveBox;
  if (!box || !box.isConnected) return;
  box.hidden = !D.live;
  if (!D.live) return;
  clear(box);
  const end = D.liveEnd;
  const head = h('div', { class: 'card-head' }, h('h2', {}, h('span', { class: 'live-dot on', 'aria-hidden': 'true' }), 'Live · last 5 minutes'),
    h('span', { class: 'sub' }, end ? `per second · Fastly's data runs ~${D.liveDelay || 0} s behind` : 'waiting for data…'));
  box.append(head);
  if (D.liveErr) box.append(h('div', { class: 'banner err' }, D.liveErr));
  if (!end) return;
  // Window rates over the last 60 seconds: divide by the window, not by
  // the number of samples (Fastly omits seconds without traffic).
  let req = 0, blocked = 0, origin = 0, s5 = 0;
  for (const [t, a] of D.liveData) {
    if (t <= end - 60) continue;
    req += dn(a, 'requests') + dn(a, 'compute_requests');
    blocked += dn(a, 'status_403') + dn(a, 'status_429');
    origin += dn(a, 'origin_fetches');
    s5 += a.all_status_5xx != null ? dn(a, 'all_status_5xx') : dn(a, 'status_5xx');
  }
  const tile = (label, v, sub) => h('div', { class: 'kpi' }, h('div', { class: 'kpi-label' }, label), h('div', { class: 'kpi-value' }, v), h('div', { class: 'sub' }, sub));
  box.append(h('div', { class: 'kpis' },
    tile('Requests', `${fmtRate(req / 60)}/s`, 'last 60 s'),
    tile('Blocked (403 + 429)', `${fmtRate(blocked / 60)}/s`, req ? `${fmtPct(blocked / req)} of requests` : '—'),
    tile('Origin fetches', `${fmtRate(origin / 60)}/s`, req ? `${fmtPct(origin / req)} of requests` : '—'),
    tile('5xx', `${fmtRate(s5 / 60)}/s`, req ? `${fmtPct(s5 / req)} of requests` : '—')));
  const first = Math.max(end - 299, Math.min(...D.liveData.keys(), end));
  const times = [], rows = [];
  for (let t = first; t <= end; t++) { times.push(t); rows.push(D.liveData.get(t) || {}); }
  if (times.length < 2) return;
  const g = { step: 1, times, rows };
  box.append(dashChart(g, { acts: [], split: null }, {
    title: 'Per second', pickable: false, hover: D.liveHover,
    series: [
      { label: 'Requests', values: rows.map((a) => dn(a, 'requests') + dn(a, 'compute_requests')) },
      { label: 'Blocked (403 + 429)', values: rows.map((a) => dn(a, 'status_403') + dn(a, 'status_429')) },
      { label: 'Origin fetches', values: rows.map((a) => dn(a, 'origin_fetches')) },
    ],
  }));
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && D.live && S.view === 'traffic' && !D.liveRunning) dashStartLive();
});
