'use strict';

// ---------- Threats page ----------
// What Next-Gen WAF recorded on the selected service in a recent window,
// grouped by User-Agent, path, IP, network, country, signal and status and
// compared with the window before it (backend/threats.go). Services without a
// readable NGWAF workspace (e.g. on Upsun's managed Fastly) can be linked to
// an Upsun project instead; its HTTP metrics give the same top lists for
// requests that reached the application (backend/upsun.go). Rows can be ticked
// to draft a blocking snippet, and "Make LLM prompt" builds a prompt to paste
// into an LLM. The app itself contacts no LLM.
//
// Loaded before app.js; everything here runs only when called from there.

const T = {
  win: null, key: null, data: null, err: '', loading: false, loadedAt: 0,
  auto: false, timer: null,
  sel: {},          // dimension -> Set of ticked keys
  workspaces: null, // picker list, when the product config names no workspace
};
const THREAT_WINDOWS = [['15m', '15 min'], ['1h', '1 hour'], ['6h', '6 hours'], ['24h', '24 hours']];
const THREAT_DIMS = {
  ua: { label: 'User-Agents', one: 'User-Agent', block: true },
  path: { label: 'Paths', one: 'Path', block: true },
  ip: { label: 'Client IPs', one: 'IP', block: true },
  net: { label: 'Networks', one: 'Network', block: true },
  country: { label: 'Countries', one: 'Country', block: true },
  signal: { label: 'Signals', one: 'Signal' },
  status: { label: 'Response codes', one: 'Status' },
  host: { label: 'Hosts', one: 'Host' },
};
const THREAT_CODES = [['', 'All'], ['4xx', '4xx'], ['404', '404'], ['403', '403'], ['429', '429'], ['5xx', '5xx']];
const THREAT_AUTO_MS = 60000;

const threatSvcKey = () => `${S.aid}|${S.sid}`;
const threatWsKey = () => `threats-ws:${S.aid}:${S.sid}`;
const threatSrcKey = () => `threats-src:${S.aid}:${S.sid}`;
const threatCodes = () => store.get('threats-codes') || '';
function threatWin() {
  if (!T.win) T.win = store.get('threats-window') || '1h';
  return THREAT_WINDOWS.some(([id]) => id === T.win) ? T.win : '1h';
}
function threatQuery(extra = {}) {
  const q = new URLSearchParams({ window: threatWin(), ...extra });
  const ws = store.get(threatWsKey());
  if (ws) q.set('workspace', ws);
  const src = store.get(threatSrcKey());
  if (src) q.set('source', src);
  if (threatCodes()) q.set('codes', threatCodes());
  return q.toString();
}
const threatSelCount = () => Object.values(T.sel).reduce((n, s) => n + s.size, 0);

async function renderThreats(force) {
  const root = $('#threats');
  if (!S.aid || !S.sid) {
    threatsAuto(false);
    clear(root).append(h('div', { class: 'placeholder' }, S.aid ? 'Select a service to see recent attack traffic on it.' : 'Add an account and pick a service.'));
    return;
  }
  const key = `${threatSvcKey()}|${threatWin()}|${store.get(threatWsKey()) || ''}|${store.get(threatSrcKey()) || ''}|${threatCodes()}`;
  if (T.key && !T.key.startsWith(threatSvcKey() + '|')) { T.sel = {}; T.workspaces = null; }
  if (force || T.key !== key || !T.data || Date.now() - T.loadedAt > THREAT_AUTO_MS) {
    if (T.key !== key) T.data = null;
    T.key = key; T.err = ''; T.loading = true;
    threatsDraw();
    try {
      const d = await api('GET', svc() + '/threats?' + threatQuery(force ? { fresh: '1' } : {}));
      if (T.key !== key) return;
      T.data = d;
      T.loadedAt = Date.now();
    } catch (e) {
      if (T.key !== key) return;
      T.err = e.message;
    }
    T.loading = false;
  }
  if (S.view === 'threats') threatsDraw();
  threatsAuto(T.auto);
}

// Auto-refresh while the page is shown and the window is visible.
function threatsAuto(on) {
  T.auto = on;
  clearInterval(T.timer);
  T.timer = null;
  if (!on) return;
  T.timer = setInterval(() => {
    if (S.view !== 'threats' || document.hidden || T.loading || document.querySelector('dialog[open]')) return;
    renderThreats(false);
  }, THREAT_AUTO_MS / 4);
}

function threatsDraw() {
  const root = $('#threats');
  const top = root.scrollTop;
  clear(root);
  requestAnimationFrame(() => { root.scrollTop = top; });
  const a = acct(), d = T.data;
  const winSeg = h('span', { class: 'seg', role: 'group', 'aria-label': 'Time window' },
    THREAT_WINDOWS.map(([id, label]) => h('button', {
      type: 'button', class: id === threatWin() ? 'on' : '', 'aria-pressed': String(id === threatWin()),
      onclick: () => { T.win = id; store.set('threats-window', id); renderThreats(false); },
    }, label)));
  const auto = h('input', { type: 'checkbox', checked: T.auto, onchange: (e) => threatsAuto(e.target.checked) });
  const ready = d && !d.unavailable;
  const upsun = ready && d.source === 'upsun';
  const seg = (label, items, curId, pick) => h('span', { class: 'seg', role: 'group', 'aria-label': label },
    items.map(([id, text]) => h('button', { type: 'button', class: id === curId ? 'on' : '', 'aria-pressed': String(id === curId), onclick: () => pick(id) }, text)));
  const srcSeg = d && (d.sources || []).length > 1 && seg('Data source', [['ngwaf', 'Next-Gen WAF'], ['upsun', 'Upsun']], d.source,
    (id) => { store.set(threatSrcKey(), id === 'ngwaf' ? '' : id); renderThreats(false); });
  // Also shown when Upsun failed, so a filter Upsun chokes on can be undone.
  const codeSeg = d && d.source === 'upsun' && seg('Response codes', THREAT_CODES, threatCodes(), (id) => { store.set('threats-codes', id || null); renderThreats(false); });
  root.append(h('div', { class: 'title-row' },
    h('h1', {}, 'Threats'), h('span', { class: 'sub' }, `${a ? a.name : ''} › ${svcName()}`),
    h('span', { class: 'spacer' }),
    h('button', { type: 'button', class: 'small', disabled: T.loading, onclick: (e) => guarded(() => renderThreats(true), e.currentTarget) }, 'Refresh')));
  root.append(h('div', { class: 'toolbar dash-toolbar' }, srcSeg || null, winSeg, codeSeg || null,
    h('label', { class: 'check', title: 'Reload every minute while this page is open' }, auto, 'Auto-refresh'),
    h('span', { class: 'sub' }, T.loading ? 'Loading…' : T.loadedAt && ready ? 'Updated ' + new Date(T.loadedAt).toLocaleTimeString() : ''),
    h('span', { class: 'spacer' }),
    h('button', { type: 'button', disabled: !ready, title: 'Build a prompt to paste into ChatGPT, Claude or a local model', onclick: () => openThreatPrompt() }, 'Make LLM prompt…')));
  if (T.err) root.append(h('div', { class: 'banner err' }, 'Could not load threats: ' + T.err));
  if (!d) { if (T.loading) root.append(h('div', { class: 'spin' }, 'Loading…')); return; }
  if (d.unavailable) { root.append(threatUnavailable(d)); return; }

  const body = h('div', { class: 'dash-body' + (T.loading ? ' stale' : '') });
  root.append(body);
  body.append(upsun ? threatUpsunSummary(d) : threatSummary(d));
  if (d.unusual.length) body.append(threatTableCard('Unusual now', 'New since the previous window, or at least three times as frequent.', d.unusual, null, upsun));
  else if (d.prev_note) body.append(h('div', { class: 'banner info' }, 'Nothing is marked unusual: there is no previous window to compare with.'));
  else body.append(h('div', { class: 'banner ok' }, 'Nothing unusual: no User-Agent, path, network or country rose sharply compared with the previous window.'));
  body.append(h('div', { class: 'threat-grid' },
    ['ua', 'path', 'net', 'ip', 'country', 'signal', 'status', 'host'].map((dim) => (d.top[dim] || []).length
      ? threatTableCard(THREAT_DIMS[dim].label, '', d.top[dim], dim, upsun) : null)));
  body.append(...[threatEvents(d), threatSampleCard(d)].filter(Boolean));
  root.append(threatActionBar());
}

function threatUnavailable(d) {
  const box = h('div', { class: 'card' },
    h('div', { class: 'banner info' }, h('span', { class: 'grow' }, d.unavailable)),
    h('p', { class: 'sub wrap' }, d.reason === 'legacy_edge'
      ? (d.can_pick
        ? 'If the site is hosted on Upsun, link its Upsun project below: Upsun\'s HTTP metrics show the top User-Agents, paths and IPs that reached the site. If the site was moved to the Fastly control panel instead, pick its Next-Gen WAF workspace.'
        : 'Its Signal Sciences data is out of reach, but if the site is hosted on Upsun, link its Upsun project below: Upsun\'s HTTP metrics show the top User-Agents, paths and IPs that reached the site.')
        + ' The Traffic page still shows status code spikes such as 403, 404 and 429.'
      : 'This page reads the requests Next-Gen WAF records (only requests it tagged with a signal). Without Next-Gen WAF, the Traffic page still shows status code spikes such as 403, 404 and 429.'));
  const picked = store.get(threatWsKey());
  if (picked) {
    box.append(h('div', { class: 'toolbar' }, h('span', { class: 'sub' }, 'Using workspace ', h('code', {}, picked), ' picked by hand.'),
      h('button', { class: 'small', onclick: () => { store.set(threatWsKey(), ''); renderThreats(false); } }, 'Forget it')));
  }
  if (d.reason === 'upsun_error' && threatCodes()) {
    const f = (THREAT_CODES.find(([id]) => id === threatCodes()) || [])[1] || threatCodes();
    box.append(h('div', { class: 'toolbar' }, h('span', { class: 'sub wrap' }, `This failed with the ${f} response code filter. Upsun may not answer that filter: pick All above, or`),
      h('button', { class: 'small', onclick: () => { store.set('threats-codes', null); renderThreats(false); } }, 'Show all codes')));
  }
  if (d.upsun) box.append(threatUpsunOffer(d));
  if (d.can_pick && d.source !== 'upsun') {
    const list = T.workspaces && T.workspaces.list;
    if (T.workspaces && T.workspaces.err) {
      box.append(h('div', { class: 'sub wrap' }, 'Next-Gen WAF workspaces of this token: ' + T.workspaces.err));
    } else if (list && !list.length) {
      box.append(h('div', { class: 'sub wrap' }, 'This token sees no Next-Gen WAF workspaces in the Fastly control panel.'));
    } else {
      const sel = h('select', { 'aria-label': 'Next-Gen WAF workspace' }, h('option', { value: '' }, list ? 'Pick a workspace…' : 'Loading workspaces…'),
        (list || []).map((w) => h('option', { value: w.id }, `${w.name || w.id} (${w.mode || '?'})`)));
      sel.addEventListener('change', () => { if (sel.value) { store.set(threatWsKey(), sel.value); renderThreats(false); } });
      box.append(h('div', { class: 'toolbar' }, h('span', { class: 'sub wrap' }, 'If this service sends traffic to a workspace the product settings do not name (for example a site moved from Signal Sciences), pick it:'), sel));
    }
    if (!T.workspaces) {
      api('GET', svc() + '/threats/workspaces').then((r) => {
        T.workspaces = r.status === 'ok' ? { list: r.workspaces || [] }
          : { err: r.status === 'no_access' ? 'this token may not list them' + (r.msg ? ` (${r.msg})` : '') + '.' : (r.msg || r.status) };
      }).catch((e) => { T.workspaces = { err: e.message }; })
        .finally(() => { if (S.view === 'threats' && T.data && T.data.unavailable) threatsDraw(); });
    }
  }
  return box;
}

// ---------- Upsun ----------
function threatUpsunSummary(d) {
  const u = d.upsun || {};
  const delta = (cur, prev) => {
    if (d.prev_note) return '';
    if (!prev) return cur ? 'none in the previous window' : '';
    const pct = Math.round((cur - prev) / prev * 100);
    return `${pct >= 0 ? '+' : ''}${pct}% vs previous (${fmtN(prev)})`;
  };
  const tile = (label, v, sub) => h('div', { class: 'kpi' }, h('div', { class: 'kpi-label' }, label), h('div', { class: 'kpi-value' }, v), h('div', { class: 'sub' }, sub));
  const card = h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Upsun HTTP metrics ', h('strong', {}, ' ' + u.project + ' / ' + u.environment)),
      u.environment_type && h('span', { class: 'badge' }, u.environment_type),
      S.canManage && h('button', { class: 'link', onclick: () => openUpsunLink() }, 'change link'),
      h('span', { class: 'grow' }),
      h('span', { class: 'sub' }, 'Requests that reached the site on Upsun. Cache hits and requests Fastly blocked are not counted.')),
    h('div', { class: 'kpis' },
      tile(u.codes ? `Requests (${u.codes})` : 'Requests', fmtN(d.total), delta(d.total, d.prev_total)),
      tile('4xx and 5xx responses', fmtN(d.blocked), d.total ? fmtPct(d.blocked / d.total) + ' of requests' : ''),
      tile('Unusual items', fmtN(d.unusual.length), 'new or 3× the previous window'),
      tile('Kept by Upsun', `${u.retention_hours || '?'} h`, 'longer windows cannot be compared')),
    threatTimeline(d));
  if (d.truncated) card.append(h('div', { class: 'banner info' }, 'Some lists reached Upsun\'s limit of 300 entries, so rarer values are not listed and are not marked "new".'));
  if (d.prev_note) card.append(h('div', { class: 'banner info' }, d.prev_note));
  return card;
}

// The Upsun part of the "no data" box: link the service, or say who can.
function threatUpsunOffer(d) {
  const u = d.upsun;
  const wrap = h('div', { class: 'toolbar' });
  if (u.linked) {
    wrap.append(h('span', { class: 'sub wrap' }, 'Linked to Upsun project ', h('code', {}, u.link.project), ' / ', h('code', {}, u.link.environment), '.'));
    if (u.can_manage) wrap.append(h('button', { class: 'small', onclick: () => openUpsunLink() }, 'Change link…'));
  } else if (u.can_manage) {
    wrap.append(h('button', { class: 'primary', onclick: () => openUpsunLink() }, 'Link an Upsun project…'),
      h('span', { class: 'sub wrap' }, 'Uses an Upsun API token and shows Upsun\'s top User-Agents, paths and IPs for this service.'));
  } else {
    wrap.append(h('span', { class: 'sub wrap' }, 'If the site is hosted on Upsun, someone who can manage accounts can link this service to its Upsun project.'));
  }
  return wrap;
}

async function openUpsunLink() {
  let info;
  try { info = await api('GET', svc() + '/upsun'); } catch (e) { toast(e.message, 'err'); return; }
  const tok = info.token || {};
  const link = info.link || {};
  const tokenIn = h('input', { type: 'password', autocomplete: 'off', spellcheck: false, placeholder: 'Upsun API token', 'aria-label': 'Upsun API token' });
  const tokenRow = h('label', { class: 'f', hidden: tok.configured }, 'Upsun API token', tokenIn,
    h('span', { class: 'sub wrap' }, `Create one in the Upsun console under Account settings › API tokens. It is checked with Upsun, kept in ${S.vault || 'the token store'}, never shown again, and used for every linked service.`));
  const replace = tok.configured && !tok.from_env && h('button', { type: 'button', class: 'link', onclick: (e) => { tokenRow.hidden = false; e.currentTarget.remove(); tokenIn.focus(); } }, 'replace');
  const project = h('input', { type: 'text', value: link.project || '', spellcheck: false, placeholder: 'e.g. lye55w6qec4vu', 'aria-label': 'Upsun project ID' });
  const envIn = h('input', { type: 'text', value: link.environment || '', spellcheck: false, placeholder: 'empty = the default branch', 'aria-label': 'Upsun environment' });
  const body = h('div', { class: 'form' },
    h('p', { class: 'sub wrap' }, `Link ${svcName()} to the Upsun project behind it. The Threats page then reads Upsun's HTTP metrics: top User-Agents, paths and client IPs of requests that reached the site, compared with the window before.`),
    tok.configured && h('p', { class: 'sub' }, 'Upsun API token ', h('code', {}, tok.token_hint || ''), tok.from_env ? ' (set by UPSUN_API_TOKEN)' : ' ', replace || ''),
    tokenRow,
    h('label', { class: 'f' }, 'Project ID', project,
      h('span', { class: 'sub' }, 'The ID in the project\'s console URL, or from "upsun project:list".')),
    h('label', { class: 'f' }, 'Environment', envIn));
  const done = (close, msg) => { close(); toast(msg); T.data = null; renderThreats(true); };
  const btns = [];
  if (info.linked) {
    btns.push({ label: 'Unlink', class: 'danger', onclick: (b, close) => guarded(async () => {
      await api('PUT', svc() + '/upsun', { project: '', environment: '' });
      done(close, 'Upsun link removed');
    }, b) });
  }
  btns.push({ label: 'Close' }, {
    label: 'Save', class: 'primary', onclick: (b, close) => guarded(async () => {
      const t = tokenIn.value.trim();
      if (!tok.configured && !t) throw new Error('Enter an Upsun API token');
      if (!project.value.trim()) throw new Error('Enter the Upsun project ID');
      if (t) await api('PUT', '/upsun', { token: t });
      tokenIn.value = '';
      await api('PUT', svc() + '/upsun', { project: project.value.trim(), environment: envIn.value.trim() });
      done(close, 'Linked to Upsun');
    }, b),
  });
  modal('Link an Upsun project', body, btns);
  (tok.configured ? project : tokenIn).focus();
}

function threatSummary(d) {
  const ws = d.workspace || {};
  const delta = (cur, prev) => {
    if (!prev) return cur ? 'none in the previous window' : '';
    const pct = Math.round((cur - prev) / prev * 100);
    return `${pct >= 0 ? '+' : ''}${pct}% vs previous (${fmtN(prev)})`;
  };
  const tile = (label, v, sub) => h('div', { class: 'kpi' }, h('div', { class: 'kpi-label' }, label), h('div', { class: 'kpi-value' }, v), h('div', { class: 'sub' }, sub));
  const card = h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Next-Gen WAF workspace ', h('strong', {}, '\u00a0' + (ws.name || ws.id))),
      ws.mode && h('span', { class: 'badge ' + (ws.mode === 'block' ? 'ok' : 'warn') }, ws.mode),
      store.get(threatWsKey()) && h('span', { class: 'sub' }, 'picked by hand ',
        h('button', { class: 'link', onclick: () => { store.set(threatWsKey(), ''); renderThreats(false); } }, 'forget')),
      h('span', { class: 'grow' }),
      h('span', { class: 'sub' }, 'Only requests Next-Gen WAF tagged with a signal, sampled at high volume.')),
    h('div', { class: 'kpis' },
      tile('Tagged requests', fmtN(d.total), delta(d.total, d.prev_total)),
      tile('Blocked by the WAF', fmtN(d.blocked), d.total ? fmtPct(d.blocked / d.total) + ' of tagged' : ''),
      tile('Unusual items', fmtN(d.unusual.length), 'new or 3× the previous window'),
      tile('Flagged IPs (24 h)', fmtN(((d.events || {}).data || []).length), (d.events || {}).status === 'ok' ? 'Next-Gen WAF events' : 'not readable')),
    threatTimeline(d));
  if (d.truncated) card.append(h('div', { class: 'banner warn' }, 'More than 1000 tagged requests in this window: only the newest 1000 are counted. Pick a shorter window for a complete picture.'));
  if (d.prev_note) card.append(h('div', { class: 'banner info' }, d.prev_note));
  return card;
}

function threatTimeline(d) {
  const pts = d.timeline || [];
  if (!pts.length) return null;
  const W = 800, H = 90, pad = 2;
  const lbl = d.source === 'upsun' ? ['requests', '4xx/5xx'] : ['tagged', 'blocked'];
  const max = Math.max(1, ...pts.map((p) => p.total));
  const bw = W / pts.length;
  const bars = pts.map((p, i) => {
    const x = i * bw, th = (p.total / max) * (H - pad), bh = (p.blocked / max) * (H - pad);
    const title = svgEl('title', {}, `${new Date(p.t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}: ${p.total} ${lbl[0]}, ${p.blocked} ${lbl[1]}`);
    return svgEl('g', {}, title,
      svgEl('rect', { x: x + 0.5, y: H - th, width: Math.max(1, bw - 1), height: th, class: 'area s1' }),
      p.blocked ? svgEl('rect', { x: x + 0.5, y: H - bh, width: Math.max(1, bw - 1), height: bh, class: 'area s2' }) : null);
  });
  const first = new Date(pts[0].t), last = new Date(pts[pts.length - 1].t);
  const fmt = (t) => t.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  return h('div', { class: 'threat-timeline' },
    svgEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': `Requests over time: ${lbl[0]} and ${lbl[1]}` }, bars),
    h('div', { class: 'threat-axis sub' }, h('span', {}, fmt(first)),
      h('span', {}, h('span', { class: 'key s1' }), ` ${lbl[0]} `, h('span', { class: 'key s2' }), ` ${lbl[1]} · peak ` + fmtN(max)),
      h('span', {}, fmt(last))));
}

function threatDelta(r) {
  if (r.new) return h('span', { class: 'badge warn' }, 'new');
  if (!r.prev) return '';
  const f = r.count / r.prev;
  return h('span', { class: f >= 3 ? 'badge warn' : 'sub' }, f >= 1 ? `×${f >= 10 ? Math.round(f) : f.toFixed(1)}` : `${fmtN(r.prev)} before`);
}

function threatAgo(s) {
  const t = Date.parse(s);
  if (!isFinite(t)) return '';
  const secs = Math.max(0, Math.round((Date.now() - t) / 1000));
  return secs < 60 ? `${secs}s ago` : secs < 3600 ? `${Math.round(secs / 60)} min ago` : `${(secs / 3600).toFixed(1)} h ago`;
}

// A table of rows; dim is null for the mixed "Unusual now" list (rows carry .dim).
function threatTableCard(title, sub, rows, dim, lite) {
  const mixed = !dim;
  const selectable = (r) => THREAT_DIMS[r.dim || dim] && THREAT_DIMS[r.dim || dim].block;
  const body = h('tbody', {}, rows.map((r) => {
    const dd = r.dim || dim;
    const set = T.sel[dd] || (T.sel[dd] = new Set());
    const box = selectable(r) && h('input', {
      type: 'checkbox', checked: set.has(r.key), 'aria-label': 'Select ' + r.key,
      onchange: (e) => threatPick(dd, r.key, e.target.checked),
    });
    if (box) box.threatPick = dd + '\u0000' + r.key;
    return h('tr', { class: r.unusual ? 'unusual' : '' },
      h('td', { class: 'pick' }, box || ''),
      mixed && h('td', { class: 'sub' }, THREAT_DIMS[dd] ? THREAT_DIMS[dd].one : dd),
      h('td', { class: 'tkey', title: r.key }, h('code', {}, r.key)),
      h('td', { class: 'num' }, fmtN(r.count)),
      !lite && h('td', { class: 'num' }, r.blocked ? fmtPct(r.blocked / r.count) : '—'),
      h('td', {}, threatDelta(r)),
      !lite && h('td', { class: 'sub' }, threatAgo(r.last)));
  }));
  return h('section', { class: 'card' + (mixed ? ' threat-unusual' : '') },
    h('div', { class: 'card-head' }, h('h2', {}, title), sub && h('span', { class: 'sub' }, sub)),
    h('div', { class: 'table-wrap threat-table' }, h('table', { class: 'rule-table' },
      h('thead', {}, h('tr', {}, h('th', {}, ''), mixed && h('th', {}, 'Kind'), h('th', {}, THREAT_DIMS[dim] ? THREAT_DIMS[dim].one : 'Value'),
        h('th', { class: 'num' }, 'Requests'), !lite && h('th', { class: 'num' }, 'Blocked'), h('th', {}, 'vs before'), !lite && h('th', {}, 'Last seen'))),
      body)));
}

function threatEvents(d) {
  const ev = d.events || {};
  const list = ev.data || [];
  if (ev.status !== 'ok' || !list.length) return null;
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, 'IPs flagged by Next-Gen WAF (24 h)'),
      h('span', { class: 'sub' }, 'An IP is flagged when it crosses the workspace\'s attack thresholds; while flagged, its attacks are blocked.')),
    h('div', { class: 'table-wrap' }, h('table', { class: 'rule-table' },
      h('thead', {}, h('tr', {}, ['IP', 'Country', 'Action', 'Reasons', 'Requests', 'When'].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((e) => h('tr', {},
        h('td', {}, h('code', {}, e.source || e.remote_ip || '')), h('td', {}, e.country || ''), h('td', {}, e.action || ''),
        h('td', {}, Object.entries(e).filter(([k]) => k.startsWith('reasons.')).map(([k, v]) => `${k.slice(8)} ${v}`).join(', ')),
        h('td', { class: 'num' }, e.request_count != null ? fmtN(e.request_count) : ''),
        h('td', { class: 'sub' }, threatAgo(e.created_at))))))));
}

function threatSampleCard(d) {
  if (!(d.sample || []).length) return null;
  return h('details', { class: 'card' },
    h('summary', {}, h('strong', {}, `Latest ${d.sample.length} tagged requests`)),
    h('div', { class: 'table-wrap threat-table' }, h('table', { class: 'rule-table' },
      h('thead', {}, h('tr', {}, ['When', 'IP', 'Country', 'Request', 'Status', 'WAF', 'Signals', 'User-Agent'].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.sample.map((r) => h('tr', {},
        h('td', { class: 'sub' }, threatAgo(r.time)), h('td', {}, h('code', {}, r.ip)), h('td', {}, r.country),
        h('td', { class: 'tkey', title: `${r.method} ${r.host}${r.path}` }, h('code', {}, `${r.method} ${r.path}`)),
        h('td', { class: 'num' }, r.status || ''), h('td', {}, r.blocked ? h('span', { class: 'badge err' }, 'blocked') : 'passed'),
        h('td', {}, r.signals.join(', ')), h('td', { class: 'tkey', title: r.ua }, r.ua || '(none)')))))));
}

// Tick or untick a row everywhere it is listed, and update the action bar.
function threatPick(dim, key, on) {
  const set = T.sel[dim] || (T.sel[dim] = new Set());
  if (on) set.add(key); else set.delete(key);
  const id = dim + '\u0000' + key;
  document.querySelectorAll('#threats input[type=checkbox]').forEach((b) => { if (b.threatPick === id) b.checked = on; });
  const old = $('#threats .threat-actions'), bar = threatActionBar();
  if (old) old.replaceWith(bar); else $('#threats').append(bar);
}

function threatActionBar() {
  const n = threatSelCount();
  return h('div', { class: 'threat-actions', hidden: !n },
    h('span', {}, `${n} selected`),
    h('button', { class: 'primary', onclick: () => openThreatBlock() }, 'Draft block rules…'),
    h('button', { onclick: () => { T.sel = {}; threatsDraw(); } }, 'Clear'));
}

// ---------- block snippet ----------
const reEscape = (s) => s.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&').replace(/"/g, '\\x22');
// VCL long strings {"..."} take the text as is; the value never holds a quote.
const vclLong = (s) => `{"${s}"}`;

function threatBlockVCL() {
  const sel = (dim) => [...(T.sel[dim] || [])];
  const uas = sel('ua'), paths = sel('path'), countries = sel('country').filter((c) => /^[A-Za-z]{2}$/.test(c));
  const from = T.data && T.data.source === 'upsun' ? 'Upsun HTTP metrics' : 'Next-Gen WAF data';
  const parts = [`# Drafted on the Threats page from ${from} (${new Date().toISOString().slice(0, 16)}Z).`,
    '# Review before creating it; it reaches traffic only when the version is activated.'];
  const named = uas.filter((u) => u !== '(none)');
  if (uas.includes('(none)')) {
    parts.push('', '# Requests without a User-Agent.', 'if (!req.http.User-Agent || req.http.User-Agent == "") {', '  error 403 "Forbidden";', '}');
  }
  if (named.length) {
    parts.push('', '# User-Agents seen in the attack (exact match). To catch other versions, shorten each', '# pattern to its distinctive part, e.g. "(?i)fooscan".',
      `if (req.http.User-Agent ~ ${vclLong('^(' + named.map(reEscape).join('|') + ')$')}) {`, '  error 403 "Forbidden";', '}');
  }
  if (paths.length) {
    parts.push('', '# Paths the site does not serve. Returns 404, like the "scanner probes" template.',
      `if (req.url.path ~ ${vclLong('(?i)^(' + paths.map(reEscape).join('|') + ')$')}) {`, '  error 404 "Not Found";', '}');
  }
  if (countries.length) {
    parts.push('', '# Countries. Only at the edge, where client.geo is the real client.',
      `if (fastly.ff.visits_this_service == 0 && client.geo.country_code ~ "^(${countries.map((c) => c.toUpperCase()).join('|')})$") {`, '  error 403 "Forbidden";', '}');
  }
  const ips = [...sel('net'), ...sel('ip')];
  return { vcl: named.length || uas.length || paths.length || countries.length ? parts.join('\n') + '\n' : '', ips };
}

function openThreatBlock() {
  const { vcl, ips } = threatBlockVCL();
  const body = [];
  const canEdit = editable();
  if (vcl) {
    body.push(h('p', { class: 'sub wrap' }, 'A vcl_recv snippet for the ticked User-Agents, paths and countries. Check that none of them is used by real visitors, search engines or your own monitoring.'),
      h('textarea', { class: 'acl-input', rows: 14, readOnly: true, spellcheck: false, value: vcl, 'aria-label': 'Snippet VCL' }));
    if (!canEdit) body.push(h('div', { class: 'banner info' }, S.readOnly ? 'This account is read-only: copy the VCL instead.' : `v${S.v} is locked. Clone it in the Snippets view to get a draft, then come back to open this in the editor.`));
  }
  if (ips.length) {
    body.push(h('p', { class: 'sub wrap' }, 'IPs and networks are best blocked with an ACL: add these entries in the ACL editor (they go live at once), and use the "Block IPs listed in an ACL" template if the service has no such rule yet.'),
      h('textarea', { class: 'acl-input', rows: Math.min(8, ips.length + 1), readOnly: true, spellcheck: false, value: ips.join('\n') + '\n', 'aria-label': 'ACL entries' }));
  }
  const btns = [];
  if (vcl) btns.push({ label: 'Copy VCL', onclick: (b) => guarded(async () => { await copyText(vcl); toast('VCL copied'); }, b) });
  if (ips.length) btns.push({ label: 'Copy ACL entries', onclick: (b) => guarded(async () => { await copyText(ips.join('\n') + '\n'); toast('ACL entries copied'); }, b) });
  btns.push({ label: 'Close' });
  if (vcl) {
    btns.push({ label: `Open in editor (v${S.v})`, class: 'primary', disabled: !canEdit, onclick: (_b, close) => { close(); threatOpenEditor(vcl); } });
  }
  modal('Draft block rules', body, btns);
}

async function threatOpenEditor(vcl) {
  if (!(await confirmDiscard())) return;
  S.view = 'snippets';
  store.set('view', S.view);
  renderView();
  S.sel = null;
  S.prefill = { name: 'Block threats ' + new Date().toISOString().slice(0, 10), type: 'recv', priority: '40', content: vcl };
  await selectSnippet(NEW);
}

// ---------- LLM prompt ----------
function openThreatPrompt() {
  const mask = h('input', { type: 'checkbox', checked: true });
  const vcl = h('input', { type: 'checkbox', checked: false });
  const ta = h('textarea', { class: 'acl-input threat-prompt', rows: 16, readOnly: true, spellcheck: false, 'aria-label': 'Prompt' });
  const status = h('span', { class: 'sub' });
  let text = '';
  const load = async () => {
    status.textContent = 'Building…';
    try {
      const r = await api('GET', svc() + '/threats/prompt?' + threatQuery({ mask_ips: mask.checked ? '1' : '0', vcl: vcl.checked ? '1' : '0' }));
      if (r.unavailable) throw new Error(r.unavailable);
      text = r.prompt;
      ta.value = text;
      status.textContent = `${text.length.toLocaleString()} characters`;
    } catch (e) { status.textContent = ''; ta.value = ''; toast(e.message, 'err'); }
  };
  mask.addEventListener('change', load);
  vcl.addEventListener('change', load);
  modal('LLM prompt', [
    h('p', { class: 'sub wrap' }, 'Paste this into ChatGPT, Claude or a local model. The app sends it nowhere. It holds the tables of this window (User-Agents, paths and so on come from attackers and are marked as untrusted data) and asks for an assessment and a vcl_recv snippet. Review any VCL you get back before using it.'),
    h('div', { class: 'toolbar' },
      h('label', { class: 'check', title: 'Replace client IPs with their /24 or /48 network' }, mask, 'Mask IPs'),
      h('label', { class: 'check', title: 'Add the active version\'s recv and init snippets, so the answer extends your rules. Your VCL then leaves this app with the prompt.' }, vcl, 'Include current VCL snippets'),
      h('span', { class: 'spacer' }), status),
    ta,
  ], [
    { label: 'Save as file', onclick: (b) => guarded(() => text && saveText(`threats-${svcName().replace(/[^A-Za-z0-9.-]+/g, '_')}-${threatWin()}.txt`, text), b) },
    { label: 'Copy', class: 'primary', onclick: (b) => guarded(async () => { if (!text) return; await copyText(text); toast('Prompt copied'); }, b) },
    { label: 'Close' },
  ]);
  load();
}
