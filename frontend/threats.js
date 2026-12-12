'use strict';

// ---------- Threats page ----------
// What Next-Gen WAF recorded on the selected service in a recent window,
// grouped by User-Agent, path, IP, network, country, signal and status and
// compared with the window before it (backend/threats.go). Rows can be ticked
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
const THREAT_AUTO_MS = 60000;

const threatSvcKey = () => `${S.aid}|${S.sid}`;
const threatWsKey = () => `threats-ws:${S.aid}:${S.sid}`;
function threatWin() {
  if (!T.win) T.win = store.get('threats-window') || '1h';
  return THREAT_WINDOWS.some(([id]) => id === T.win) ? T.win : '1h';
}
function threatQuery(extra = {}) {
  const q = new URLSearchParams({ window: threatWin(), ...extra });
  const ws = store.get(threatWsKey());
  if (ws) q.set('workspace', ws);
  return q.toString();
}
const threatSelCount = () => Object.values(T.sel).reduce((n, s) => n + s.size, 0);

async function renderThreats(force) {
  const root = $('#threats');
  if (!S.aid || !S.sid) {
    threatsAuto(false);
    clear(root).append(h('div', { class: 'placeholder' }, S.aid ? 'Select a service to see what Next-Gen WAF records on it.' : 'Add an account and pick a service.'));
    return;
  }
  const key = `${threatSvcKey()}|${threatWin()}|${store.get(threatWsKey()) || ''}`;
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
  root.append(h('div', { class: 'title-row' },
    h('h1', {}, 'Threats'), h('span', { class: 'sub' }, `${a ? a.name : ''} › ${svcName()}`),
    h('span', { class: 'spacer' }),
    h('button', { type: 'button', class: 'small', disabled: T.loading, onclick: (e) => guarded(() => renderThreats(true), e.currentTarget) }, 'Refresh')));
  root.append(h('div', { class: 'toolbar dash-toolbar' }, winSeg,
    h('label', { class: 'check', title: 'Reload every minute while this page is open' }, auto, 'Auto-refresh'),
    h('span', { class: 'sub' }, T.loading ? 'Loading…' : T.loadedAt && ready ? 'Updated ' + new Date(T.loadedAt).toLocaleTimeString() : ''),
    h('span', { class: 'spacer' }),
    h('button', { type: 'button', disabled: !ready, title: 'Build a prompt to paste into ChatGPT, Claude or a local model', onclick: () => openThreatPrompt() }, 'Make LLM prompt…')));
  if (T.err) root.append(h('div', { class: 'banner err' }, 'Could not load threats: ' + T.err));
  if (!d) { if (T.loading) root.append(h('div', { class: 'spin' }, 'Searching Next-Gen WAF requests…')); return; }
  if (d.unavailable) { root.append(threatUnavailable(d)); return; }

  const body = h('div', { class: 'dash-body' + (T.loading ? ' stale' : '') });
  root.append(body);
  body.append(threatSummary(d));
  if (d.unusual.length) body.append(threatTableCard('Unusual now', 'New since the previous window, or at least three times as frequent.', d.unusual, null));
  else body.append(h('div', { class: 'banner ok' }, 'Nothing unusual: no User-Agent, path, network or country rose sharply compared with the previous window.'));
  body.append(h('div', { class: 'threat-grid' },
    ['ua', 'path', 'net', 'ip', 'country', 'signal', 'status', 'host'].map((dim) => (d.top[dim] || []).length
      ? threatTableCard(THREAT_DIMS[dim].label, '', d.top[dim], dim) : null)));
  body.append(threatEvents(d), threatSampleCard(d));
  root.append(threatActionBar());
}

function threatUnavailable(d) {
  const box = h('div', { class: 'card' },
    h('div', { class: 'banner info' }, h('span', { class: 'grow' }, d.unavailable)),
    h('p', { class: 'sub wrap' }, d.reason === 'legacy_edge'
      ? 'If the site was moved to the Fastly control panel, its workspace is listed below: pick it. Otherwise ask whoever runs the Signal Sciences account (e.g. Upsun) for access there. The Traffic page still shows status code spikes such as 403, 404 and 429.'
      : 'This page reads the requests Next-Gen WAF records (only requests it tagged with a signal). Without Next-Gen WAF, the Traffic page still shows status code spikes such as 403, 404 and 429.'));
  const picked = store.get(threatWsKey());
  if (picked) {
    box.append(h('div', { class: 'toolbar' }, h('span', { class: 'sub' }, 'Using workspace ', h('code', {}, picked), ' picked by hand.'),
      h('button', { class: 'small', onclick: () => { store.set(threatWsKey(), ''); renderThreats(false); } }, 'Forget it')));
  }
  if (d.can_pick) {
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
  const max = Math.max(1, ...pts.map((p) => p.total));
  const bw = W / pts.length;
  const bars = pts.map((p, i) => {
    const x = i * bw, th = (p.total / max) * (H - pad), bh = (p.blocked / max) * (H - pad);
    const title = svgEl('title', {}, `${new Date(p.t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}: ${p.total} tagged, ${p.blocked} blocked`);
    return svgEl('g', {}, title,
      svgEl('rect', { x: x + 0.5, y: H - th, width: Math.max(1, bw - 1), height: th, class: 'area s1' }),
      p.blocked ? svgEl('rect', { x: x + 0.5, y: H - bh, width: Math.max(1, bw - 1), height: bh, class: 'area s2' }) : null);
  });
  const first = new Date(pts[0].t), last = new Date(pts[pts.length - 1].t);
  const fmt = (t) => t.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  return h('div', { class: 'threat-timeline' },
    svgEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Tagged and blocked requests over time' }, bars),
    h('div', { class: 'threat-axis sub' }, h('span', {}, fmt(first)),
      h('span', {}, h('span', { class: 'key s1' }), ' tagged ', h('span', { class: 'key s2' }), ' blocked · peak ' + fmtN(max)),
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
function threatTableCard(title, sub, rows, dim) {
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
      h('td', { class: 'key', title: r.key }, h('code', {}, r.key)),
      h('td', { class: 'num' }, fmtN(r.count)),
      h('td', { class: 'num' }, r.blocked ? fmtPct(r.blocked / r.count) : '—'),
      h('td', {}, threatDelta(r)),
      h('td', { class: 'sub' }, threatAgo(r.last)));
  }));
  return h('section', { class: 'card' + (mixed ? ' threat-unusual' : '') },
    h('div', { class: 'card-head' }, h('h2', {}, title), sub && h('span', { class: 'sub' }, sub)),
    h('div', { class: 'table-wrap threat-table' }, h('table', { class: 'rule-table' },
      h('thead', {}, h('tr', {}, h('th', {}, ''), mixed && h('th', {}, 'Kind'), h('th', {}, THREAT_DIMS[dim] ? THREAT_DIMS[dim].one : 'Value'),
        h('th', { class: 'num' }, 'Requests'), h('th', { class: 'num' }, 'Blocked'), h('th', {}, 'vs before'), h('th', {}, 'Last seen'))),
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
        h('td', { class: 'key', title: `${r.method} ${r.host}${r.path}` }, h('code', {}, `${r.method} ${r.path}`)),
        h('td', { class: 'num' }, r.status || ''), h('td', {}, r.blocked ? h('span', { class: 'badge err' }, 'blocked') : 'passed'),
        h('td', {}, r.signals.join(', ')), h('td', { class: 'key', title: r.ua }, r.ua || '(none)')))))));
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
  const parts = [`# Drafted on the Threats page from Next-Gen WAF data (${new Date().toISOString().slice(0, 16)}Z).`,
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
