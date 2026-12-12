'use strict';

// ---------- Port between environments ----------
// Copies snippets, ACLs and dictionaries from one service version into a draft
// version of another service, typically staging to production of the same
// client, or back. This dialog only builds the plan and shows the diffs; the
// backend (POST .../versions/{v}/port) reads the source itself and makes the
// changes, so content never travels through the UI.
//
// Loaded before app.js; everything here runs only when called from there.

const portPath = (aid, sid, v) => `/accounts/${encodeURIComponent(aid)}/services/${encodeURIComponent(sid)}` + (v != null ? `/versions/${v}` : '');
const portAcct = (aid) => S.accounts.find((a) => a.id === aid);

// portSideData reads one side of a port or comparison: the version's
// snippets, with the live content of dynamic snippets (it is not part of the
// version), and optionally its ACL and dictionary containers.
async function portSideData(aid, sid, v, containers) {
  const base = portPath(aid, sid, v);
  const [snippets, acls, dicts] = await Promise.all([
    api('GET', base + '/snippets'),
    containers ? api('GET', base + '/acls').catch(() => []) : [],
    containers ? api('GET', base + '/dictionaries').catch(() => []) : [],
  ]);
  await Promise.all(snippets.filter(isDyn).map(async (s) => {
    try { s.content = (await api('GET', portPath(aid, sid) + '/dynamic-snippets/' + encodeURIComponent(s.id))).content ?? ''; } catch { s.content = null; }
  }));
  return { snippets, acls, dicts };
}

// The account the port dialog and the cross-environment comparison suggest
// first: the last port target of this service, else another token of the
// same client.
function suggestedOther(aid, sid) {
  try {
    const r = JSON.parse(store.get(`port:${aid}:${sid}`) || 'null');
    if (r && portAcct(r.aid)) return r;
  } catch { /* ignore */ }
  const me = portAcct(aid);
  const sib = me && me.client && S.accounts.find((a) => a.id !== me.id && (a.client || '').toLowerCase() === me.client.toLowerCase());
  return sib ? { aid: sib.id } : null;
}

// ---------- compare with another environment (Changes tab) ----------
// S.cmp holds the other side: account, service, version and what was loaded
// for the pickers. It survives version and service switches, so the same
// production version stays selected while you look at staging versions.
function cmpState() {
  if (!S.cmp) S.cmp = { aid: null, sid: null, v: null, services: [], versions: [], manual: false, err: '', seq: 0 };
  return S.cmp;
}
async function cmpPickAccount(aid, sid, rerender) {
  const c = cmpState();
  Object.assign(c, { aid: aid || null, sid: null, v: null, services: [], versions: [], manual: false, err: '' });
  const seq = ++c.seq;
  rerender();
  if (!aid) return;
  try {
    const d = await api('GET', `/accounts/${encodeURIComponent(aid)}/services`);
    if (seq !== c.seq) return;
    c.services = d.services || [];
    c.manual = !!d.list_error && !d.restricted;
  } catch (e) {
    if (seq !== c.seq) return;
    c.err = e.message;
    c.manual = true;
  }
  const pick = sid || (c.services.length === 1 ? c.services[0].id : null);
  if (pick) await cmpPickService(pick, rerender);
  else rerender();
}
async function cmpPickService(sid, rerender) {
  const c = cmpState();
  Object.assign(c, { sid: sid || null, v: null, versions: [], err: '' });
  const seq = ++c.seq;
  rerender();
  if (!sid) return;
  try {
    const list = await api('GET', portPath(c.aid, sid) + '/versions');
    if (seq !== c.seq) return;
    c.versions = [...list].sort((a, b) => b.number - a.number);
    const act = c.versions.find((x) => x.active);
    c.v = act ? act.number : c.versions[0] && c.versions[0].number;
  } catch (e) {
    if (seq !== c.seq) return;
    c.err = e.message;
  }
  rerender();
}
// The pickers for the other side, as toolbar elements.
function cmpPickers(rerender) {
  const c = cmpState();
  if (!c.aid && !c.seq) {
    const s = suggestedOther(S.aid, S.sid);
    if (s) { cmpPickAccount(s.aid, s.sid, rerender); return [h('span', { class: 'spin' }, 'Loading…')]; }
  }
  const acctSel = h('select', { 'aria-label': 'Compare with account', onchange: () => guarded(() => cmpPickAccount(acctSel.value, null, rerender)) },
    h('option', { value: '' }, '— account —'));
  fillAccountOptions(acctSel, S.accounts, c.aid);
  const out = [acctSel];
  if (c.aid && c.manual) {
    const inp = h('input', { type: 'text', placeholder: 'Service ID', spellcheck: false, autocomplete: 'off', value: c.sid || '', size: 24,
      onkeydown: (e) => { if (e.key === 'Enter') { e.preventDefault(); guarded(() => cmpPickService(inp.value.trim(), rerender)); } } });
    out.push(inp, h('button', { class: 'small', onclick: () => guarded(() => cmpPickService(inp.value.trim(), rerender)) }, 'Open'));
  } else if (c.aid) {
    const svcSel = h('select', { 'aria-label': 'Compare with service', onchange: () => guarded(() => cmpPickService(svcSel.value, rerender)) },
      h('option', { value: '' }, c.services.length ? '— service —' : '— none listed —'),
      c.services.map((x) => h('option', { value: x.id, selected: x.id === c.sid }, x.name || x.id)));
    out.push(svcSel);
  }
  if (c.sid && c.versions.length) {
    const verSel = h('select', { 'aria-label': 'Compare with version', onchange: () => { c.v = Number(verSel.value); rerender(); } },
      c.versions.map((x) => h('option', { value: x.number, selected: x.number === c.v }, `v${x.number}${x.active ? ' (active)' : !x.locked ? ' (draft)' : ''}${x.comment ? ' · ' + x.comment.slice(0, 30) : ''}`)));
    out.push(verSel);
  }
  return out;
}
const cmpLabel = () => {
  const c = cmpState();
  const a = portAcct(c.aid);
  const svcN = (c.services.find((x) => x.id === c.sid) || {}).name || c.sid;
  return `${a ? a.name : '?'} › ${svcN} v${c.v}`;
};

// openPort opens the dialog with the current version on one side. snippet
// preselects that snippet only (from the editor's "Copy to…").
async function openPort(snippet) {
  if (!S.aid || !S.sid || !S.v) return;
  const here = { aid: S.aid, sid: S.sid, v: S.v, svcName: svcName() };
  const st = {
    pull: false,          // false: here -> other; true: other -> here
    other: { aid: null, sid: null, v: null, services: [], versions: [], svcError: '', manual: false },
    plan: null, planErr: '', loading: false, seq: 0, results: null,
  };

  const m = modal('Port between environments', [], [{ label: 'Close' }]);

  const src = () => (st.pull ? st.other : here);
  const dst = () => (st.pull ? here : st.other);
  const hereVer = () => S.versions.find((x) => x.number === here.v);

  // ----- the other side's pickers -----
  const acctSel = h('select', { 'aria-label': 'Account' });
  const svcSel = h('select', { 'aria-label': 'Service' });
  const svcInput = h('input', { type: 'text', placeholder: 'Service ID', spellcheck: false, autocomplete: 'off' });
  const verSel = h('select', { 'aria-label': 'Version' });

  function drawAccounts() {
    clear(acctSel).append(h('option', { value: '' }, '— choose an account —'));
    const me = portAcct(here.aid);
    const mine = S.accounts.filter((a) => me.client && (a.client || '').toLowerCase() === me.client.toLowerCase());
    const rest = S.accounts.filter((a) => !mine.includes(a));
    const opt = (a) => h('option', { value: a.id, selected: a.id === st.other.aid }, acctLabel(a) + (a.id === here.aid ? ' (this account)' : ''));
    if (mine.length) acctSel.append(h('optgroup', { label: `Same client: ${me.client}` }, mine.map(opt)));
    if (rest.length) {
      if (mine.length) acctSel.append(h('optgroup', { label: 'Other clients' }, rest.map(opt)));
      else fillAccountOptions(acctSel, rest, st.other.aid);
    }
  }
  async function pickAccount(aid, sid) {
    st.other = { aid: aid || null, sid: null, v: null, services: [], versions: [], svcError: '', manual: false };
    st.plan = null;
    draw();
    if (!aid) return;
    try {
      const d = await api('GET', `/accounts/${encodeURIComponent(aid)}/services`);
      if (st.other.aid !== aid) return;
      st.other.services = d.services || [];
      st.other.manual = !!d.list_error && !d.restricted;
      if (d.list_error) st.other.svcError = d.list_error;
    } catch (e) {
      st.other.svcError = e.message;
      st.other.manual = true;
    }
    const pick = sid || (st.other.services.length === 1 ? st.other.services[0].id : null);
    if (pick) await pickService(pick);
    else draw();
  }
  async function pickService(sid) {
    st.other.sid = sid || null;
    st.other.v = null;
    st.other.versions = [];
    st.plan = null;
    draw();
    if (!sid) return;
    const aid = st.other.aid;
    try {
      const list = await api('GET', portPath(aid, sid) + '/versions');
      if (st.other.aid !== aid || st.other.sid !== sid) return;
      st.other.versions = [...list].sort((a, b) => b.number - a.number);
    } catch (e) {
      st.planErr = e.message;
      draw();
      return;
    }
    defaultVersion();
    await loadPlan();
  }
  // Source side: the active version. Target side: the newest draft after the
  // active version, else a new draft cloned from active.
  function defaultVersion() {
    const vs = st.other.versions;
    const act = vs.find((x) => x.active);
    if (st.pull) st.other.v = act ? act.number : vs[0] && vs[0].number;
    else {
      const draft = vs.find((x) => !x.locked && (!act || x.number > act.number));
      st.other.v = draft ? draft.number : act ? 'clone:' + act.number : vs[0] ? 'clone:' + vs[0].number : null;
    }
  }
  function drawVersions() {
    clear(verSel);
    const vs = st.other.versions;
    if (!vs.length) { verSel.append(h('option', { value: '' }, '—')); return; }
    const tag = (x) => `v${x.number}` + (x.active ? ' (active)' : !x.locked ? ' (draft)' : ' (locked)') + (x.comment ? ' · ' + x.comment.slice(0, 40) : '');
    if (st.pull) {
      verSel.append(...vs.map((x) => h('option', { value: x.number, selected: x.number === st.other.v }, tag(x))));
    } else {
      const act = vs.find((x) => x.active) || vs[0];
      verSel.append(h('option', { value: 'clone:' + act.number, selected: st.other.v === 'clone:' + act.number }, `New draft cloned from v${act.number}`));
      for (const x of vs.filter((y) => !y.locked)) verSel.append(h('option', { value: x.number, selected: x.number === st.other.v }, tag(x)));
    }
  }

  acctSel.addEventListener('change', () => guarded(() => pickAccount(acctSel.value)));
  svcSel.addEventListener('change', () => guarded(() => pickService(svcSel.value)));
  svcInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); guarded(() => pickService(svcInput.value.trim())); } });
  verSel.addEventListener('change', () => {
    st.other.v = verSel.value.startsWith('clone:') ? verSel.value : Number(verSel.value);
    guarded(loadPlan);
  });

  // ----- the plan: what differs between source and target -----
  const verNum = (v) => (typeof v === 'string' && v.startsWith('clone:') ? Number(v.slice(6)) : v);
  const sideData = (side) => portSideData(side.aid, side.sid, verNum(side.v), true);
  async function loadPlan() {
    st.plan = null; st.planErr = ''; st.results = null;
    if (!st.other.sid || st.other.v == null) { draw(); return; }
    const seq = ++st.seq;
    st.loading = true;
    draw();
    try {
      const [s, t] = await Promise.all([sideData(src()), sideData(dst())]);
      if (seq !== st.seq) return;
      st.plan = buildPlan(s, t);
    } catch (e) {
      if (seq !== st.seq) return;
      st.planErr = e.message;
    }
    st.loading = false;
    draw();
  }
  function buildPlan(s, t) {
    const tm = new Map(t.snippets.map((x) => [x.name, x]));
    const sm = new Map(s.snippets.map((x) => [x.name, x]));
    const snippets = sortSnippets(s.snippets).map((x) => {
      const y = tm.get(x.name);
      let status = 'new';
      const meta = [];
      if (y) {
        if (x.type !== y.type) meta.push(`type ${y.type} → ${x.type}`);
        if (String(x.priority) !== String(y.priority)) meta.push(`priority ${y.priority} → ${x.priority}`);
        if (isDyn(x) !== isDyn(y)) meta.push(isDyn(x) ? 'becomes dynamic' : 'no longer dynamic');
        const same = (x.content ?? '') === (y.content ?? '');
        status = meta.length || !same ? 'changed' : 'same';
      }
      const liveOnly = y && isDyn(x) && isDyn(y) && (x.content ?? '') !== (y.content ?? '');
      return { s: x, t: y, status, meta, liveOnly, on: snippet ? x.name === snippet : status !== 'same', open: false };
    });
    const onlyTarget = sortSnippets(t.snippets.filter((y) => !sm.has(y.name))).map((y) => ({ t: y, on: false }));
    const tAcl = new Set(t.acls.map((a) => a.name));
    const tDict = new Map(t.dicts.map((d) => [d.name, d]));
    const acls = s.acls.map((a) => ({ name: a.name, exists: tAcl.has(a.name), on: !snippet && !tAcl.has(a.name), mode: tAcl.has(a.name) ? 'none' : 'add' }));
    const dicts = s.dicts.map((d) => {
      const wo = d.write_only === true || d.write_only === 'true' || d.write_only === '1';
      return { name: d.name, wo, exists: tDict.has(d.name), on: !snippet && !tDict.has(d.name), mode: wo || tDict.has(d.name) ? 'none' : 'upsert' };
    });
    return { snippets, onlyTarget, acls, dicts, live: false };
  }

  // ----- drawing -----
  function sideBox(label, side, isHere) {
    const a = portAcct(side.aid);
    if (isHere) {
      return h('div', { class: 'port-side' }, h('h2', {}, label),
        h('div', {}, h('strong', {}, a.name), ' ', envBadge(a), a.client ? h('span', { class: 'sub' }, ' ' + a.client) : null),
        h('div', { class: 'sub' }, `${here.svcName} · v${here.v}`));
    }
    drawAccounts();
    clear(svcSel).append(h('option', { value: '' }, st.other.services.length ? '— choose a service —' : '— none listed —'),
      ...st.other.services.map((x) => h('option', { value: x.id, selected: x.id === st.other.sid }, (x.name || '(unnamed)') + ' · ' + x.id)));
    drawVersions();
    return h('div', { class: 'port-side' }, h('h2', {}, label),
      h('label', { class: 'f' }, 'Account', acctSel),
      st.other.aid && (st.other.manual
        ? h('label', { class: 'f' }, 'Service ID', h('div', { class: 'inline' }, svcInput,
          h('button', { class: 'small', type: 'button', onclick: () => guarded(() => pickService(svcInput.value.trim())) }, 'Open')))
        : h('label', { class: 'f' }, 'Service', svcSel)),
      st.other.sid && h('label', { class: 'f' }, 'Version', verSel));
  }

  function warnings() {
    const out = [];
    const sa = portAcct(src().aid), da = portAcct(dst().aid);
    if (!sa || !da || !st.other.sid) return out;
    if ((sa.client || '').toLowerCase() !== (da.client || '').toLowerCase()) {
      out.push(h('div', { class: 'banner err' }, h('strong', {}, 'Different clients.'),
        h('span', { class: 'grow' }, `You are copying from ${sa.client || 'an ungrouped account'} into ${da.client || 'an ungrouped account'}. Check that this VCL belongs there.`)));
    }
    if (da.env === 'production') {
      out.push(h('div', { class: 'banner warn' }, h('strong', {}, 'Target is production.'),
        h('span', { class: 'grow' }, 'Snippets land in a draft and change nothing until you activate it. ACL entries and dictionary items copied into containers that already exist are live at once.')));
    }
    if (da.read_only) out.push(h('div', { class: 'banner err' }, `"${da.name}" is read-only: it cannot be a port target.`));
    if (st.pull && hereVer() && hereVer().locked) {
      out.push(h('div', { class: 'banner err' }, `v${here.v} is locked. Clone it, then pull into the new draft.`));
    }
    return out;
  }

  const STATUS = { new: ['ok', 'new'], changed: ['info', 'changed'], same: ['', 'same'] };
  function planView() {
    const p = st.plan;
    const wrap = h('div', { class: 'port-plan' });
    const row = (item, cb, badges, detail, diff) => {
      const li = h('li', {}, h('label', { class: 'check' }, cb, badges), detail);
      if (diff) li.append(diff);
      return li;
    };

    const list = h('ul', { class: 'port-list' });
    if (!p.snippets.length && !p.onlyTarget.length) list.append(h('li', { class: 'sub' }, 'No snippets on either side.'));
    for (const it of p.snippets) {
      const cb = h('input', { type: 'checkbox', checked: it.on, onchange: (e) => { it.on = e.target.checked; drawFoot(); } });
      const [cls, txt] = STATUS[it.status];
      const toggle = h('button', { class: 'link', type: 'button', onclick: () => { it.open = !it.open; draw(); } }, it.open ? 'hide diff' : 'diff');
      const diff = it.open ? diffView(it.t ? it.t.content ?? '' : '', it.s.content ?? '') : null;
      list.append(row(it, cb,
        [h('span', { class: 'badge ' + cls }, txt), h('span', { class: 'name' }, it.s.name), h('span', { class: 'badge' }, it.s.type),
          h('span', { class: 'sub' }, 'priority ' + it.s.priority), isDyn(it.s) && h('span', { class: 'badge warn' }, 'dynamic')],
        h('span', { class: 'sub' }, it.meta.join(', '), it.liveOnly ? (it.meta.length ? ' · ' : '') + 'live content differs' : '', ' ', it.status !== 'same' && toggle), diff));
    }
    for (const it of p.onlyTarget) {
      const cb = h('input', { type: 'checkbox', checked: it.on, onchange: (e) => { it.on = e.target.checked; drawFoot(); } });
      list.append(row(it, cb, [h('span', { class: 'badge err' }, 'delete'), h('span', { class: 'name' }, it.t.name), h('span', { class: 'badge' }, it.t.type)],
        h('span', { class: 'sub' }, 'only in the target; tick to delete it there')));
    }
    wrap.append(h('h2', {}, 'Snippets'), list);

    if (p.snippets.some((x) => x.liveOnly)) {
      const cb = h('input', { type: 'checkbox', checked: p.live, onchange: (e) => { p.live = e.target.checked; drawFoot(); } });
      wrap.append(h('label', { class: 'check banner warn' }, cb,
        h('span', {}, h('strong', {}, 'Also update live content of dynamic snippets'), ' that already exist in the target. This changes live traffic immediately, on every version that has them.')));
    }

    const modeSel = (it, modes) => h('select', { onchange: (e) => { it.mode = e.target.value; drawFoot(); }, disabled: it.wo },
      modes.map(([v, l]) => h('option', { value: v, selected: it.mode === v }, l)));
    if (p.acls.length) {
      const ul = h('ul', { class: 'port-list' });
      for (const it of p.acls) {
        const cb = h('input', { type: 'checkbox', checked: it.on, onchange: (e) => { it.on = e.target.checked; drawFoot(); } });
        ul.append(row(it, cb, [h('span', { class: 'badge ' + (it.exists ? '' : 'ok') }, it.exists ? 'exists' : 'new'), h('span', { class: 'name' }, it.name)],
          h('span', { class: 'inline' }, 'Entries: ', modeSel(it, [['none', 'leave as is'], ['add', 'add missing'], ['mirror', 'mirror (also remove extras)']]))));
      }
      wrap.append(h('h2', {}, 'ACLs'), ul);
    }
    if (p.dicts.length) {
      const ul = h('ul', { class: 'port-list' });
      for (const it of p.dicts) {
        const cb = h('input', { type: 'checkbox', checked: it.on, onchange: (e) => { it.on = e.target.checked; drawFoot(); } });
        ul.append(row(it, cb, [h('span', { class: 'badge ' + (it.exists ? '' : 'ok') }, it.exists ? 'exists' : 'new'), h('span', { class: 'name' }, it.name),
          it.wo && h('span', { class: 'badge warn' }, 'write-only')],
        it.wo ? h('span', { class: 'sub' }, 'items cannot be read, so only the container is copied')
          : h('span', { class: 'inline' }, 'Items: ', modeSel(it, [['none', 'leave as is'], ['upsert', 'set from source'], ['mirror', 'mirror (also remove extras)']]))));
      }
      wrap.append(h('h2', {}, 'Dictionaries'), ul);
    }
    wrap.append(h('p', { class: 'sub wrap' }, 'Backends, domains and other settings are never copied: they differ per environment.'));
    return wrap;
  }

  function resultsView() {
    const r = st.results;
    const badge = { created: 'ok', updated: 'info', replaced: 'info', deleted: 'err', unchanged: '', skipped: 'warn', error: 'err' };
    return h('div', { class: 'port-plan' },
      r.error ? h('div', { class: 'banner err' }, h('strong', {}, 'Stopped: '), r.error, ' Everything listed before the error was done.')
        : h('div', { class: 'banner ok' }, `Done: ${r.target}. Validate and activate it there when ready.`),
      h('ul', { class: 'port-list' }, (r.results || []).map((x) => h('li', {},
        h('span', { class: 'badge ' + (badge[x.action] ?? '') }, x.action), ' ', h('span', { class: 'sub' }, x.kind), ' ', h('span', { class: 'name' }, x.name),
        x.detail && h('span', { class: 'sub' }, ' · ' + x.detail)))));
  }

  function draw() {
    const body = clear(m.body);
    if (st.results) { body.append(resultsView()); drawFoot(); return; }
    const swap = h('button', { class: 'small', type: 'button', title: 'Swap direction', onclick: () => { st.pull = !st.pull; defaultVersion(); guarded(loadPlan); } }, '⇄');
    body.append(h('div', { class: 'port-sides' },
      sideBox('From', src(), !st.pull), swap, sideBox('To', dst(), st.pull)));
    if (S.dirty) body.append(h('div', { class: 'banner info' }, 'Unsaved editor changes are not included: porting reads what is saved on Fastly.'));
    body.append(...warnings());
    if (st.planErr) body.append(h('div', { class: 'banner err' }, st.planErr));
    else if (st.loading) body.append(h('div', { class: 'spin' }, 'Comparing…'));
    else if (st.plan) body.append(planView());
    else if (!st.other.aid) body.append(h('p', { class: 'sub wrap' }, `Pick the account, service and version to port ${st.pull ? 'from' : 'to'}.`));
    drawFoot();
  }

  function request() {
    const p = st.plan;
    return {
      snippets: p.snippets.filter((x) => x.on).map((x) => x.s.name),
      delete_snippets: p.onlyTarget.filter((x) => x.on).map((x) => x.t.name),
      acls: p.acls.filter((x) => x.on).map((x) => ({ name: x.name, entries: x.mode })),
      dictionaries: p.dicts.filter((x) => x.on).map((x) => ({ name: x.name, items: x.wo ? 'none' : x.mode })),
      update_live_dynamic: p.live,
    };
  }

  function drawFoot() {
    if (st.results) {
      const t = dst();
      m.setButtons([
        { label: 'Close' },
        !(t.aid === S.aid && t.sid === S.sid && t.v === S.v) && { label: 'Open target version', class: 'primary', onclick: (btn, close) => { close(); guarded(() => selectAccount(t.aid, t.sid, st.results.v, null)); } },
      ].filter(Boolean));
      return;
    }
    const da = portAcct(dst().aid);
    let n = 0, label = 'Port';
    if (st.plan) {
      const r = request();
      n = r.snippets.length + r.delete_snippets.length + r.acls.length + r.dictionaries.length;
      const tv = dst().v;
      const vLabel = typeof tv === 'string' ? `new draft (from v${verNum(tv)})` : `v${tv}`;
      const svcLabel = st.pull ? here.svcName : ((st.other.services.find((x) => x.id === st.other.sid) || {}).name || st.other.sid);
      label = `Port ${n} item${n === 1 ? '' : 's'} to ${da.name} › ${svcLabel} › ${vLabel}`;
    }
    const blocked = !st.plan || !n || !da || da.read_only || (st.pull && hereVer() && hereVer().locked);
    m.setButtons([
      { label: 'Cancel' },
      { label, class: da && da.env === 'production' ? 'danger solid' : 'primary', disabled: blocked, onclick: (btn) => guarded(run, btn) },
    ]);
  }

  async function run() {
    const s = src(), t = dst();
    const body = request();
    let v = t.v;
    if (typeof v === 'string') {
      const nv = await api('POST', portPath(t.aid, t.sid, verNum(v)) + '/clone');
      v = nv.number;
      st.other.v = v;
    }
    body.source = { account: s.aid, service: s.sid, version: verNum(s.v) };
    const r = await api('POST', portPath(t.aid, t.sid, v) + '/port', body);
    const da = portAcct(t.aid);
    st.results = { ...r, v, target: `${da.name} › v${v}` };
    if (!st.pull) store.set(`port:${here.aid}:${here.sid}`, JSON.stringify({ aid: t.aid, sid: t.sid }));
    else store.set(`port:${here.aid}:${here.sid}`, JSON.stringify({ aid: s.aid, sid: s.sid }));
    draw();
    if (r.error) toast('Port stopped: ' + r.error, 'err');
    else toast(`Ported into ${st.results.target}`);
    // The current service changed (or gained a draft): reload it.
    if (t.aid === S.aid && t.sid === S.sid) {
      S.cache = {}; S.aclCache = {}; S.dictCache = {}; S.dyn = {};
      await loadVersions();
      await selectVersion(S.v, selToken(), true);
    }
  }

  draw();
  const start = suggestedOther(here.aid, here.sid);
  if (start) await guarded(() => pickAccount(start.aid, start.sid));
}
