'use strict';

// ---------- Purge page ----------
// Purge the selected service's cache: single URLs, surrogate keys, wildcard
// URLs ("host/dir/*"), or everything. Fastly cannot purge by pattern, so the
// backend turns a wildcard into the surrogate key "fm-path:host/dir", which the
// "Path-prefix surrogate keys" snippet template adds to cached objects.
//
// Loaded before app.js; everything here runs only when called from there.

const P = {
  info: null, infoKey: null, infoErr: '',
  soft: false,
  urls: '', keys: '',   // unsent input survives view switches
  history: [],          // results of this session, newest first
};
const PURGE_HISTORY_MAX = 100;

const purgeKey = () => `${S.aid}|${S.sid}`;
const isWildcard = (line) => line.includes('*');
const purgeLines = (text) => text.split('\n').map((x) => x.trim()).filter((x) => x && !x.startsWith('#'));
const purgeKeysOf = (text) => text.split(/\s+/).map((x) => x.trim()).filter(Boolean);

async function renderPurge(force) {
  const root = $('#purge');
  if (!S.aid || !S.sid) {
    clear(root).append(h('div', { class: 'placeholder' }, S.aid ? 'Select a service to purge its cache.' : 'Add an account and pick a service to purge its cache.'));
    return;
  }
  const key = purgeKey();
  if (force || P.infoKey !== key) {
    if (P.infoKey !== key) { P.info = null; P.urls = ''; P.keys = ''; }
    P.infoKey = key; P.infoErr = '';
    purgeDraw(true);
    try {
      const info = await api('GET', svc() + '/purge');
      if (purgeKey() !== key) return;
      P.info = info;
    } catch (e) {
      if (purgeKey() !== key) return;
      P.infoErr = e.message;
    }
  }
  if (S.view === 'purge') purgeDraw(false);
}

function purgeDraw(loading) {
  const root = clear($('#purge'));
  const a = acct();
  root.append(h('div', { class: 'title-row' },
    h('h1', {}, 'Purge'), h('span', { class: 'sub' }, `${a ? a.name : ''} › ${svcName()}`),
    h('span', { class: 'spacer' }),
    h('button', { type: 'button', class: 'small', onclick: (e) => guarded(() => renderPurge(true), e.currentTarget) }, 'Reload domains')));
  if (S.readOnly) root.append(h('div', { class: 'banner warn' }, 'This account is read-only: purging is disabled.'));
  if (P.infoErr) root.append(h('div', { class: 'banner err' }, 'Could not read the service\'s domains: ' + P.infoErr));

  const mode = h('span', { class: 'seg', role: 'group', 'aria-label': 'Purge mode' },
    [['hard', 'Hard purge'], ['soft', 'Soft purge']].map(([id, label]) => h('button', {
      type: 'button', class: (id === 'soft') === P.soft ? 'on' : '', 'aria-pressed': String((id === 'soft') === P.soft),
      onclick: () => { P.soft = id === 'soft'; purgeDraw(false); },
    }, label)));
  root.append(h('div', { class: 'toolbar' }, mode, h('span', { class: 'sub wrap' }, P.soft
    ? 'Soft: objects are marked stale. Fastly can keep serving them while it revalidates with the origin, which protects the origin from a rush.'
    : 'Hard: objects are removed. The next request for each one goes to the origin.')));

  root.append(h('div', { class: 'purge-grid' }, purgeURLCard(loading), purgeKeyCard()));
  root.append(purgeAllCard());
  if (P.history.length) root.append(purgeHistoryCard());
}

function purgeDomains(loading) {
  if (loading) return h('span', { class: 'sub' }, 'Loading domains…');
  const info = P.info;
  if (!info) return null;
  if (!info.active_version) return h('div', { class: 'banner warn' }, 'This service has no active version, so it serves no domains.');
  return h('div', { class: 'sub wrap' }, `Domains of the active version (v${info.active_version}): `,
    info.domains.length ? info.domains.map((d, i) => [i ? ', ' : '', h('code', {}, d)]) : 'none');
}

function purgeWildcardStatus() {
  const info = P.info;
  if (!info || !info.active_version) return null;
  if (info.path_keys) {
    return h('div', { class: 'banner ok' }, 'Wildcards work: the active version has ',
      info.path_keys_snippets.map((n, i) => [i ? ', ' : '', h('strong', {}, n)]),
      '. Objects cached before it was activated are not tagged, so a wildcard purge skips them.');
  }
  const tpl = TEMPLATES.find((t) => t.id === 'path-keys');
  return h('div', { class: 'banner warn' },
    h('span', { class: 'grow' }, 'Fastly cannot purge by pattern. Wildcards (', h('code', {}, 'host/dir/*'),
      ') work through surrogate keys, which need the ', h('strong', {}, tpl.label),
      ' snippet: create it from that template in a draft version and activate it.'),
    h('button', { type: 'button', class: 'small', onclick: (e) => guarded(async () => { await copyText(tpl.content); toast('Snippet VCL copied'); }, e.currentTarget) }, 'Copy VCL'));
}

function purgeURLCard(loading) {
  const ta = h('textarea', {
    class: 'acl-input', rows: 6, spellcheck: false, 'aria-label': 'URLs to purge',
    placeholder: 'https://www.example.com/about\nwww.example.com/blog/post?page=2\nwww.example.com/news/*',
    value: P.urls,
  });
  const summary = h('span', { class: 'sub' });
  const btn = h('button', { type: 'button', class: 'primary', disabled: S.readOnly }, 'Purge URLs…');
  const update = () => {
    P.urls = ta.value;
    const lines = purgeLines(ta.value);
    const wild = lines.filter(isWildcard).length;
    summary.textContent = !lines.length ? 'One URL per line. The scheme is optional.'
      : `${lines.length - wild} URL${lines.length - wild === 1 ? '' : 's'}` + (wild ? `, ${wild} wildcard${wild === 1 ? '' : 's'}` : '');
    btn.disabled = S.readOnly || !lines.length;
  };
  ta.addEventListener('input', update);
  update();
  btn.addEventListener('click', () => guarded(async () => {
    const urls = purgeLines(ta.value);
    const warn = urls.some(isWildcard) && P.info && !P.info.path_keys
      ? 'Warning: the active version does not have the path-prefix snippet, so wildcards match nothing yet.' : '';
    if (await purgeSend({ urls }, `${urls.length} URL${urls.length === 1 ? '' : 's'}`, warn)) { ta.value = ''; update(); }
  }, btn));
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Purge URLs')),
    h('p', { class: 'sub wrap' }, 'Removes the cached copy of each URL. A query string makes a different URL: ', h('code', {}, '/page?x=1'),
      ' is not purged by ', h('code', {}, '/page'), '. A wildcard must end in ', h('code', {}, '/*'),
      ' after at most four directories, as in ', h('code', {}, 'www.example.com/news/2026/*'), '.'),
    purgeDomains(loading), purgeWildcardStatus(), ta,
    h('div', { class: 'actions' }, btn, summary));
}

function purgeKeyCard() {
  const ta = h('textarea', {
    class: 'acl-input', rows: 6, spellcheck: false, 'aria-label': 'Surrogate keys to purge',
    placeholder: 'node:123\ntaxonomy_term:7 config:system.site', value: P.keys,
  });
  const summary = h('span', { class: 'sub' });
  const btn = h('button', { type: 'button', class: 'primary', disabled: S.readOnly }, 'Purge keys…');
  const update = () => {
    P.keys = ta.value;
    const n = purgeKeysOf(ta.value).length;
    summary.textContent = n ? `${n} key${n === 1 ? '' : 's'} (at most 256)` : 'Separate keys with spaces or new lines.';
    btn.disabled = S.readOnly || !n;
  };
  ta.addEventListener('input', update);
  update();
  btn.addEventListener('click', () => guarded(async () => {
    const keys = [...new Set(purgeKeysOf(ta.value))];
    if (await purgeSend({ keys }, `${keys.length} surrogate key${keys.length === 1 ? '' : 's'}`)) { ta.value = ''; update(); }
  }, btn));
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Purge surrogate keys')),
    h('p', { class: 'sub wrap' }, 'Removes every object tagged with a key. The origin sets keys in the ', h('code', {}, 'Surrogate-Key'),
      ' response header; Drupal sends its cache tags this way, for example ', h('code', {}, 'node:123'), '.'),
    ta, h('div', { class: 'actions' }, btn, summary));
}

function purgeAllCard() {
  const btn = h('button', { type: 'button', class: 'danger solid', disabled: S.readOnly }, 'Purge everything…');
  btn.addEventListener('click', () => guarded(async () => {
    const a = acct();
    const name = svcName();
    const typed = await ask(
      `Purge ALL cached content of\n\n  Account: ${a ? a.name : ''}\n  Service: ${name} (${S.sid})\n\n` +
      'Every request goes to the origin until the cache fills again, which can overload it. This is always a hard purge.\n\n' +
      `Type the service name to confirm:`,
      { title: 'Purge everything', ok: 'Purge everything', danger: true, input: { label: 'Service name', value: '' } });
    if (typed == null) return;
    if (typed.trim() !== name) { toast('The name did not match. Nothing was purged.', 'err'); return; }
    const sid = S.sid;
    await api('POST', svc() + '/purge-all', { confirm: sid });
    purgeRecord([{ target: 'Everything', kind: 'all', ok: true }], false);
    toast(`Purged all of ${name}`);
  }, btn));
  return h('section', { class: 'card purge-all' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Purge everything'), h('span', { class: 'grow' }), btn),
    h('p', { class: 'sub wrap' }, 'Empties the whole cache of this service in every POP. Use it only when a narrower purge cannot work, and preferably at a quiet time.'));
}

// purgeSend confirms, sends one purge request and records the results.
// It returns true when every target was purged.
async function purgeSend(body, what, warn = '') {
  const a = acct();
  const mode = P.soft ? 'soft' : 'hard';
  if (!(await ask(`${P.soft ? 'Soft' : 'Hard'} purge ${what} on\n\n  Account: ${a ? a.name : ''}\n  Service: ${svcName()} (${S.sid})` + (warn ? '\n\n' + warn : ''),
    { title: 'Purge', ok: 'Purge', danger: !P.soft }))) return false;
  const r = await api('POST', svc() + '/purge', { ...body, soft: P.soft });
  const results = r.results || [];
  purgeRecord(results, P.soft);
  const failed = results.filter((x) => !x.ok).length;
  if (failed) toast(`${failed} of ${results.length} purges failed. See the results below.`, 'err');
  else toast(`Purged ${what} (${mode})`);
  return !failed;
}

function purgeRecord(results, soft) {
  const at = new Date();
  const a = acct();
  for (const x of results) P.history.unshift({ ...x, soft, at, account: a ? a.name : '', service: svcName() });
  P.history.length = Math.min(P.history.length, PURGE_HISTORY_MAX);
  if (S.view === 'purge') purgeDraw(false);
}

function purgeHistoryCard() {
  const kind = { url: 'URL', key: 'Key', prefix: 'Wildcard', all: 'Everything' };
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Results'), h('span', { class: 'sub' }, 'this session only'), h('span', { class: 'grow' }),
      h('button', { type: 'button', class: 'small ghost', onclick: () => { P.history = []; purgeDraw(false); } }, 'Clear')),
    h('div', { class: 'table-wrap' }, h('table', { class: 'acl-table' },
      h('thead', {}, h('tr', {}, ['Time', 'Service', 'Type', 'Target', 'Mode', 'Result'].map((x) => h('th', {}, x)))),
      h('tbody', {}, P.history.map((x) => h('tr', {},
        h('td', { class: 'nowrap' }, x.at.toLocaleTimeString()),
        h('td', {}, x.service),
        h('td', {}, kind[x.kind] || x.kind),
        h('td', { class: 'mono wrap' }, x.target, x.kind === 'prefix' && x.key ? h('div', { class: 'sub' }, 'key ' + x.key) : null),
        h('td', {}, x.kind === 'all' ? 'hard' : x.soft ? 'soft' : 'hard'),
        h('td', { class: 'wrap' }, x.ok
          ? [h('span', { class: 'badge ok' }, 'purged'), x.id ? h('div', { class: 'sub' }, 'ID ' + x.id) : null]
          : [h('span', { class: 'badge err' }, 'failed'), h('div', { class: 'sub wrap' }, x.error || '')])))))));
}
