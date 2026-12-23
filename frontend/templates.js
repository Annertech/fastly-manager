'use strict';

// Starting points for snippets, offered when creating a snippet in a draft
// version. Each one is checked with falco. The bot-blocking ones mostly return
// 403; two use another code Fastly counts on its own (400, 404), so the
// Traffic page can tell them apart; the JS challenges return 503. `{{acl}}` is
// replaced with an ACL name from the version, `{{secret}}` with a random key.
// "path-keys" is what wildcard purges on the Purge page need; its key format
// must match PathKeyPrefix in backend/purge.go.

// ---------- JavaScript challenges ----------
// A challenged request gets a themed page (503 + Retry-After) whose script
// does a short proof of work (a SHA-256 starting with "000", about 4,000
// hashes) on a token the edge signed for the client (IP, User-Agent, JA4),
// stores "<token>.<nonce>" in a cookie and reloads. The edge moves that cookie into
// a request header, so it never reaches the cache logic or origin, and checks
// it on every request (HMAC, expiry, proof of work).
//
// Two ways to install them:
// - Standalone: one "init" snippet with its own vcl_recv and vcl_error (Fastly
//   concatenates built-in subroutines), its own inline key, cookie and
//   internal status. The standalone templates can sit side by side.
// - Snippets: "recv" snippets that share one "error" snippet (the challenge
//   page), one cookie (fm_js) and one key in the private edge dictionary
//   "edge_challenge" (key "secret"). Without that key they let everything
//   through. The country ones also need the crawler ACL snippet.
// Google and Bing crawlers pass the country challenges by IP only
// (googlebot.json / bingbot.json, fetched 2026-12-11), never by User-Agent.
// `{{secret}}` is replaced with a random key when a template is applied.
// Tested with falco (lint and `falco test`).

const CHK_CRAWLERS = `  # Google: developers.google.com/static/search/apis/ipranges/googlebot.json (2026-12-11)
  "34.22.85.0"/27;
  "34.64.82.64"/28;
  "34.65.242.112"/28;
  "34.80.50.80"/28;
  "34.88.194.0"/28;
  "34.89.10.80"/28;
  "34.89.198.80"/28;
  "34.96.162.48"/28;
  "34.100.182.96"/28;
  "34.101.50.144"/28;
  "34.118.66.0"/28;
  "34.118.254.0"/28;
  "34.126.178.96"/28;
  "34.146.150.144"/28;
  "34.147.110.144"/28;
  "34.151.74.144"/28;
  "34.152.50.64"/28;
  "34.154.114.144"/28;
  "34.155.98.32"/28;
  "34.165.18.176"/28;
  "34.175.160.64"/28;
  "34.176.130.16"/28;
  "35.247.243.240"/28;
  "66.249.64.0"/19;
  "192.178.4.0"/24;
  "192.178.5.0"/27;
  "192.178.6.0"/23;
  "2001:4860:4801::"/48;
  # Bing: www.bing.com/toolbox/bingbot.json (2026-12-11)
  "13.66.139.0"/24;
  "13.66.144.0"/24;
  "13.67.10.16"/28;
  "13.69.66.240"/28;
  "13.71.172.224"/28;
  "20.15.133.160"/27;
  "20.36.108.32"/28;
  "20.43.120.16"/28;
  "20.74.197.0"/28;
  "20.79.107.240"/28;
  "20.125.163.80"/28;
  "40.77.139.0"/25;
  "40.77.167.0"/24;
  "40.77.177.0"/24;
  "40.77.178.0"/23;
  "40.77.188.0"/22;
  "40.77.202.0"/24;
  "40.79.131.208"/28;
  "40.79.186.176"/28;
  "51.105.67.0"/28;
  "52.130.224.112"/28;
  "52.167.144.0"/24;
  "52.231.148.0"/28;
  "65.55.210.0"/24;
  "139.217.52.0"/28;
  "157.55.39.0"/24;
  "191.233.204.224"/28;
  "199.30.24.0"/23;
  "207.46.13.0"/24;`;

const CHK_SHARED = { p: 'fm_chk', cookie: 'fm_js', hdr: 'X-FM-Chk', tok: 'X-FM-Chk-Token', code: 629, resp: 'fm-js-challenge', secret: 'table.lookup(edge_challenge, "secret", "")' };
const CHK_GEO = { p: 'fm_geo', cookie: 'fm_geo', hdr: 'X-FM-Geo-Chk', tok: 'X-FM-Geo-Chk-Token', code: 627, resp: 'fm-geo-challenge', secret: '"{{secret}}"' };
const CHK_PATH = { p: 'fm_path', cookie: 'fm_path', hdr: 'X-FM-Path-Chk', tok: 'X-FM-Path-Chk-Token', code: 628, resp: 'fm-path-challenge', secret: '"{{secret}}"' };

const chkIndent = (s, n) => s.split('\n').map((l) => (l ? ' '.repeat(n) + l : l)).join('\n');

// vcl_recv code: `match` sets var.<p>_hit; the rest checks the token. The
// match comes first so the list people edit is near the top of the snippet.
function chkRecv(c, match) {
  const v = 'var.' + c.p;
  return `declare local ${v}_hit BOOL;
set ${v}_hit = false;
${match}

declare local ${v}_secret STRING;
declare local ${v}_exp STRING;
declare local ${v}_sig STRING;
declare local ${v}_nonce STRING;
declare local ${v}_ip STRING;
declare local ${v}_bind STRING;
declare local ${v}_ok BOOL;

set ${v}_secret = ${c.secret};
unset req.http.${c.tok};
# Move the token from the cookie into a header, so cache rules that look at
# cookies and the origin never see it. It is still verified below.
if (req.http.Cookie:${c.cookie} ~ ".") {
  set req.http.${c.hdr} = req.http.Cookie:${c.cookie};
  unset req.http.Cookie:${c.cookie};
}

# Edge POP only: there client.ip is the real client, not a shield.
if (fastly.ff.visits_this_service == 0
    && ${v}_hit
    && ${v}_secret != ""
    && req.method != "PURGE"
    && req.method != "FASTLYPURGE") {
  set ${v}_ok = false;
  set ${v}_ip = client.ip;
  # The token is bound to the client IP, the User-Agent and the TLS
  # fingerprint (JA4), so a cookie solved in a browser fails when replayed
  # from a script on the same IP. HTTP/3 has a different JA4 than HTTP/1-2
  # for the same browser, so it binds as "h3": a browser that switches to
  # HTTP/3 is challenged once more, not in a loop.
  set ${v}_bind = ${v}_ip + "|" + digest.hash_sha256(req.http.User-Agent);
  if (fastly_info.is_h3) {
    set ${v}_bind = ${v}_bind + "|h3";
  } else {
    set ${v}_bind = ${v}_bind + "|" + tls.client.ja4;
  }
  if (req.http.${c.hdr} ~ "^([0-9]{10})[.]([0-9a-f]{64})[.]([0-9]{1,12})$") {
    set ${v}_exp = re.group.1;
    set ${v}_sig = re.group.2;
    set ${v}_nonce = re.group.3;
    if (time.is_after(std.integer2time(std.atoi(${v}_exp)), now)
        && digest.secure_is_equal(${v}_sig, regsub(digest.hmac_sha256(${v}_secret, ${v}_exp + "|" + ${v}_bind), "^0x", ""))
        && digest.hash_sha256(${v}_exp + "." + ${v}_sig + "." + ${v}_nonce) ~ "^000") {
      set ${v}_ok = true;
    }
  }
  if (!${v}_ok) {
    # Fresh token, valid for a day, bound as above.
    set ${v}_exp = strftime({"%s"}, time.add(now, 1d));
    set req.http.${c.tok} = ${v}_exp "." regsub(digest.hmac_sha256(${v}_secret, ${v}_exp + "|" + ${v}_bind), "^0x", "");
    error ${c.code} "${c.resp}";
  }
}`;
}

// vcl_error code: the challenge page.
function chkPage(c) {
  const v = 'var.' + c.p;
  return `if (obj.status == ${c.code} && obj.response == "${c.resp}") {
  declare local ${v}_reload STRING;
  # Only GET/HEAD reload automatically; never resubmit a POST.
  set ${v}_reload = "false";
  if (req.method == "GET" || req.method == "HEAD") {
    set ${v}_reload = "true";
  }
  # 503 + Retry-After so crawlers back off instead of indexing the page.
  set obj.status = 503;
  set obj.response = "Service Unavailable";
  set obj.http.Content-Type = "text/html; charset=utf-8";
  set obj.http.Cache-Control = "no-store, private";
  set obj.http.Retry-After = "300";
  set obj.http.X-Robots-Tag = "noindex";
  # Lets restart-on-5xx logic in vcl_deliver skip the challenge page.
  set obj.http.X-Chk-Challenge = "1";
  synthetic {"<!doctype html><html><head><meta charset="utf-8"><title>Checking your browser</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>
html,body{height:100%;margin:0}
body{display:flex;align-items:center;justify-content:center;padding:0 16px;background:#f5f5f5;color:#333;font:1rem/1.5 system-ui,sans-serif}
.c{box-sizing:border-box;width:100%;max-width:520px;padding:40px 24px;background:#fff;border:1px solid #ddd;border-radius:8px;text-align:center}
.c p{margin:0 0 24px}
.c a{color:inherit}
.s{width:88px;height:88px;margin:0 auto;box-sizing:border-box;border:4px solid #333;border-bottom-color:#bbb;border-radius:50%;animation:r 1s linear infinite}
@keyframes r{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.s{animation-duration:3s}}
@media (prefers-color-scheme:dark){body{background:#111;color:#ddd}.c{background:#1c1c1c;border-color:#333}.s{border-color:#ddd;border-bottom-color:#555}}
</style><noscript><style>#m,.s{display:none}</style></noscript></head><body>
<div class="c">
<p id="m">Verifying your browser&hellip;</p>
<div class="s" id="s" aria-hidden="true"></div>
<noscript><p>Please enable JavaScript to continue.</p></noscript>
</div>
<script>
(async function () {
  var m = document.getElementById("m"), k = "${c.cookie}_n";
  function fail(why, label) {
    var a = document.createElement("a");
    document.getElementById("s").style.display = "none";
    m.style.margin = "0";
    a.href = "";
    a.textContent = label;
    a.onclick = function () { try { sessionStorage.removeItem(k); } catch (e) {} };
    m.textContent = why + " ";
    m.appendChild(a);
    m.appendChild(document.createTextNode("."));
  }
  // Count reloads within 30s; give up after 2 (IP changed, cookie dropped).
  var n = 0, now = Date.now();
  try {
    var v = (sessionStorage.getItem(k) || "").split(":");
    if (now - (+v[1] || 0) < 30000) n = +v[0] || 0;
    sessionStorage.setItem(k, (n + 1) + ":" + now);
  } catch (e) {}
  if (n >= 2) return fail("Your browser could not complete the check.", "Try again");
  if (!window.crypto || !crypto.subtle) return fail("Your browser could not complete the check.", "Try again");
  // Proof of work: find a nonce whose SHA-256 starts with three zero hex digits.
  var t = ""} req.http.${c.tok} {"", i = 0, enc = new TextEncoder();
  if (!/^[0-9]+[.][0-9a-f]+$/.test(t)) return fail("Your browser could not complete the check.", "Try again");
  for (;;) {
    var h = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(t + "." + i)));
    if (h[0] === 0 && h[1] < 16) break;
    i++;
  }
  document.cookie = "${c.cookie}=" + t + "." + i + "; path=/; max-age=86400; samesite=lax" + (location.protocol === "https:" ? "; secure" : "");
  if (document.cookie.indexOf("${c.cookie}=") < 0) return fail("Please enable cookies to continue.", "Try again");
  if (!"} ${v}_reload {") return fail("Check complete.", "Continue");
  location.reload();
})();
</script>
</body></html>"};
  return(deliver);
}`;
}

// Country match, the same in both forms: a case-insensitive regex like the
// Drupal Fastly module's country block, so "gb" and "GB" both work.
function chkGeoDoc(skip) {
  return skip
    ? `# COUNTRY LIST
# Countries that are NOT challenged: ISO 3166-1 alpha-2 codes between the
# brackets, separated by "|", any case. Everyone else is challenged,
# including requests whose country is unknown.
`
    : `# COUNTRY LIST
# Countries that are challenged: ISO 3166-1 alpha-2 codes between the
# brackets, separated by "|", any case. Everyone else passes.
`;
}
const chkGeoCountry = (skip) => `${skip ? '!' : ''}(client.geo.country_code ~ "(?i)^(${skip ? 'ie|gb' : 'sg|cn'})$")`;

// recv snippet: the country list is the first rule in the snippet.
function chkGeoMatch(c, skip) {
  const v = 'var.' + c.p;
  return `${chkGeoDoc(skip)}if (${chkGeoCountry(skip)}
    # Google and Bing search crawlers always pass, by IP (not by User-Agent).
    && !(client.ip ~ fm_search_crawlers)
    # Paths that are never challenged: robots.txt and the health check.
    && req.url.path != "/robots.txt"
    && req.url.path != "/health765") {
  set ${v}_hit = true;
}`;
}

// Standalone: the country list goes in a short vcl_recv at the top of the
// snippet, above the long crawler ACL. It passes its result on in a request
// header (removed first, so clients cannot set it; removed again after use).
// Both vcl_recv parts are in this one snippet, so they run in this order.
const chkGeoPre = (skip) => `sub vcl_recv {
${chkIndent(`${chkGeoDoc(skip)}unset req.http.X-FM-Geo-Hit;
if (${chkGeoCountry(skip)}) {
  set req.http.X-FM-Geo-Hit = "1";
}`, 2)}
}

`;
const chkGeoStandaloneMatch = (c) => `# Google and Bing search crawlers always pass, by IP (not by User-Agent).
if (req.http.X-FM-Geo-Hit
    && !(client.ip ~ fm_geo_crawlers)
    # Paths that are never challenged: robots.txt and the health check.
    && req.url.path != "/robots.txt"
    && req.url.path != "/health765") {
  set var.${c.p}_hit = true;
}
unset req.http.X-FM-Geo-Hit;`;

function chkPathMatch(c) {
  const v = 'var.' + c.p;
  return `declare local ${v}_path STRING;
# Drupal decodes and case-folds paths and accepts /index.php/<path>, so match
# on the same normalised form.
set ${v}_path = std.tolower(urldecode(req.url.path));
set ${v}_path = regsuball(${v}_path, "/{2,}", "/");
set ${v}_path = regsub(${v}_path, "^/index[.]php(/|$)", "/");

# HOW TO PROTECT A PATH
# Copy one of the "|| std.prefixof(...)" lines below and change the text.
# - Plain text, no regex. Dots, dashes etc. are fine as they are.
# - Write it in lowercase, starting and ending with "/". Matching ignores case.
# - "/search/" covers /search, /search/ and everything under it, but not
#   /searching.
# - Language prefixes are not added for you. Add "/ga/search/" as its own line.
if (std.prefixof(${v}_path + "/", "/search/")
    || std.prefixof(${v}_path + "/", "/print/view/pdf/")
   ) {
  set ${v}_hit = true;
}
# Special case: /system/files is only challenged with a query string, so
# normal private file downloads (/system/files/<path>) are not affected.
if (${v}_path ~ "^/system/files/?$" && req.url.qs != "") {
  set ${v}_hit = true;
}`;
}

const CHK_NOTES = `# The site's CSP must not block the inline script on the page (a CSP set in
# vcl_deliver would). Non-browser clients (apps, API clients, uptime checks)
# that hit a challenged request are challenged too.
`;

function chkStandalone(c, title, head, match, pre = '') {
  return `# Fastly Manager: ${title} (standalone).
# Challenged visitors get a page that runs a short JavaScript proof of work,
# sets the cookie ${c.cookie} (signed with the key below, bound to the client
# IP, User-Agent and TLS fingerprint, valid for a day) and reloads. Clients
# without JavaScript or cookies never get past it; headless browsers can.
# Everything is in this "init" snippet: Fastly joins its vcl_recv and
# vcl_error with the service's, and runs them first. Changing the key
# re-challenges everyone once.
${CHK_NOTES}

${pre}${head}
sub vcl_recv {
${chkIndent(chkRecv(c, match), 2)}
}

sub vcl_error {
${chkIndent(chkPage(c), 2)}
}`;
}

function chkSnippet(title, c, match) {
  return `# Fastly Manager: ${title}.
# Needs the "JS challenge page" snippet (vcl_error) to render the page, and
# the key "secret" in the private edge dictionary "edge_challenge" (without
# it, nothing is challenged). Several of these snippets can share one page,
# key and cookie (fm_js): passing one challenge passes them all.
${CHK_NOTES}
${chkRecv(c, match)}`;
}

const geoChallengeStandalone = (skip) => chkStandalone(CHK_GEO, skip ? 'JavaScript challenge for all countries except listed' : 'JavaScript challenge for listed countries',
  `# Google and Bing search crawlers: they always pass. Only these IPs; a request
# that merely claims to be Googlebot is challenged. Keep in step with
# googlebot.json and bingbot.json.
acl fm_geo_crawlers {
${CHK_CRAWLERS}
}
`, chkGeoStandaloneMatch(CHK_GEO), chkGeoPre(skip));
// Each recv snippet needs its own local variable names (they share vcl_recv).
const CHK_SHARED_GEO = { ...CHK_SHARED, p: 'fm_chkg' };
const CHK_SHARED_PATH = { ...CHK_SHARED, p: 'fm_chkp' };
const geoChallengeSnippet = (skip) => chkSnippet(skip ? 'JavaScript challenge for all countries except listed' : 'JavaScript challenge for listed countries',
  CHK_SHARED_GEO, chkGeoMatch(CHK_SHARED_GEO, skip));
const pathChallengeStandalone = () => chkStandalone(CHK_PATH, 'JavaScript challenge for expensive paths', '', chkPathMatch(CHK_PATH));
const pathChallengeSnippet = () => chkSnippet('JavaScript challenge for expensive paths', CHK_SHARED_PATH, chkPathMatch(CHK_SHARED_PATH));

const TEMPLATES = [
  {
    label: 'Block requests without a User-Agent',
    name: 'Block empty User-Agent', type: 'recv', priority: 40,
    description: 'Browsers always send a User-Agent. Returns 400, which Fastly counts separately from your 403 rules.',
    content: `# Browsers always send a User-Agent header; many simple bots do not.
if (!req.http.User-Agent || req.http.User-Agent == "") {
  error 400 "Bad Request";
}`,
  },
  {
    label: 'Block scraping tools and scanners (User-Agent)',
    name: 'Block scraper User-Agents', type: 'recv', priority: 45,
    description: 'Matches common HTTP libraries and vulnerability scanners. Remove any your own monitoring uses, e.g. curl.',
    content: `# HTTP libraries and vulnerability scanners that announce themselves.
# Remove any your own tools use (uptime checks often send curl or Go).
if (req.http.User-Agent ~ "(?i)(python-requests|python-urllib|aiohttp|httpx|scrapy|go-http-client|java/|okhttp|libwww-perl|node-fetch|axios|wget|curl/|masscan|zgrab|nikto|sqlmap|nuclei|wpscan)") {
  error 403 "Forbidden";
}`,
  },
  {
    label: 'Block AI crawlers (User-Agent)',
    name: 'Block AI crawlers', type: 'recv', priority: 45,
    description: 'AI training and answer-engine crawlers that identify themselves. Edit the list to match your policy.',
    content: `# AI crawlers that identify themselves. Edit the list to match your policy,
# and keep robots.txt consistent with it.
if (req.http.User-Agent ~ "(?i)(GPTBot|ChatGPT-User|OAI-SearchBot|CCBot|ClaudeBot|Claude-User|anthropic-ai|Bytespider|PerplexityBot|Amazonbot|meta-externalagent|Diffbot|cohere-ai|YouBot|Timpibot|ImagesiftBot)") {
  error 403 "Forbidden";
}`,
  },
  {
    label: 'Block countries',
    name: 'Block countries', type: 'recv', priority: 30,
    description: 'Replace XX|YY with two-letter country codes. Runs at the edge only, where the client IP is known.',
    content: `# Replace XX|YY with ISO 3166-1 alpha-2 codes, e.g. "^(AA|BB)$".
# fastly.ff.visits_this_service == 0 limits it to the edge POP, where
# client.ip is the real client (not a shield).
if (fastly.ff.visits_this_service == 0 && client.geo.country_code ~ "^(XX|YY)$") {
  error 403 "Forbidden";
}`,
  },
  {
    label: 'JS-challenge all countries except listed (standalone)',
    name: 'JS challenge except countries', type: 'init', priority: 5,
    description: 'One self-contained snippet. Visitors outside the listed countries (IE and GB to start) pass a JavaScript check once a day. Google and Bing crawlers always pass, by IP. 503 with Retry-After while challenging.',
    content: geoChallengeStandalone(true),
  },
  {
    label: 'JS-challenge listed countries (standalone)',
    name: 'JS challenge countries', type: 'init', priority: 5,
    description: 'One self-contained snippet. Visitors from the listed countries (SG and CN to start) pass a JavaScript check once a day. Google and Bing crawlers always pass, by IP. 503 with Retry-After while challenging.',
    content: geoChallengeStandalone(false),
  },
  {
    label: 'JS-challenge expensive paths (standalone)',
    name: 'JS challenge paths', type: 'init', priority: 6,
    description: 'One self-contained snippet. Requests to the listed paths (search, PDF print) pass a JavaScript check once a day, answered at the edge so they never reach origin. 503 with Retry-After while challenging.',
    content: pathChallengeStandalone(),
  },
  {
    label: 'JS challenge page (vcl_error, for the recv challenges)',
    name: 'JS challenge page', type: 'error', priority: 5,
    description: 'The themed challenge page used by the "(recv)" JS-challenge snippets. Add it once per version. Also add the key "secret" to a private edge dictionary "edge_challenge".',
    content: `# Fastly Manager: JavaScript challenge page for the "(recv)" JS-challenge
# snippets. Renders requests they flag with error ${CHK_SHARED.code}. Holds no key.
${chkPage(CHK_SHARED)}`,
  },
  {
    label: 'Google and Bing crawler IPs (ACL for the recv country challenges)',
    name: 'Search crawler IPs', type: 'init', priority: 5,
    description: 'Declares the ACL fm_search_crawlers that the "(recv)" country challenges let through. From googlebot.json and bingbot.json, 2026-12-11.',
    content: `# Fastly Manager: Google and Bing search crawler IPs (fm_search_crawlers),
# used by the "(recv)" country JS challenges. Only these IPs pass; a request
# that merely claims to be Googlebot is challenged. Keep in step with
# googlebot.json and bingbot.json.
acl fm_search_crawlers {
${CHK_CRAWLERS}
}`,
  },
  {
    label: 'JS-challenge all countries except listed (recv)',
    name: 'JS challenge except countries', type: 'recv', priority: 5,
    description: 'Needs the "JS challenge page" and "Google and Bing crawler IPs" snippets and the private dictionary edge_challenge (key "secret"). Visitors outside IE and GB (to start) pass a JavaScript check once a day.',
    content: geoChallengeSnippet(true),
  },
  {
    label: 'JS-challenge listed countries (recv)',
    name: 'JS challenge countries', type: 'recv', priority: 5,
    description: 'Needs the "JS challenge page" and "Google and Bing crawler IPs" snippets and the private dictionary edge_challenge (key "secret"). Visitors from SG and CN (to start) pass a JavaScript check once a day.',
    content: geoChallengeSnippet(false),
  },
  {
    label: 'JS-challenge expensive paths (recv)',
    name: 'JS challenge paths', type: 'recv', priority: 6,
    description: 'Needs the "JS challenge page" snippet and the private dictionary edge_challenge (key "secret"). Requests to the listed paths (search, PDF print) pass a JavaScript check once a day.',
    content: pathChallengeSnippet(),
  },
  {
    label: 'Block networks by ASN',
    name: 'Block ASNs', type: 'recv', priority: 30,
    description: 'Blocks autonomous systems, e.g. hosting providers that send scraping traffic. 64496 and 64497 are placeholders.',
    content: `# Block networks by autonomous system number (ASN), e.g. hosting
# providers that send scraping traffic. 64496 and 64497 are documentation
# placeholders: replace them.
if (fastly.ff.visits_this_service == 0 && (client.as.number == 64496 || client.as.number == 64497)) {
  error 403 "Forbidden";
}`,
  },
  {
    label: 'Block IPs listed in an ACL',
    name: 'Block ACL IPs', type: 'recv', priority: 20,
    description: 'Uses an ACL from this version. Its entries can then be added or removed live, without a new version.',
    content: `# Block client IPs listed in the ACL "{{acl}}". The ACL must exist in this
# version; edit its entries live from the ACL editor.
if (fastly.ff.visits_this_service == 0 && client.ip ~ {{acl}}) {
  error 403 "Forbidden";
}`,
  },
  {
    label: 'Block probes for files the site lacks',
    name: 'Block scanner probes', type: 'recv', priority: 35,
    description: 'Scanners look for .env, .git and WordPress files. Returns 404. Remove any path your site really uses.',
    content: `# Vulnerability scanners probe for files most sites do not have.
# Remove any path your site uses (e.g. wp-login.php on WordPress).
if (req.url.path ~ "(?i)^/(\\.env|\\.git/|\\.aws/|wp-login\\.php|xmlrpc\\.php|wp-config\\.php|phpmyadmin)") {
  error 404 "Not Found";
}`,
  },
  {
    label: 'Limit search facets (facet abuse)',
    name: 'Limit facets', type: 'recv', priority: 30,
    description: 'Drupal facet links add f[0]=, f[1]=, ... Bots crawl every combination. Blocks requests with more than 6 facets (any f[...] other than f[0] to f[5]). Returns 429.',
    content: String.raw`# Facet abuse: bots crawl every combination of search facets, each one a
# cache miss. Drupal numbers active facets f[0]=, f[1]=, ... so a request with
# more than 6 facets has a key other than f[0] to f[5]; block it.
# Any other f[...] key (f[6], f[10], f[05], f[]) is blocked too.
# Long string {"..."} so VCL does not decode the %5B/%5D escapes.
# To allow N facets, change [0-5] to the indexes 0 to N-1:
# 4 facets [0-3], 10 facets [0-9], 12 facets ([0-9]|1[01]).
if (fastly.ff.visits_this_service == 0 && req.url.qs ~ {"(?i)(^|&)f(\[|%5B)(?![0-5](\]|%5D))[^&=]*(\]|%5D)="}) {
  error 429 "Too Many Facets";
}`,
  },
  {
    id: 'path-keys',
    label: 'Path-prefix surrogate keys (wildcard purge)',
    name: 'Path-prefix surrogate keys', type: 'fetch', priority: 10,
    description: 'Tags cached objects with one key per directory, so the Purge page can purge host/dir/* . Only objects cached after activation are tagged.',
    content: `# Fastly Manager: path-prefix surrogate keys for wildcard purges.
# Tags each cached object with its host and each leading directory, up to
# four levels deep. Purging "www.example.com/blog/*" on the Purge page purges
# the key "fm-path:www.example.com/blog". Existing Surrogate-Key values
# (e.g. Drupal cache tags) are kept. Objects cached before this snippet was
# active have no such keys.
declare local var.fm_path_host STRING;
declare local var.fm_path_keys STRING;
if (beresp.http.Surrogate-Key !~ "(^| )fm-path:") {
  set var.fm_path_host = "fm-path:" std.tolower(req.http.host);
  set var.fm_path_keys = var.fm_path_host;
  if (req.url.path ~ "^(/[^/]+)/") {
    set var.fm_path_keys = var.fm_path_keys " " var.fm_path_host re.group.1;
  }
  if (req.url.path ~ "^(/[^/]+/[^/]+)/") {
    set var.fm_path_keys = var.fm_path_keys " " var.fm_path_host re.group.1;
  }
  if (req.url.path ~ "^(/[^/]+/[^/]+/[^/]+)/") {
    set var.fm_path_keys = var.fm_path_keys " " var.fm_path_host re.group.1;
  }
  if (req.url.path ~ "^(/[^/]+/[^/]+/[^/]+/[^/]+)/") {
    set var.fm_path_keys = var.fm_path_keys " " var.fm_path_host re.group.1;
  }
  if (beresp.http.Surrogate-Key) {
    set beresp.http.Surrogate-Key = beresp.http.Surrogate-Key " " var.fm_path_keys;
  } else {
    set beresp.http.Surrogate-Key = var.fm_path_keys;
  }
}`,
  },
];
