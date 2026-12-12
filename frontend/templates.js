'use strict';

// Starting points for snippets, offered when creating a snippet in a draft
// version. Each one is checked with falco. The bot-blocking ones mostly return
// 403; two use another code Fastly counts on its own (400, 404), so the
// Traffic page can tell them apart. `{{acl}}` is replaced with an ACL name
// from the version. "path-keys" is what wildcard purges on the Purge page need;
// its key format must match PathKeyPrefix in backend/purge.go.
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
