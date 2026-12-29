# Fastly Manager (`fastman`)

## Why this exists

Not everyone who runs on Fastly gets access to the Fastly web UI. If your
Fastly service comes through a platform such as **Upsun / Platform.sh**, you
get API tokens but no console, so VCL snippets can only be managed through
the API. This app gives you that missing UI on top of your tokens.

![Versions, snippets and the snippet editor](docs/screenshot.png)

![Accounts dialog](docs/accounts.png)

## What it does

A desktop app (macOS, Windows, Linux) for managing **Fastly VCL snippets**,
ACLs and traffic across several Fastly API tokens.

- **Accounts**: named tokens ("Client1", "Client2 Stage", …), managed in the app.
  - Tokens live in the **OS keychain**: macOS Keychain, Windows Credential Manager, or Linux Secret Service.
  - "Check token" verifies a token and shows its scope and expiry. If the token is limited to specific services, it fills in those service IDs.
  - Optional per-account **read-only** mode and a **color stripe** (e.g. red = production).
  - **Clients**: **+ New client** (or **Organize into clients…**, shown while some accounts have no client, e.g. after upgrading from 0.0.3) groups existing tokens into a client and sets each one's environment in one step. **Edit client** renames it, moves tokens in or out, or dissolves it. Accounts and tokens themselves are untouched.
  - **Client and environment**: tokens of one client (e.g. "Acme Production", "Acme Staging") are grouped in the Account menu, and a PROD / STAGE / DEV badge shows which environment you are in.
- **Port between environments**: **Port…** (on a version) or **Copy to…** (on a snippet) copies snippets, ACLs and dictionaries from one service version into a draft of another, for example staging to production, or pulls them back the other way.
  - Pick the other account, service and version (or "new draft cloned from active"). The dialog lists every snippet as new, changed or same, with a diff, plus snippets that exist only in the target (tick to delete them there).
  - ACLs and dictionaries: the container is created when missing; entries/items can be left alone, added (set) from the source, or mirrored.
  - Live changes are opt-in: dynamic snippet content in the target is only replaced when you tick it, and entries/items copied into an existing container are live at once (the dialog says so).
  - Warns when the target is production and when source and target belong to different clients. Backends, domains and settings are never copied. Nothing is activated: validate and activate the draft with the normal flow.
- **Versions**: active, draft and locked state, comments, and dates. Clone, validate, and activate.
- **Snippets**: grouped by subroutine (each group collapses) and sorted by priority. Create, edit (name, type, priority, content), and delete them.
  A fuzzy search (<kbd>/</kbd>) finds snippets, ACLs and dictionaries by name, and snippets by content.
  The editor has line numbers and auto-indent, and <kbd>Ctrl</kbd>/<kbd>⌘</kbd>+<kbd>S</kbd> saves.
- **Dynamic snippets**: edit their content live, after an explicit confirmation that names the account and service.
- **Diffs**: compare a snippet with the active version, or compare any two versions (snippets, or the full generated VCL).
  **Changes › Other environment** compares the selected version with any version of another account or service, active ones included, e.g. staging v4 against the active production version after both went live. Dynamic snippets are compared by their live content there.
- **Activation dialog**: names the account and service, validates the version, and lists every snippet change.
  The Activate button stays disabled while validation fails.
- **Generated VCL**: view it, copy it, or save it to a file.
- **Traffic page** (top-bar toggle **Snippets | Traffic | Purge**): Fastly's traffic stats for the selected service.
  - Charts of requests, blocked responses (403 and 429), status classes, and cache vs origin load, with markers where versions were activated.
  - **Before and after**: compares the same length of time on each side of an activation, or of any point you click on a chart.
  - **Rules and their status codes**: which status code each rule in the active version returns, and how often Fastly counted it.
  - **Live**: per-second traffic for the last few minutes, to watch an activation take effect.
  - Bot management, Next-Gen WAF and DDoS counters appear when the service uses those products.
- **ACLs (IP lists)**: listed under the snippets of each version.
  - Add IPs or CIDR ranges (paste many at once) or remove them. Entries are versionless like dynamic snippets, so changes reach live traffic at once, after a confirmation.
  - Create or delete an ACL in a draft version.
- **Dictionaries (edge dictionaries)**: listed under the ACLs of each version.
  - Change values live (e.g. rate limits such as `BotLimit`), add or remove keys, after a confirmation that shows old → new.
    Each key shows which snippets use it. Fastly lists nothing of a write-only dictionary, not even its keys, so those are set or removed by key name (the page suggests the keys that snippets read from it).
  - Create or delete a dictionary in a draft version. The audit log records keys, never values.
- **Purge page**: purge the selected service's cache, hard or soft, after a confirmation that names the account and service.
  - **URLs**: one per line, scheme optional. Only hosts that are domains of the active version are accepted.
  - **Surrogate keys**: e.g. Drupal cache tags such as `node:123`, up to 256 at once.
  - **Wildcards** like `www.example.com/news/*`: Fastly cannot purge by pattern, so these purge the surrogate key `fm-path:www.example.com/news`.
    That key exists only once the **Path-prefix surrogate keys** snippet template (type `fetch`) is active; it tags objects with their host and up to four leading directories.
    Objects cached before the snippet was activated are not tagged.
  - **Purge everything**: always hard; you type the service name to confirm.
- **Security status** on the Traffic page: whether Next-Gen WAF, Bot Management and DDoS Protection are on, and what this token can read of them (see below).
- **Bot-rule templates**: "Start from template" when creating a snippet in a draft. Templates cover empty or scraper User-Agents, AI crawlers, countries, ASNs, IPs in an ACL, probes for `.env`/`.git`/WordPress files, search facet abuse, and JavaScript challenges by country or path (see [JavaScript challenge templates](#javascript-challenge-templates)).
- An **audit log** of every change is written to `audit.log` in the app's data folder (server mode logs it to stderr).

## Install

### Windows / Linux

Run `fastman.exe` (Windows) or `fastman` (Linux).

- Windows needs the WebView2 runtime, which is preinstalled on Windows 10 and 11.
- Linux needs `libwebkit2gtk-4.1-0` and `libgtk-3-0`.

### macOS

A Mac build has to be compiled on a Mac, or by the included GitHub Actions
workflow. Either:

- **GitHub:** the **build** workflow runs on every push and pull request (or Actions → build → Run workflow).
  Download `fastman-macos-universal.zip` from the run's artifacts. It also builds Windows and Linux (amd64).
  Pushing a version tag like `0.0.1` (no `v` prefix) publishes a GitHub Release with all the zips and a `SHA256SUMS.txt`.
- **Locally:** you need Xcode Command Line Tools (`xcode-select --install`) and Go ≥ 1.26.

  ```bash
  go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
  ~/go/bin/wails build -platform darwin/universal -skipbindings
  ```

  The `.app` bundle appears in `build/bin/`.

The app is not code-signed. The first time you open it, macOS blocks it:
right-click the app → **Open**, or run:

```bash
xattr -dr com.apple.quarantine /path/to/fastman.app
```

## First start

The app opens **Add account**. Fill in:

1. **Client** and **Environment**, e.g. `Client2` and Staging (optional, for grouping and porting).
2. **Name**, e.g. `Client2 Stage`.
3. **API token**. Click **Check token** to verify it.
4. **Service IDs**. Leave this empty if the token can list services.
   Upsun-issued tokens usually can't, so enter the service ID.
   "Check token" fills it in when the token itself is limited to specific services.
5. Optionally **read-only** and a **color**.

Add more accounts under **Accounts…**, and switch between them with the
**Account** menu.

Account names, colors and service IDs are stored in `accounts.json` in the
data folder. Tokens are stored only in the OS keychain. The data folder is:

| OS | Data folder |
|---|---|
| macOS | `~/Library/Application Support/fastly-snippet-ui/` |
| Windows | `%AppData%\fastly-snippet-ui\` |
| Linux | `~/.config/fastly-snippet-ui/` |

The folder (and the keychain entry name) keeps the app's original name
`fastly-snippet-ui`, so accounts and tokens carry over from earlier versions.

On Linux without a Secret Service (no GNOME Keyring or KWallet), the app falls
back to a `tokens.json` readable only by your user, and says so in the
Accounts dialog.

## How the Fastly workflow maps to the app

Fastly versions are immutable once they have been activated (they are
*locked*). To change regular snippets:

1. On the active version, click **Clone**. You get draft `vN+1`.
   If a draft already exists, the app offers to open it instead.
2. Edit, create, or delete snippets in the draft. Each save goes to Fastly right away, but nothing reaches traffic yet.
3. Use **Changes** to review the draft against the active version.
4. Click **Activate…**. Check the account and service named in the dialog, review the diff, and confirm.
   To roll back, select the previous version and activate it.

**Dynamic snippets** are the exception. Their content is not versioned, and
saving it changes live traffic immediately on every version that contains the
snippet.

## Is the new version blocking bots?

Open **Traffic** and pick a range. Each activation shows as a marker `vN`. **Before and after** compares the hours on each side of the latest activation, or of a version you pick. Watch these numbers:

- **Blocked share of requests** going up: your rules are answering more requests with 403/429.
- **Origin fetches** going down: bots often request uncached URLs, so blocking them takes load off the origin.
- **5xx share** staying flat: a jump right after an activation points at a broken rule.

Shares are more reliable than raw rates over short windows, because traffic changes over the day. Turn on **Live** right after an activation to see the effect within seconds.

**Per-rule counts.** Fastly's stats count responses per status code, not per rule. The rule table maps each rule to the code it returns (`error 403`, `set resp.status = 429`, …). It flags rules that share a code, since those cannot be told apart. To count a rule on its own, give it a code no other rule uses. Fastly counts 400, 401, 403, 404, 406, 416 and 429 individually, and the templates use 400 and 404 where that makes sense. A code's count also includes responses with that code from your origin. Exact per-rule counts need logs (log streaming or Fastly's Log Explorer), which this app does not read.

**Limits.**
- Fastly keeps per-minute stats for about a day, so the 7- and 30-day ranges are per hour.
- The newest minutes can still grow for up to ~15 minutes.
- Activation times come from Fastly's event log. If a token cannot read the event log, the app uses the version's last-updated time and marks it `≈`. In that case, click the chart where the change starts to compare at that exact point.
- If a token cannot read stats at all, the page says so. Live (real-time) data may still work.

## JavaScript challenge templates

The challenge templates send a visitor a page that runs a short proof of work in JavaScript (about 4,000 SHA-256 hashes, well under a second). The page then stores a cookie and reloads. The cookie is signed and valid for a day. It is bound to the client IP, the User-Agent and the TLS fingerprint (JA4), so a cookie solved in a browser does not work when a script replays it from the same IP. A browser that moves to HTTP/3 (different JA4) is challenged once more. Clients without JavaScript or cookies, which is most scrapers, never get past it; headless browsers can. The page answers 503 with `Retry-After`, so crawlers back off instead of indexing it. Country challenges always let Google and Bing search crawlers through, by their published IP ranges (not by User-Agent). Path challenges let nothing through.

Each challenge comes in two forms.

**Standalone** (type `init`): one snippet holds everything: its own `vcl_recv` and `vcl_error` (Fastly joins built-in subroutines that are defined more than once), the page, the crawler list and a random key filled in when you apply the template.

**Snippets** (type `recv`): the rule only. They need:
- the **JS challenge page** snippet (type `error`), once per version;
- the **Google and Bing crawler IPs** snippet (type `init`) for the country challenges;
- the key `secret` in a private (write-only) edge dictionary `edge_challenge`.

| | Standalone | Snippets |
|---|---|---|
| Setup | One snippet, nothing else | Page snippet, crawler snippet, dictionary key |
| Country and path challenge on the same request | Visitor solves two challenges (own cookie each) | One challenge covers all (shared cookie `fm_js`) |
| Key | In the snippet text: anyone who can read the service config sees it, porting copies it, changing it needs a new version | In a write-only dictionary: not readable, changed live without a new version |
| Missing key | Cannot happen | Challenges nothing (fails open) |
| Page design | Copied into each standalone snippet | Edited in one place |
| Order | Always runs first, before every `recv` snippet and before custom VCL code above `#FASTLY recv` | Runs where its priority puts it, so a `recv` allowlist with a lower priority can exempt traffic |

There is no runtime cost to standalone: both forms run the same checks (one HMAC and one SHA-256 per challenged request). The cost is in operation: the key sits in the config, a visitor can meet two challenges, and changing the page means editing every standalone snippet. Use standalone for one challenge on a service, or to try it out. Use snippets when a service has several challenges, or on production, where the key belongs in a write-only dictionary.

Do not mix the two forms for the same rule (for example, the standalone and the `recv` country challenge). Of the country variants, use one per version.

## Security status

The Traffic page asks Fastly, per service, about three security products and shows one of **On**, **Off**, **No access** or **Error** for each:

- **Next-Gen WAF.**
  - If the service has the Fastly NGWAF product, the card shows its workspace, mode, traffic share and the sources it flagged in the last 7 days. This needs a token that can read the NGWAF workspace.
  - Many services (for example those run by Upsun) use the older **edge integration** instead. The app recognises it by `ngwaf_config_*` snippets and an `Edge_Security` dictionary, whose `Enabled` item is the percentage of requests sent to the WAF.
  - That setup's rules and blocked requests live in the Signal Sciences dashboard, which a Fastly token cannot read. The card says so and links to `Edge_Security`.
- **Bot Management**: on or off, and whether ContentGuard is on.
- **DDoS Protection**: its mode and the attacks of the last 30 days.
  - In **log** mode attacks are detected but not blocked; **block** mitigates them.
  - The card also shows how many requests the stats counted as attack traffic in log mode.

Service-scoped tokens are often refused these product APIs; the card then shows **No access** with Fastly's answer. Results are cached for 5 minutes; **Refresh** on the Traffic page asks again.

## Web / Docker mode (optional)

The same UI also runs as a local web app, for a shared server or if you
prefer the browser. There, accounts are managed in the UI too, and tokens are
stored in `DATA_DIR/tokens.json` (mode 0600).

```bash
docker compose up -d --build
```

Then open <http://localhost:8080>. Data lives in the `fsui-data` volume.

Without Docker: `go run ./cmd/server`.

| Variable | Default | Meaning |
|---|---|---|
| `DATA_DIR` | user config dir (`/data` in Docker) | Where accounts and tokens are stored. |
| `FASTLY_API_TOKEN`, `FASTLY_ACCOUNT_NAME`, `FASTLY_SERVICE_IDS` (or `FASTLY_SERVICE_ID`) | — | Optional extra account defined by the environment, not editable in the UI. |
| `FASTLY_ACCOUNT_CLIENT`, `FASTLY_ACCOUNT_ENV` | — | Client group and environment (`production`, `staging`, `development`) of that account. |
| `READ_ONLY` | off | `1` blocks every change for all accounts. |
| `DISABLE_ACCOUNT_MANAGEMENT` | off | `1` stops the UI from adding, editing or deleting accounts. |
| `BASIC_AUTH_USER` / `BASIC_AUTH_PASS` | — | HTTP basic auth in front of the UI. |
| `LISTEN` | `127.0.0.1:8080` | Listen address. A non-loopback address requires basic auth (or `INSECURE_NO_AUTH=1`). |
| `INSECURE_NO_AUTH` | off | `1` allows a non-loopback `LISTEN` without basic auth. docker-compose sets it because the port is published on `127.0.0.1` only. |
| `FASTLY_API_URL` | `https://api.fastly.com` | Fastly API base URL (used with the fake Fastly for development). |
| `FASTLY_RT_URL` | `https://rt.fastly.com`, or `FASTLY_API_URL` when that is set | Fastly real-time stats base URL. |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Accepted `Host` values (DNS-rebinding protection); `*` disables the check. |

If you expose the web mode beyond localhost, set basic auth and put TLS in
front of it. Anyone who can reach the page can activate configuration.

## Security design

- The UI never receives a token. It refers to accounts by ID, and the Go
  backend attaches the token. After you save a token, the UI only ever shows
  its last four characters.
- The desktop app opens no network port. The UI calls the backend in-process.
- Only a fixed allowlist of Fastly endpoints is reachable:
  - service list and details, versions, snippets, clone, validate, activate, generated VCL, and `tokens/self`
  - ACLs and their entries, edge dictionaries and their items
  - read-only traffic stats (historical, real-time) and version activations from the event log
  - read-only security product status: enablement and configuration of NGWAF, Bot Management and DDoS Protection,
    the NGWAF workspace and its events, and DDoS Protection events

  Porting between environments re-uses only these endpoints, reads the source with the source account's token
  and writes the target with the target's (both checked for read-only and service restrictions).
  Backends, domains, purging and so on cannot be touched. Stats parameters are validated and rebuilt by the
  backend, and responses are cut down to the fields the UI uses.
- A service restriction on an account is enforced by the backend, not just
  hidden in the UI. Read-only accounts are refused writes on the backend,
  including ACL entry and dictionary item changes.
- Web mode adds CSRF protection (a required custom header), a `Host`
  allowlist, and optional basic auth.

## Development

```
main.go, app.go      desktop entry (Wails); app.go holds the methods bound into the UI
backend/             API, account store, keychain/file vaults, web-mode middleware,
                     traffic stats (stats.go), ACL entries (acl.go), dictionary items
                     (dictionaries.go), security product status (security.go),
                     porting between environments (port.go)
frontend/            plain HTML/CSS/JS, no build step (dashboard.js = Traffic page,
                     templates.js = snippet templates, port.js = port dialog)
cmd/server/          web/Docker entry
fakefastly/, cmd/fakefastly/   in-memory fake of the Fastly API, for tests and demos
```

```bash
go test ./backend
go run ./cmd/fakefastly &     # fake API on :8099; tokens demo, demo-readonly, demo-stage
                              # (also serves made-up traffic, real-time data, events and ACLs)
FASTLY_API_URL=http://127.0.0.1:8099 go run ./cmd/server   # or: ... wails dev
```

On Linux, add `-tags webkit2_41` to `wails build` and `wails dev`.

## Author

Bill Seremetis

## License

[MIT](LICENSE)
