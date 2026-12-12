# AGENTS.md

Guidance for AI coding agents working in this repository. Read `README.md` for user-facing docs.

## Overview

Fastly Manager (binary `fastman`, formerly Fastly Snippets) is a tool for managing **Fastly VCL snippets** across several Fastly API tokens ("accounts"). It covers versions (clone, validate, activate), regular and dynamic snippets, ACLs and their live entries, diffs, generated VCL, and a Traffic page (historical and real-time stats, activation markers, before/after comparison, rule-to-status-code map) for judging whether bot-blocking rules work. It ships in two forms that share one Go backend and one frontend:

- **Desktop app** (Wails v2, `main.go` + `app.go`). Tokens are stored in the OS keychain (`github.com/zalando/go-keyring`), with a fallback to a 0600 `tokens.json` file when no keychain exists. The desktop app opens no network port: the UI calls `App.Call(...)` in-process, and that call goes through the same `http.Handler` the server uses.
- **Web/server mode** (`cmd/server`, `Dockerfile`, `docker-compose.yml`). The same API and UI served over HTTP. Tokens are stored in `DATA_DIR/tokens.json` (0600).

Go module name: `fastly-snippet-ui`. The data dir and the keychain service also keep that name on purpose, so existing accounts and tokens survive the rename; do not change them without a migration. Go version comes from `go.mod` (currently 1.26).

## Layout

| Path | Purpose |
|---|---|
| `main.go` | Desktop entry: data dir, audit log, vault choice, `wails.Run`. |
| `app.go` | `App` methods bound into the UI as `window.go.main.App.*`: `Call`, `SaveTextFile`, `SetDirty`, plus window lifecycle hooks. |
| `backend/proxy.go` | The `/api/...` HTTP API: account management, token check, the allowlisted Fastly proxy routes (`routes`), and the dispatch of handler routes (`svcRoutes`). |
| `backend/stats.go` | Handler routes for the Traffic page: historical stats, real-time stats (`rt.fastly.com`), activations from the event log. Responses are projected to fixed field lists. |
| `backend/acl.go` | Handler routes for ACL entries: paged list, validated batch add/remove (audited). Shared helpers `pagedList`, `batchPatch`. |
| `backend/dictionaries.go` | Handler routes for edge dictionary items: paged list, validated batch upsert/delete (audited with keys only). |
| `backend/purge.go` | Handler routes for the Purge page: `GET .../purge` (active version domains, whether the path-prefix key snippet is active), `POST .../purge` (URLs, surrogate keys, `host/dir/*` wildcards turned into `fm-path:` keys), `POST .../purge-all` (needs `{"confirm":"<service id>"}`). URL purges only for hosts that are domains of the active version. |
| `backend/port.go` | `POST .../versions/{v}/port`: copy snippets (create/update/replace/delete), ACL and dictionary containers and optionally their entries/items from a source account/service/version (in the body) into this draft version. Reads the source with the source token, writes with the target token; both go through `serviceCtx`. Target must be unlocked. Dynamic content in the target changes only with `update_live_dynamic`. Answers 200 with per-item `results` and `error` when it stopped half way. |
| `backend/threats.go` | Handler routes for the Threats page: `GET .../threats?window=15m\|1h\|6h\|24h[&workspace=]` searches NGWAF requests of the window and the one before it (query built from the window list only, at most 10 pages of 100 each), projects them to fixed fields and aggregates top lists, "unusual" rows, a timeline and a sample (cached 30 s); `GET .../threats/prompt` builds the LLM prompt (IPs masked unless `mask_ips=0`, active recv/init snippets with `vcl=1`); `GET .../threats/workspaces` lists workspaces. Picking a workspace is refused for accounts limited to services. Without a readable workspace, a service linked to an Upsun project uses `upsun.go` instead (`?source=upsun` prefers it, `?codes=` filters by status); reports carry `source` and `sources`. |
| `backend/upsun.go` | Upsun as the second Threats source (sites on Upsun's managed Fastly, whose WAF data is in Signal Sciences): the Upsun API token (vault ID `upsun`, or `UPSUN_API_TOKEN`) and service links (`upsun.json`: Fastly service ID -> project, environment) on `Store`; the token exchange (bearer cached until a minute before expiry); `GET/PUT /api/upsun` (token, CanManage, checked with Upsun, audited) and `GET/PUT .../services/{sid}/upsun` (link, CanManage, allowed on read-only accounts, verified against the observability entrypoint, audited); the report built from the URL, IP and User-Agent breakdowns of the window and the one before it. |
| `backend/security.go` | `GET .../security`: NGWAF / Bot Management / DDoS Protection status per service, legacy NGWAF edge detection, 5-minute cache (`?fresh=1`). |
| `backend/accounts.go` | `Account` (with optional `client` group and `env`: production, staging, development; a client is just the accounts sharing that name, `Store.SetClient` / `PUT /api/clients` creates, edits, renames or dissolves one atomically and is gated by `CanManage`; accounts saved by 0.0.3 load with both empty), `Store` (`accounts.json`, listed sorted by client, env, name), `TokenVault` with `KeyringVault` and `FileVault`. |
| `backend/web.go` | Web-mode middleware: security headers/CSP, `Host` allowlist, optional basic auth. |
| `backend/api_test.go` | Integration tests that run the API against `fakefastly`. |
| `frontend/` | Plain `index.html`, `app.js`, `app.css`, `favicon.svg`, `dashboard.js` (Traffic page, SVG charts), `purge.js` (Purge page), `threats.js` (Threats page, draft block rules, LLM prompt dialog), `port.js` (port dialog, and the "Other environment" pickers of the Changes tab), `templates.js` (snippet templates), embedded by `frontend/embed.go`. No build step. `templates.js`, `dashboard.js`, `purge.js`, `port.js` and `threats.js` load before `app.js` and only define things; `app.js` calls them. |
| `cmd/server/` | Web/Docker entry, configured by env vars (see README). |
| `fakefastly/` | In-memory imitation of the subset of the Fastly API this app uses. For tests and demos, not a faithful emulator. `traffic.go` makes up deterministic stats, real-time data and activation events (403s rise while the active version has `error 403`); `acl.go` has ACLs and entries; `dictionaries.go` dictionaries and items (demo: `rate_limits`, `Edge_Security`, write-only `origin_secrets`); `purge.go` domains (per service, not versioned) and recorded purges (`Purges()`); `upsun.go` the Upsun token exchange and HTTP traffic breakdowns of project `demoproj01` / `main` (API token: the Fastly token plus `-upsun`; steady traffic plus a BarProbe scanner from 198.51.100.40-43 in the last 20 minutes); `security.go` product enablement, NGWAF workspaces, their list and searchable requests (`requests.go`: steady noise plus a FooScan scanner from 192.0.2.0/24 in the last 20 minutes, on the api workspace) and DDoS events (www: legacy NGWAF edge markers + DDoS log mode; api: NGWAF workspace; service-scoped tokens get 403). `Demo` backdates activations (v2 five hours ago). |
| `cmd/fakefastly/` | Runs the fake on `127.0.0.1:8099`. |
| `docs/` | README screenshots (redact account names, service IDs, token hints and client-specific VCL before adding). |
| `build/appicon.png` | Wails app icon. `build/bin/` and generated platform dirs are gitignored. |
| `.github/workflows/build.yml` | CI: gofmt/tidy/vet/test, desktop builds (macOS universal, Windows and Linux amd64), a Docker image build check, and a GitHub Release with checksums on version tags like `0.0.1` (no `v` prefix). Actions are pinned by SHA. |

## Build, run, test

```bash
go test ./backend && go vet ./...   # API tests against the in-memory fake (no network, no keychain)
go run ./cmd/server                 # http://127.0.0.1:8080 (or: docker compose up -d --build)
go run ./cmd/fakefastly &           # 127.0.0.1:8099; tokens demo, demo-readonly, demo-stage
FASTLY_API_URL=http://127.0.0.1:8099 go run ./cmd/server

go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1   # matches go.mod
wails build -skipbindings [-tags webkit2_41]                # tag on Linux only; output in build/bin/
wails dev -tags webkit2_41                                  # Linux dev mode
```

`cmd/fakefastly` flags: `-listen`, `-token` (base token name), `-deny-list` (reject `GET /service`, like a service-scoped token).

Desktop dev env vars: `FASTLY_API_URL` (default `https://api.fastly.com`), `FASTLY_RT_URL` (default `https://rt.fastly.com`, or `FASTLY_API_URL` when that is set, so the fake serves both), `UPSUN_API_URL` / `UPSUN_AUTH_URL` (default the real Upsun hosts, never `FASTLY_API_URL`; set both to the fake's URL for its demo project, token `demo-upsun`), `UPSUN_API_TOKEN`, `FSUI_DATA_DIR` (override the data dir), `FSUI_VAULT=file` (file vault instead of the keychain). Server-mode env vars are in `README.md` and `.env.example`.

## Invariants

These are enforced in the code. Keep them when you change it.

- **Tokens never reach the UI.** The frontend refers to accounts by ID. The backend looks up the token and sends it upstream only as the `Fastly-Key` header. API responses expose at most `token_hint` (last 4 characters). `Account` has no token field. Tokens live only in a `TokenVault`, never in `accounts.json`.
- **Never log tokens.** Audit lines log account name/ID, action, method, upstream path and status, and `token_changed=true/false`, never the value.
- **Fixed allowlist of Fastly endpoints.** Only these reach Fastly:
  - the `routes` table in `backend/proxy.go`
  - the handler routes in `svcRoutes`: `GET /stats/service/{id}`, `GET rt.fastly.com/v1/channel/{id}/ts/{ts}`, `GET /events` filtered to the service and `version.activate` (JSON:API, version in `attributes.metadata.version_number`), ACL entries list/batch, dictionary items list/batch, and the security probes (all GET): `/enabled-products/v1/{ngwaf,bot_management,ddos_protection}/services/{id}[/configuration]`, `/ngwaf/v1/workspaces/{id}[/events]`, `/ddos-protection/v1/events`, plus the active version's snippets/dictionaries/items for legacy NGWAF edge detection, and purging: `GET /service/{id}/version/{v}/domain`, `POST /purge/{host}/{path}` (query `?` sent as `%3F`), `POST /service/{id}/purge` (JSON `surrogate_keys`, at most 256), `POST /service/{id}/purge_all`, and for the Threats page (GET): `/ngwaf/v1/workspaces`, `/ngwaf/v1/workspaces/{id}/requests` (`q` built by the backend)
  - Upsun (not Fastly; the Upsun token goes only to the auth host, the API gets the bearer): `POST {auth}/oauth2/token` (`grant_type=api_token`), and GET `{api}/projects/{p}`, `{api}/projects/{p}/environments/{e}/observability` and its `http/breakdown/{urls,ips,user-agents}` (query built by the backend from the window and status filter lists; status classes go as `codes[]` lists because `code_slots[]` answers 500)
  - `GET /service` (service list) and `GET /tokens/self` (token check)
  - the port handler (`backend/port.go`) uses only endpoints listed above (version list, snippets incl. dynamic content, ACL/dictionary containers, entries/items batch), with two tokens

  Do not add a generic pass-through. Plain routes take JSON from the UI, convert it to form data, and accept only the keys in `allowedFormKeys`. Handler routes parse and rebuild every query parameter (stats `from`/`to`/`by` with span caps), validate bodies strictly (ACL values via `netip`, at most 1000 ops), and project responses to fixed field lists. Path segments are validated (no empty, `.`, `..` or `/`). Handler routes go through `serviceCtx`, which checks the account, the service restriction and (for writes) read-only.
- **Audit log.** Every mutating route has a non-empty `audit` label and is logged as `AUDIT [...]`. Dictionary item changes log keys only, never values (write-only dictionaries hold secrets). Account create/update/delete are logged too. The desktop app tees `log` output to `audit.log` (0600) in the data dir. New write routes must carry an audit label.
- **Read-only is enforced in the backend.** Non-GET Fastly calls are refused with 403 when the account is read-only or the global `READ_ONLY` option is set. Hiding a button in the UI is not enough.
- **Service restrictions are enforced in the backend.** If an account lists service IDs, `serviceAllowed` rejects others.
- **Account management can be disabled** (`Options.CanManage`, `DISABLE_ACCOUNT_MANAGEMENT=1`). Respect it in any new account endpoint (including `/api/token-check`, which is gated by it).
- **CSRF header.** Every `/api/` request must carry `X-Requested-By` (`backend.CSRFHeader`). The desktop `App.Call` sets it, the web UI sends it with `fetch`.
- **Web mode security.** `WebHandler` applies a strict CSP (`default-src 'self'`), `nosniff`, `no-referrer`, `no-store`, a `Host` allowlist (DNS rebinding), and optional basic auth with constant-time comparison. Server mode defaults to listening on `127.0.0.1` and refuses a non-loopback `LISTEN` without basic auth unless `INSECURE_NO_AUTH=1` (docker-compose sets it because it publishes on localhost only).
- **Confirm before destructive or live actions.** The UI uses its in-page `ask()` / `modal()` dialogs (not `confirm()`/`prompt()`, which some webviews lack) before removing an account, deleting a snippet or ACL, pushing a dynamic snippet live, adding or removing ACL entries, changing dictionary items, porting between environments (the port dialog is itself the confirmation: it names the target, shows the diff, warns on production and cross-client targets), and activating a version. The activation dialog names the account and service, validates the version, and keeps Activate disabled while validation fails. Unsaved editor changes trigger a discard prompt, and the desktop window warns on close (`SetDirty` / `beforeClose`).
- **Frontend stays plain.** No bundler, npm dependencies, frameworks or external CDN loads: the CSP would block them and the assets are embedded with `//go:embed`. A new frontend file must also be added to the `//go:embed` line in `frontend/embed.go`. Build DOM with the `h()` helper (`svgEl()` for SVG) and `textContent`, never `innerHTML`, so snippet content stays inert. Charts are hand-built SVG; series colours are the `--series-*` tokens in `app.css`, in fixed order.
- **Desktop and web share one code path.** `app.js` uses `window.go.main.App.Call` when it exists, otherwise `fetch('/api' + path)`. Put new behaviour in the backend API so both modes get it, not in `app.go`.

## Testing conventions

- Tests live in `backend/api_test.go`. They spin up `fakefastly.Demo("tok")` and the real `WebHandler` with `httptest`, and use `NewFileVault` in a temp dir, so they need no network or keychain.
- When you add an API route, extend `fakefastly/fake.go` if it needs a new upstream endpoint, and add a test that covers both the success path and the read-only/forbidden path.

## Gotchas

- Desktop builds on Linux need `libgtk-3-dev`, `libwebkit2gtk-4.1-dev` and `-tags webkit2_41` (without it Wails looks for webkit2gtk-4.0). `go test ./backend` and the server/fake builds need neither. macOS builds must be made on macOS (or in CI).
- `wails build` needs `-skipbindings`: the project uses no generated `wailsjs/go` bindings and has no frontend install/build step.
- Desktop data dir: `os.UserConfigDir()/fastly-snippet-ui` (see README for each OS). Server mode uses `DATA_DIR`, which is `/data` in Docker.
- `app.go` `domReady` lifts the GTK max window size on Linux. Wails 2.17 otherwise caps maximize to the monitor the window opened on.
- Dynamic snippet content is not versioned. Saving it changes live traffic immediately. ACL entries are the same: the ACL container is versioned, its entries are shared by every version that has it.
- Fastly stats count responses per status code, never per VCL rule. Per-minute stats are kept for about a day; the newest buckets keep growing for a few minutes, so the dashboard drops the bucket still in progress. Ratios (hit ratio, shares) are recomputed from summed counters, never averaged.
- Fastly cannot purge by pattern. Wildcard purges rely on the "path-keys" template in `templates.js` tagging objects with `fm-path:<host><dir>` keys; keep its key format, `PathKeyPrefix` and `parsePurgeURL` in `backend/purge.go` in step. `POST /purge/{url}` is not service-scoped on Fastly's side, which is why the backend checks the host against the service's domains.
- Do not chain two `ask()` dialogs: the first dialog's asynchronous `close` event resolves the second as cancelled. Put everything in one confirmation.
- Fastly's event log may be unreadable for some tokens. `/activations` then answers 200 with `unavailable`, and the UI falls back to the active version's `updated_at` (marked `≈`).
- Porting matches snippets, ACLs and dictionaries by name. A snippet's dynamic flag cannot change in place, so the port deletes and recreates it in the draft. ACL entries are matched by ip/subnet. Write-only dictionary items cannot be read, so they are never copied.
- Fastly answers `/stats/service/{id}` with 400 "No service ids available" for tokens whose user sees only some services (seen with Upsun-issued tokens), although snippets work with the same token. Not a bug here; the Traffic page explains it.
- Next-Gen WAF keeps only requests it tagged with a signal, sampled at high volume, and searches cover at most 7 days. The request field names come from Fastly's data model table (no full example is documented); signal names are read from `id`, then `type`, `name`, `detector`. Check them against a real workspace when changing `projectRequest`. Request values (User-Agent, path) come from attackers: build DOM with `h()` and keep them inside the prompt's DATA block.
- Upsun's HTTP breakdowns count only requests that reached the app (no cache hits, nothing Fastly blocked), are top lists of at most 300 entries, and are kept about 24 hours (the entrypoint's `data_retention.http_traffic`). A key missing from a full previous list is given that list's smallest count, not "new". The 24-hour window has no baseline. The real API answers HTML 404 for unknown paths and 403 for an unknown project or environment.
- Never commit `.env`, tokens, `accounts.json`, `tokens.json`, `upsun.json` or `audit.log`.
