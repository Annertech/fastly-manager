# AGENTS.md

Guidance for AI coding agents working in this repository. Read `README.md` for user-facing docs.

## Overview

Fastly Snippets is a tool for managing **Fastly VCL snippets** across several Fastly API tokens ("accounts"). It covers versions (clone, validate, activate), regular and dynamic snippets, diffs, and generated VCL. It ships in two forms that share one Go backend and one frontend:

- **Desktop app** (Wails v2, `main.go` + `app.go`). Tokens are stored in the OS keychain (`github.com/zalando/go-keyring`), with a fallback to a 0600 `tokens.json` file when no keychain exists. The desktop app opens no network port: the UI calls `App.Call(...)` in-process, and that call goes through the same `http.Handler` the server uses.
- **Web/server mode** (`cmd/server`, `Dockerfile`, `docker-compose.yml`). The same API and UI served over HTTP. Tokens are stored in `DATA_DIR/tokens.json` (0600).

Go module name: `fastly-snippet-ui`. Go version comes from `go.mod` (currently 1.26).

## Layout

| Path | Purpose |
|---|---|
| `main.go` | Desktop entry: data dir, audit log, vault choice, `wails.Run`. |
| `app.go` | `App` methods bound into the UI as `window.go.main.App.*`: `Call`, `SaveTextFile`, `SetDirty`, plus window lifecycle hooks. |
| `backend/proxy.go` | The `/api/...` HTTP API: account management, token check, and the allowlisted Fastly proxy routes. |
| `backend/accounts.go` | `Account`, `Store` (`accounts.json`), `TokenVault` with `KeyringVault` and `FileVault`. |
| `backend/web.go` | Web-mode middleware: security headers/CSP, `Host` allowlist, optional basic auth. |
| `backend/api_test.go` | Integration tests that run the API against `fakefastly`. |
| `frontend/` | Plain `index.html`, `app.js`, `app.css`, `favicon.svg`, embedded by `frontend/embed.go`. No build step. |
| `cmd/server/` | Web/Docker entry, configured by env vars (see README). |
| `fakefastly/` | In-memory imitation of the subset of the Fastly API this app uses. For tests and demos, not a faithful emulator. |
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

Desktop dev env vars: `FASTLY_API_URL` (default `https://api.fastly.com`), `FSUI_DATA_DIR` (override the data dir), `FSUI_VAULT=file` (file vault instead of the keychain). Server-mode env vars are in `README.md` and `.env.example`.

## Invariants

These are enforced in the code. Keep them when you change it.

- **Tokens never reach the UI.** The frontend refers to accounts by ID. The backend looks up the token and sends it upstream only as the `Fastly-Key` header. API responses expose at most `token_hint` (last 4 characters). `Account` has no token field. Tokens live only in a `TokenVault`, never in `accounts.json`.
- **Never log tokens.** Audit lines log account name/ID, action, method, upstream path and status, and `token_changed=true/false`, never the value.
- **Fixed allowlist of Fastly endpoints.** Only the `routes` table in `backend/proxy.go`, plus `GET /service` (service list) and `GET /tokens/self` (token check), reach Fastly. Do not add a generic pass-through. Request bodies are JSON from the UI, converted to form data, and only the keys in `allowedFormKeys` are accepted. Path segments are validated (no empty, `.`, `..` or `/`).
- **Audit log.** Every mutating route has a non-empty `audit` label and is logged as `AUDIT [...]`. Account create/update/delete are logged too. The desktop app tees `log` output to `audit.log` (0600) in the data dir. New write routes must carry an audit label.
- **Read-only is enforced in the backend.** Non-GET Fastly calls are refused with 403 when the account is read-only or the global `READ_ONLY` option is set. Hiding a button in the UI is not enough.
- **Service restrictions are enforced in the backend.** If an account lists service IDs, `serviceAllowed` rejects others.
- **Account management can be disabled** (`Options.CanManage`, `DISABLE_ACCOUNT_MANAGEMENT=1`). Respect it in any new account endpoint (including `/api/token-check`, which is gated by it).
- **CSRF header.** Every `/api/` request must carry `X-Requested-By` (`backend.CSRFHeader`). The desktop `App.Call` sets it, the web UI sends it with `fetch`.
- **Web mode security.** `WebHandler` applies a strict CSP (`default-src 'self'`), `nosniff`, `no-referrer`, `no-store`, a `Host` allowlist (DNS rebinding), and optional basic auth with constant-time comparison. Server mode defaults to listening on `127.0.0.1` and refuses a non-loopback `LISTEN` without basic auth unless `INSECURE_NO_AUTH=1` (docker-compose sets it because it publishes on localhost only).
- **Confirm before destructive or live actions.** The UI uses its in-page `ask()` / `modal()` dialogs (not `confirm()`/`prompt()`, which some webviews lack) before removing an account, deleting a snippet, pushing a dynamic snippet live, and activating a version. The activation dialog names the account and service, validates the version, and keeps Activate disabled while validation fails. Unsaved editor changes trigger a discard prompt, and the desktop window warns on close (`SetDirty` / `beforeClose`).
- **Frontend stays plain.** No bundler, npm dependencies, frameworks or external CDN loads: the CSP would block them and the assets are embedded with `//go:embed`. A new frontend file must also be added to the `//go:embed` line in `frontend/embed.go`. Build DOM with the `h()` helper and `textContent`, never `innerHTML`, so snippet content stays inert.
- **Desktop and web share one code path.** `app.js` uses `window.go.main.App.Call` when it exists, otherwise `fetch('/api' + path)`. Put new behaviour in the backend API so both modes get it, not in `app.go`.

## Testing conventions

- Tests live in `backend/api_test.go`. They spin up `fakefastly.Demo("tok")` and the real `WebHandler` with `httptest`, and use `NewFileVault` in a temp dir, so they need no network or keychain.
- When you add an API route, extend `fakefastly/fake.go` if it needs a new upstream endpoint, and add a test that covers both the success path and the read-only/forbidden path.

## Gotchas

- Desktop builds on Linux need `libgtk-3-dev`, `libwebkit2gtk-4.1-dev` and `-tags webkit2_41` (without it Wails looks for webkit2gtk-4.0). `go test ./backend` and the server/fake builds need neither. macOS builds must be made on macOS (or in CI).
- `wails build` needs `-skipbindings`: the project uses no generated `wailsjs/go` bindings and has no frontend install/build step.
- Desktop data dir: `os.UserConfigDir()/fastly-snippet-ui` (see README for each OS). Server mode uses `DATA_DIR`, which is `/data` in Docker.
- `app.go` `domReady` lifts the GTK max window size on Linux. Wails 2.17 otherwise caps maximize to the monitor the window opened on.
- Dynamic snippet content is not versioned. Saving it changes live traffic immediately.
- Never commit `.env`, tokens, `accounts.json`, `tokens.json` or `audit.log`.
