# Fastly Snippets

## Why this exists

Not everyone who runs on Fastly gets access to the Fastly web UI. If your
Fastly service comes through a platform such as **Upsun / Platform.sh**, you
get API tokens but no console, so VCL snippets can only be managed through
the API. This app gives you that missing UI on top of your tokens.

![Versions, snippets and the snippet editor](docs/screenshot.png)

![Accounts dialog](docs/accounts.png)

## What it does

A desktop app (macOS, Windows, Linux) for managing **Fastly VCL snippets**
across several Fastly API tokens.

- **Accounts**: named tokens ("Client1", "Client2 Stage", …), managed in the app.
  - Tokens live in the **OS keychain**: macOS Keychain, Windows Credential Manager, or Linux Secret Service.
  - "Check token" verifies a token and shows its scope and expiry. If the token is limited to specific services, it fills in those service IDs.
  - Optional per-account **read-only** mode and a **color stripe** (e.g. red = production).
- **Versions**: active, draft and locked state, comments, and dates. Clone, validate, and activate.
- **Snippets**: grouped by subroutine and sorted by priority. Create, edit (name, type, priority, content), and delete them.
  The editor has line numbers and auto-indent, and <kbd>Ctrl</kbd>/<kbd>⌘</kbd>+<kbd>S</kbd> saves.
- **Dynamic snippets**: edit their content live, after an explicit confirmation that names the account and service.
- **Diffs**: compare a snippet with the active version, or compare any two versions (snippets, or the full generated VCL).
- **Activation dialog**: names the account and service, validates the version, and lists every snippet change.
  The Activate button stays disabled while validation fails.
- **Generated VCL**: view it, copy it, or save it to a file.
- An **audit log** of every change is written to `audit.log` in the app's data folder (server mode logs it to stderr).

## Install

### Windows / Linux

Run `fastly-snippets.exe` (Windows) or `fastly-snippets` (Linux).

- Windows needs the WebView2 runtime, which is preinstalled on Windows 10 and 11.
- Linux needs `libwebkit2gtk-4.1-0` and `libgtk-3-0`.

### macOS

A Mac build has to be compiled on a Mac, or by the included GitHub Actions
workflow. Either:

- **GitHub:** the **build** workflow runs on every push and pull request (or Actions → build → Run workflow).
  Download `fastly-snippets-macos-universal.zip` from the run's artifacts. It also builds Windows and Linux (amd64).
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
xattr -dr com.apple.quarantine /path/to/fastly-snippets.app
```

## First start

The app opens **Add account**. Fill in:

1. **Name**, e.g. `Client2 Stage`.
2. **API token**. Click **Check token** to verify it.
3. **Service IDs**. Leave this empty if the token can list services.
   Upsun-issued tokens usually can't, so enter the service ID.
   "Check token" fills it in when the token itself is limited to specific services.
4. Optionally **read-only** and a **color**.

Add more accounts under **Accounts…**, and switch between them with the
**Account** menu.

Account names, colors and service IDs are stored in `accounts.json` in the
data folder. Tokens are stored only in the OS keychain. The data folder is:

| OS | Data folder |
|---|---|
| macOS | `~/Library/Application Support/fastly-snippet-ui/` |
| Windows | `%AppData%\fastly-snippet-ui\` |
| Linux | `~/.config/fastly-snippet-ui/` |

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
| `READ_ONLY` | off | `1` blocks every change for all accounts. |
| `DISABLE_ACCOUNT_MANAGEMENT` | off | `1` stops the UI from adding, editing or deleting accounts. |
| `BASIC_AUTH_USER` / `BASIC_AUTH_PASS` | — | HTTP basic auth in front of the UI. |
| `LISTEN` | `127.0.0.1:8080` | Listen address. A non-loopback address requires basic auth (or `INSECURE_NO_AUTH=1`). |
| `INSECURE_NO_AUTH` | off | `1` allows a non-loopback `LISTEN` without basic auth. docker-compose sets it because the port is published on `127.0.0.1` only. |
| `FASTLY_API_URL` | `https://api.fastly.com` | Fastly API base URL (used with the fake Fastly for development). |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Accepted `Host` values (DNS-rebinding protection); `*` disables the check. |

If you expose the web mode beyond localhost, set basic auth and put TLS in
front of it. Anyone who can reach the page can activate configuration.

## Security design

- The UI never receives a token. It refers to accounts by ID, and the Go
  backend attaches the token. After you save a token, the UI only ever shows
  its last four characters.
- The desktop app opens no network port. The UI calls the backend in-process.
- Only a fixed allowlist of Fastly endpoints is reachable: service list and details, versions, snippets,
  clone, validate, activate, generated VCL, and `tokens/self`. Backends,
  domains, purging and so on cannot be touched.
- A service restriction on an account is enforced by the backend, not just
  hidden in the UI. Read-only accounts are refused writes on the backend.
- Web mode adds CSRF protection (a required custom header), a `Host`
  allowlist, and optional basic auth.

## Development

```
main.go, app.go      desktop entry (Wails); app.go holds the methods bound into the UI
backend/             API, account store, keychain/file vaults, web-mode middleware
frontend/            plain HTML/CSS/JS, no build step
cmd/server/          web/Docker entry
fakefastly/, cmd/fakefastly/   in-memory fake of the Fastly API, for tests and demos
```

```bash
go test ./backend
go run ./cmd/fakefastly &     # fake API on :8099; tokens demo, demo-readonly, demo-stage
FASTLY_API_URL=http://127.0.0.1:8099 go run ./cmd/server   # or: ... wails dev
```

On Linux, add `-tags webkit2_41` to `wails build` and `wails dev`.

## Author

Bill Seremetis

## License

[MIT](LICENSE)
