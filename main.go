// Fastly Manager desktop app (Wails). Build with `wails build`; see README.
package main

import (
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"

	"fastly-snippet-ui/backend"
	"fastly-snippet-ui/frontend"
)

func dataDir() string {
	if d := os.Getenv("FSUI_DATA_DIR"); d != "" {
		return d
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	return filepath.Join(cfg, "fastly-snippet-ui")
}

func main() {
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatal(err)
	}
	// Every change made through the app is appended to audit.log in the data dir.
	if f, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(io.MultiWriter(os.Stderr, f))
		defer f.Close()
	}

	// Tokens go to the OS keychain. If there is none (e.g. Linux without a
	// Secret Service), fall back to a 0600 file and say so in the UI.
	var vault backend.TokenVault = backend.KeyringVault{}
	warning := ""
	if os.Getenv("FSUI_VAULT") == "file" {
		vault = backend.NewFileVault(dir)
	} else if err := backend.ProbeKeyring(); err != nil {
		vault = backend.NewFileVault(dir)
		warning = "No OS keychain available (" + err.Error() + "). Tokens are stored in a file readable only by your user."
	}
	store, err := backend.OpenStore(dir, vault)
	if err != nil {
		log.Fatal(err)
	}
	store.Warning = warning
	if tok := os.Getenv("UPSUN_API_TOKEN"); tok != "" {
		store.SetUpsunStatic(tok)
	}

	api := backend.NewAPI(store, backend.Options{
		APIURL:       os.Getenv("FASTLY_API_URL"), // empty = https://api.fastly.com
		RTURL:        os.Getenv("FASTLY_RT_URL"),  // empty = https://rt.fastly.com, or FASTLY_API_URL when set
		UpsunAPIURL:  os.Getenv("UPSUN_API_URL"),  // empty = https://api.upsun.com
		UpsunAuthURL: os.Getenv("UPSUN_AUTH_URL"), // empty = https://auth.upsun.com
		CanManage:    true,
	})
	app := NewApp(api)

	err = wails.Run(&options.App{
		Title:     "Fastly Manager",
		Width:     1440,
		Height:    900,
		MinWidth:  960,
		MinHeight: 600,
		AssetServer: &assetserver.Options{
			Assets: frontend.Assets,
		},
		BackgroundColour: &options.RGBA{R: 246, G: 247, B: 249, A: 255},
		OnStartup:        app.startup,
		OnDomReady:       app.domReady,
		OnBeforeClose:    app.beforeClose,
		Bind:             []interface{}{app},
		Mac: &mac.Options{
			About: &mac.AboutInfo{Title: "Fastly Manager", Message: "Manage Fastly VCL snippets, ACLs and traffic."},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
