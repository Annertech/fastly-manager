// Command server runs the UI as a local web app (also used by the Docker image).
//
// Accounts (named tokens) are managed in the UI and stored under DATA_DIR,
// with tokens in a 0600 file. FASTLY_API_TOKEN, if set, adds one extra
// account defined by the environment.
package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fastly-snippet-ui/backend"
	"fastly-snippet-ui/frontend"
)

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// loopback reports whether addr (host:port) binds only to a loopback interface.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func main() {
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		cfg, err := os.UserConfigDir()
		if err != nil {
			log.Fatal("set DATA_DIR: ", err)
		}
		dataDir = filepath.Join(cfg, "fastly-snippet-ui")
	}
	store, err := backend.OpenStore(dataDir, backend.NewFileVault(dataDir))
	if err != nil {
		log.Fatal(err)
	}
	if tok := os.Getenv("FASTLY_API_TOKEN"); tok != "" {
		env := strings.ToLower(strings.TrimSpace(os.Getenv("FASTLY_ACCOUNT_ENV")))
		switch env {
		case "", "production", "staging", "development":
		default:
			log.Fatal("FASTLY_ACCOUNT_ENV must be production, staging or development")
		}
		store.AddStatic(backend.Account{
			ID:         "env",
			Name:       envOr("FASTLY_ACCOUNT_NAME", "Default (env)"),
			ServiceIDs: splitList(os.Getenv("FASTLY_SERVICE_IDS") + "," + os.Getenv("FASTLY_SERVICE_ID")),
			Client:     strings.TrimSpace(os.Getenv("FASTLY_ACCOUNT_CLIENT")),
			Env:        env,
		}, tok)
	}

	if tok := os.Getenv("UPSUN_API_TOKEN"); tok != "" {
		store.SetUpsunStatic(tok)
	}

	sec := backend.WebSecurity{
		AllowedHosts: splitList(envOr("ALLOWED_HOSTS", "localhost,127.0.0.1,::1")),
		BasicUser:    os.Getenv("BASIC_AUTH_USER"),
		BasicPass:    os.Getenv("BASIC_AUTH_PASS"),
	}
	if (sec.BasicUser == "") != (sec.BasicPass == "") {
		log.Fatal("set both BASIC_AUTH_USER and BASIC_AUTH_PASS, or neither")
	}
	opts := backend.Options{
		APIURL:       os.Getenv("FASTLY_API_URL"),
		RTURL:        os.Getenv("FASTLY_RT_URL"),
		UpsunAPIURL:  os.Getenv("UPSUN_API_URL"),
		UpsunAuthURL: os.Getenv("UPSUN_AUTH_URL"),
		ReadOnly:     truthy(os.Getenv("READ_ONLY")),
		CanManage:    !truthy(os.Getenv("DISABLE_ACCOUNT_MANAGEMENT")),
	}
	listen := envOr("LISTEN", "127.0.0.1:8080")
	if sec.BasicUser == "" && !loopback(listen) && !truthy(os.Getenv("INSECURE_NO_AUTH")) {
		log.Fatalf("refusing to listen on %s without BASIC_AUTH_USER/BASIC_AUTH_PASS; "+
			"set INSECURE_NO_AUTH=1 if access is restricted some other way", listen)
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           backend.WebHandler(backend.NewAPI(store, opts), frontend.Assets, sec),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("fastman listening on http://%s (data=%s, accounts=%d, read_only=%v, basic_auth=%v)",
		listen, dataDir, len(store.List()), opts.ReadOnly, sec.BasicUser != "")
	log.Fatal(srv.ListenAndServe())
}
