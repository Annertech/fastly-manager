package backend

import (
	"crypto/subtle"
	"io/fs"
	"net"
	"net/http"
	"strings"
)

// WebSecurity configures the browser-facing server mode. The desktop app
// does not use it: it has no network listener.
type WebSecurity struct {
	AllowedHosts []string // accepted Host header values; "*" accepts any
	BasicUser    string
	BasicPass    string
}

// WebHandler serves the UI assets plus the API, wrapped in security middleware.
func WebHandler(api http.Handler, assets fs.FS, sec WebSecurity) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", api)
	mux.Handle("/", http.FileServer(http.FS(assets)))
	var h http.Handler = mux
	h = basicAuth(sec, h)
	h = hostCheck(sec, h)
	return securityHeaders(h)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// hostCheck blocks DNS rebinding: a malicious site resolving its own name to
// 127.0.0.1 and then calling this server same-origin.
func hostCheck(sec WebSecurity, next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, h := range sec.AllowedHosts {
		allowed[strings.ToLower(strings.Trim(h, "[]"))] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed["*"] {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			host = strings.ToLower(strings.Trim(host, "[]"))
			if !allowed[host] {
				http.Error(w, "Host "+host+" is not allowed. Add it to ALLOWED_HOSTS (comma-separated) to reach the UI under this name.", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func basicAuth(sec WebSecurity, next http.Handler) http.Handler {
	if sec.BasicUser == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		uOK := subtle.ConstantTimeCompare([]byte(u), []byte(sec.BasicUser)) == 1
		pOK := subtle.ConstantTimeCompare([]byte(p), []byte(sec.BasicPass)) == 1
		if !ok || !uOK || !pOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="fastly-snippet-ui"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
