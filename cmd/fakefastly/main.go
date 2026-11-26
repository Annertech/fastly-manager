// Command fakefastly serves an in-memory imitation of the Fastly API with demo
// data, so the UI can be tried without a real Fastly account:
//
//	go run ./cmd/fakefastly &   # listens on 127.0.0.1:8099, token "demo"
//	FASTLY_API_URL=http://127.0.0.1:8099 go run ./cmd/server     # then add tokens in the UI
package main

import (
	"flag"
	"log"
	"net/http"

	"fastly-snippet-ui/fakefastly"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8099", "address to listen on")
	token := flag.String("token", "demo", "API token the fake accepts")
	denyList := flag.Bool("deny-list", false, "reject GET /service like a service-scoped token")
	flag.Parse()
	f := fakefastly.Demo(*token)
	f.DenyList = *denyList
	log.Printf("fake Fastly API on http://%s (tokens %q, %q, %q)", *addr, *token, *token+"-readonly", *token+"-stage")
	log.Fatal(http.ListenAndServe(*addr, f))
}
