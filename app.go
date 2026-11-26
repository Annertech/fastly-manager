package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	goruntime "runtime"
	"strings"
	"sync/atomic"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"fastly-snippet-ui/backend"
)

// App holds the methods bound into the UI as window.go.main.App.*.
type App struct {
	ctx   context.Context
	api   http.Handler
	dirty atomic.Bool
}

func NewApp(api http.Handler) *App { return &App{api: api} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// domReady lifts the Linux maximum window size. With no MaxWidth set, Wails
// (2.17) pins the GTK max size to the monitor the window opened on, so on a
// wider second monitor, or after moving the window, maximize stops short on
// the X axis. Windows and macOS impose no maximum.
func (a *App) domReady(ctx context.Context) {
	if goruntime.GOOS == "linux" {
		runtime.WindowSetMaxSize(ctx, 32000, 32000)
	}
}

// CallResult is the response of an in-process API call.
type CallResult struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// Call runs one request through the backend API in-process (no network port).
func (a *App) Call(method, path, body string) CallResult {
	if !strings.HasPrefix(path, "/api/") {
		return CallResult{Status: 400, Body: `{"msg":"bad path"}`}
	}
	req, err := http.NewRequestWithContext(a.ctx, method, path, strings.NewReader(body))
	if err != nil {
		return CallResult{Status: 400, Body: `{"msg":"bad request"}`}
	}
	req.Header.Set(backend.CSRFHeader, "desktop")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	a.api.ServeHTTP(rec, req)
	return CallResult{Status: rec.Code, Body: rec.Body.String()}
}

// SaveTextFile shows a native Save dialog and writes content to the chosen
// path. It returns the path, or "" if the user cancelled.
func (a *App) SaveTextFile(defaultName, content string) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		DefaultFilename: defaultName,
		Filters:         []runtime.FileFilter{{DisplayName: "VCL (*.vcl)", Pattern: "*.vcl"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return path, os.WriteFile(path, []byte(content), 0o644)
}

// SetDirty is called by the UI so closing the window can warn about unsaved edits.
func (a *App) SetDirty(d bool) { a.dirty.Store(d) }

func (a *App) beforeClose(ctx context.Context) (prevent bool) {
	if !a.dirty.Load() {
		return false
	}
	res, err := runtime.MessageDialog(ctx, runtime.MessageDialogOptions{
		Type:          runtime.QuestionDialog,
		Title:         "Unsaved changes",
		Message:       "You have unsaved snippet changes. Quit anyway and discard them?",
		Buttons:       []string{"Quit", "Cancel"},
		DefaultButton: "Cancel",
		CancelButton:  "Cancel",
	})
	if err != nil {
		return false
	}
	return !(res == "Quit" || res == "Yes" || res == "Ok")
}
