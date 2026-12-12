// Package frontend embeds the UI (plain HTML/CSS/JS, no build step).
package frontend

import "embed"

//go:embed index.html app.js app.css favicon.svg dashboard.js purge.js port.js templates.js threats.js
var Assets embed.FS
