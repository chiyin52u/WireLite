package web

import "embed"

// Dist holds the compiled Vue UI.
//
//go:embed all:dist
var Dist embed.FS
