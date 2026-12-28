package web

import "embed"

// Dist holds the compiled React console built with `npm run build` inside web/.
// Committed to the repo so running Kasauti requires only Go.
//
//go:embed all:dist
var Dist embed.FS
