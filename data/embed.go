// Package data holds the plain files that drive the tool: the legal deadlines
// and the notification templates. They are kept as data, not code, so that
// people who do not write Go can read and correct them.
package data

import "embed"

// Deadlines is the content of deadlines.yaml.
//
//go:embed deadlines.yaml
var Deadlines []byte

// Templates holds the notification draft templates.
//
//go:embed templates/*.tmpl
var Templates embed.FS
