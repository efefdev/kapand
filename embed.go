// Package kapand exists only to embed files that live at the repository root.
package kapand

import _ "embed"

// ExampleConfig is config.example.toml, the template `kapan init` writes.
//
//go:embed config.example.toml
var ExampleConfig []byte
