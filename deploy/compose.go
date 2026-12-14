// Package deploy embeds the public installation template, never local settings.
package deploy

import _ "embed"

//go:embed compose.yaml
var Compose string
