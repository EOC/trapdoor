// Package web embeds the decoy client so edge mode can serve and inject it.
package web

import _ "embed"

//go:embed decoy-client.js
var DecoyClientJS []byte
