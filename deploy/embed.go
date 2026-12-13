// Package deploy embeds static runtime policy artifacts such as deploy/seccomp.json.
package deploy

import _ "embed"

// DefaultSeccompJSON holds the canonical hardened OCI seccomp profile committed in deploy/seccomp.json.
//
//go:embed seccomp.json
var DefaultSeccompJSON []byte
