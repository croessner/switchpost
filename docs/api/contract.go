// Package api carries the published HTTP contracts for the programs that read
// them.
package api

import _ "embed"

// AdminV1 is the contract of the management API.
//
//go:embed admin-v1.yaml
var AdminV1 []byte
