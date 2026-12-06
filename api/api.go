// Package api embeds the OpenAPI contract, so the service can publish the
// exact specification it was built and tested against.
package api

import _ "embed"

// Spec is api/openapi.yaml.
//
//go:embed openapi.yaml
var Spec []byte
