package openapi

import _ "embed"

// Spec contains the OpenAPI 3.1.0 JSON document for the SnowyS3 Control Plane.
//
//go:embed openapi.json
var Spec []byte
