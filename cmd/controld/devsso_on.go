//go:build devsso

package main

// devSSOBuilt reports whether this binary may serve the developer SSO login
// (-dev-sso). Only `go build -tags devsso` sets it.
const devSSOBuilt = true
