//go:build !devsso

package main

// devSSOBuilt reports whether this binary may serve the developer SSO login
// (-dev-sso). Release builds leave it off: dev SSO signs a JWT for any
// org/user without authenticating anyone.
const devSSOBuilt = false
