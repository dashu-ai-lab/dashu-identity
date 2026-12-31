package main

import (
	"net/http"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// configureNativeGatewayExchange installs the desktop gateway token exchange
// when the deployment supplies a backend that verifies the live platform
// session, device binding, delegation and audience. It fails closed when the
// backend or HTTPS origin is missing; the platform session token is never
// forwarded to the gateway by that backend.
func configureNativeGatewayExchange(opts *identity.Options, backend identity.NativeGatewayBackend, publicOrigin string) error {
	if opts == nil || backend == nil || publicOrigin == "" {
		return identity.ErrInvalidLogin
	}
	if opts.Operations == nil {
		opts.Operations = make(map[string]http.Handler)
	}
	if _, exists := opts.Operations[identity.ExchangeNativeGatewayTokenOp]; exists {
		return identity.ErrInvalidLogin
	}
	h, err := identity.NewNativeGatewayExchangeHandler(backend, publicOrigin)
	if err != nil {
		return err
	}
	opts.Operations[identity.ExchangeNativeGatewayTokenOp] = h
	return nil
}
