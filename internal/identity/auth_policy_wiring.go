package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
)

// AuthPolicyWiring binds the tenant policy handlers to the set of registered
// management peers. It is deliberately constructed by the deployment layer: a
// real tenant-permission authority (AuthPolicyAuthorizer) and a verified
// deployment/runtime transition must be supplied. The generic Options.Internal
// callback alone must never authorize policy management.
type AuthPolicyWiring struct {
	handlers map[string]http.Handler
	pins     [][]byte
}

// NewAuthPolicyWiring assembles the policy handlers with a management authorizer
// and a fixed set of CA-verified management certificate pins. It fails closed
// when any dependency is missing. No management subject is inferred from a
// request header; the authorizer resolves it from the verified caller.
func NewAuthPolicyWiring(
	store AuthPolicyBackend,
	authorize AuthPolicyAuthorizer,
	managementPins []string,
) (*AuthPolicyWiring, error) {
	if store == nil || authorize == nil || len(managementPins) == 0 {
		return nil, ErrPolicyUnavailable
	}
	handlers, err := NewAuthPolicyHandlers(store, authorize)
	if err != nil {
		return nil, err
	}
	var pins [][]byte
	seen := make(map[string]bool, len(managementPins))
	for _, value := range managementPins {
		pin, err := hex.DecodeString(value)
		if err != nil || len(pin) != sha256.Size || seen[value] {
			return nil, ErrPolicyUnavailable
		}
		seen[value] = true
		pins = append(pins, pin)
	}
	return &AuthPolicyWiring{handlers: handlers, pins: pins}, nil
}

// Install adds the policy handlers and a peer-scoped authorization callback to
// opts. Only the two policy operations are allowed, and only for an exact
// pinned leaf on a CA-verified TLS 1.3 connection. Existing operations and
// internal authorizers are preserved.
func (w *AuthPolicyWiring) Install(opts *Options) error {
	if w == nil || opts == nil {
		return ErrPolicyUnavailable
	}
	if opts.Operations == nil {
		opts.Operations = make(map[string]http.Handler)
	}
	for name := range w.handlers {
		if _, exists := opts.Operations[name]; exists {
			return ErrPolicyUnavailable
		}
	}
	previous := opts.Internal
	for name, handler := range w.handlers {
		opts.Operations[name] = handler
	}
	opts.Internal = func(r *http.Request, operation string) bool {
		if operation != GetAuthPolicyOperation && operation != PutAuthPolicyOperation {
			return previous != nil && previous(r, operation)
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			return false
		}
		sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		for _, pin := range w.pins {
			if subtle.ConstantTimeCompare(pin, sum[:]) == 1 {
				return true
			}
		}
		return false
	}
	return nil
}
