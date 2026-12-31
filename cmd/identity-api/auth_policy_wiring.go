package main

import (
	"database/sql"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/pgstore"
)

// PolicyManagementDependencies carries the external authorities that the
// tenant policy routes require. They are supplied by the deployment layer,
// which must own the tenant-permission authority, the deployment/runtime
// transition and the trusted management CA. The identity process does not
// synthesize any of these authorities.
type PolicyManagementDependencies struct {
	Store          identity.AuthPolicyBackend
	Authorize      identity.AuthPolicyAuthorizer
	ManagementPins []string
}

// configureAuthPolicy installs tenant policy management into opts. It fails
// when any dependency is missing, so an incompletely configured process never
// opens the routes. The caller is responsible for adding the management CA to
// the server TLS trust pool so the handler's peer check and this wiring's pin
// check both hold. It is called only by deployments that have a real
// tenant-permission authority and verified management peers.
func configureAuthPolicy(opts *identity.Options, deps PolicyManagementDependencies) error {
	if opts == nil || deps.Store == nil || deps.Authorize == nil || len(deps.ManagementPins) == 0 {
		return identity.ErrPolicyUnavailable
	}
	wiring, err := identity.NewAuthPolicyWiring(deps.Store, deps.Authorize, deps.ManagementPins)
	if err != nil {
		return err
	}
	return wiring.Install(opts)
}

// newPolicyStore builds the PostgreSQL policy backend from a verified
// deployment validator and runtime revoker. It is a dependency factory for the
// deployment layer, not a default authority.
func newPolicyStore(db *sql.DB, transition pgstore.AuthPolicyTransition) (identity.AuthPolicyBackend, error) {
	if db == nil || transition == nil {
		return nil, identity.ErrPolicyUnavailable
	}
	return pgstore.NewAuthPolicies(db, transition)
}
