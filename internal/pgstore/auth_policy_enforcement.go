package pgstore

import (
	"context"
	"database/sql"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// Policy-aware login instances and policy writers must share the same primary
// database. The legacy pilot must not serve a tenant managed by this policy.
func (s *Login) beginLoginOperation(ctx context.Context) (*sql.Tx, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	if err = s.checkLoginPolicy(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (s *Login) checkLoginPolicy(ctx context.Context, tx *sql.Tx) error {
	if !s.RequireAuthPolicy {
		return nil
	}
	// Acquire before any binding/session row lock. A policy change either
	// precedes the operation or waits for it and revokes its issued session.
	if _, err := tx.ExecContext(ctx, sharedAuthPolicyLock, s.Tenant); err != nil {
		return err
	}
	var enabled bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM identity_auth.identity_auth_policy_method
		WHERE tenant_id=$1 AND method=$2 AND connection_id=$3 AND enabled)`,
		s.Tenant, s.providerName(), s.Connection).Scan(&enabled)
	if err != nil {
		return err
	}
	if !enabled {
		return identity.ErrIdentityDenied
	}
	return nil
}

// PolicyDeploymentAuthority validates the existing tenant, registered sources,
// directory and readiness of every selected login adapter. It must also attest
// that all login instances for the tenant enforce the shared policy lock.
type PolicyDeploymentAuthority func(context.Context, *sql.Tx, identity.AuthPolicy) error

// PolicyRuntimeRevoker must revoke dependent runtime delegations using durable
// source provenance in the same transaction. Employee-only revocation would
// also revoke unrelated login sources, and is not a valid implementation.
type PolicyRuntimeRevoker func(context.Context, *sql.Tx, identity.AuthPolicy, []identity.AuthMethod) error

// NewSourcePolicyTransition implements the platform-session portion of source
// removal, but requires the deployment and runtime authorities before use.
func NewSourcePolicyTransition(
	validate PolicyDeploymentAuthority, revokeRuntime PolicyRuntimeRevoker,
) (AuthPolicyTransition, error) {
	return newSourcePolicyTransition(validate, revokeRuntime, false)
}

// NewPasswordAwareSourcePolicyTransition requires the candidate session schema
// and a runtime revoker that understands internal-account task provenance.
// The deployment validator must prove both before the transition is enabled.
func NewPasswordAwareSourcePolicyTransition(
	validate PolicyDeploymentAuthority, revokeRuntime PolicyRuntimeRevoker,
) (AuthPolicyTransition, error) {
	return newSourcePolicyTransition(validate, revokeRuntime, true)
}

func newSourcePolicyTransition(
	validate PolicyDeploymentAuthority, revokeRuntime PolicyRuntimeRevoker, passwordAware bool,
) (AuthPolicyTransition, error) {
	if validate == nil || revokeRuntime == nil {
		return nil, identity.ErrPolicyUnavailable
	}
	return func(ctx context.Context, tx *sql.Tx, previous, next identity.AuthPolicy) error {
		if err := validate(ctx, tx, next); err != nil {
			return err
		}
		if previous.Revision == 0 {
			// Existing unclassified login history needs an explicit migration;
			// initial policy creation must never implicitly adopt old sessions.
			var legacy bool
			const existing = `SELECT EXISTS (SELECT 1 FROM identity_auth.identity_login_transaction WHERE tenant_id=$1)`
			if err := tx.QueryRowContext(ctx, existing, next.Tenant).Scan(&legacy); err != nil {
				return err
			}
			if passwordAware {
				const localHistory = `SELECT EXISTS (SELECT 1 FROM identity_auth.identity_platform_session
					WHERE tenant_id=$1 AND source_kind='localaccount')`
				var local bool
				if err := tx.QueryRowContext(ctx, localHistory, next.Tenant).Scan(&local); err != nil {
					return err
				}
				legacy = legacy || local
			}
			if legacy {
				return identity.ErrPolicyUnavailable
			}
		}
		removed := removedMethods(previous, next)
		if err := revokeRuntime(ctx, tx, next, removed); err != nil {
			return err
		}
		for _, source := range removed {
			if source.Method == "localaccount" {
				if !passwordAware {
					return identity.ErrPolicyUnavailable
				}
				if err := revokePasswordSessions(ctx, tx, next.Tenant); err != nil {
					return err
				}
				continue
			}
			if err := revokeProviderSessions(ctx, tx, next.Tenant, source.ConnectionID); err != nil {
				return err
			}
		}
		return nil
	}, nil
}

func removedMethods(previous, next identity.AuthPolicy) []identity.AuthMethod {
	keep := make(map[identity.AuthMethod]bool, len(next.Methods))
	for _, m := range next.Methods {
		keep[m] = true
	}
	removed := make([]identity.AuthMethod, 0)
	for _, m := range previous.Methods {
		if !keep[m] {
			removed = append(removed, m)
		}
	}
	return removed
}

// Tombstone local sessions rather than relying on a temporary policy flag;
// re-enabling the source must not revive tokens issued before its removal.
func revokePasswordSessions(ctx context.Context, tx *sql.Tx, tenant string) error {
	const query = `UPDATE identity_auth.identity_platform_session
		SET revoked_at=clock_timestamp(),logout_key_digest=NULL,recovery_ciphertext=NULL
		WHERE tenant_id=$1 AND source_kind='localaccount' AND revoked_at IS NULL`
	_, err := tx.ExecContext(ctx, query, tenant)
	return err
}

func revokeProviderSessions(ctx context.Context, tx *sql.Tx, tenant, connection string) error {
	// Invalidate unfinished authorization codes and all active sessions for the
	// removed connection, without disabling the employee's organization binding.
	if _, err := tx.ExecContext(ctx, `UPDATE identity_auth.identity_login_transaction
		SET expires_at=LEAST(expires_at,clock_timestamp()) WHERE tenant_id=$1 AND connection_id=$2
		AND expires_at>clock_timestamp()`, tenant, connection); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE identity_auth.identity_platform_session
		SET revoked_at=clock_timestamp(),logout_key_digest=NULL,recovery_ciphertext=NULL
		WHERE tenant_id=$1 AND connection_id=$2 AND revoked_at IS NULL`, tenant, connection)
	return err
}
