package pgstore

import (
	"context"
	"database/sql"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

const sharedAuthPolicyLock = `SELECT pg_advisory_xact_lock_shared(
	hashtextextended('identity-auth-policy:' || $1::text, 0))`

// RecordTaskLoginOrigin is for trusted task admission after the task and its
// submitter have been authorized. Queue publication must wait for this write.
// The source is derived from the live platform session, not from task input.
func (s *SessionExchange) RecordTaskLoginOrigin(ctx context.Context, taskID, employee, sessionID string) error {
	if !s.scope.RequireAuthPolicy || taskID == "" || employee == "" || sessionID == "" {
		return identity.ErrIdentityDenied
	}
	tx, err := s.scope.beginLoginOperation(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Check the original session, including the provider binding and logout.
	p, err := s.taskSession(tx.QueryRowContext(ctx, lookupTaskSession+" FOR UPDATE OF s", s.sessionArgs(sessionID)...))
	if err != nil {
		return err
	}
	if p.EmployeeID != employee {
		return identity.ErrIdentityDenied
	}
	sc := s.scope
	if err := insertTaskLoginOrigin(ctx, tx, sc.Tenant, sc.Environment, taskID, employee, sessionID, sc.providerName(), &sc.Connection); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordTaskLoginOrigin persists password provenance. Startup requires the
// isolated admission guard; password-origin Worker execution remains disabled.
func (s *PasswordSessions) RecordTaskLoginOrigin(ctx context.Context, taskID, employee, sessionID string) error {
	if taskID == "" || employee == "" || sessionID == "" || len(sessionID) > 128 {
		return identity.ErrIdentityDenied
	}
	sc := s.core.scope
	tx, err := sc.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := s.lockLocalSession(ctx, tx, localSessionByID, sessionID, false)
	if err != nil {
		return err
	}
	p, err := s.core.taskSessionRecord(r)
	if err != nil {
		return err
	}
	if p.EmployeeID != employee {
		return identity.ErrIdentityDenied
	}
	if err := insertTaskLoginOrigin(ctx, tx, sc.Tenant, sc.Environment, taskID, employee, sessionID, "localaccount", nil); err != nil {
		return err
	}
	return tx.Commit()
}

func insertTaskLoginOrigin(
	ctx context.Context, tx *sql.Tx, tenant, environment, taskID, employee, sessionID, method string, connection *string,
) error {
	args := []any{tenant, environment, taskID, employee, sessionID, method, connection}
	const insert = `INSERT INTO identity_auth.runtime_task_login_origin
		(tenant_id,environment_ref,task_id,employee_id,session_id,method,connection_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (tenant_id,environment_ref,task_id) DO NOTHING`
	if _, err := tx.ExecContext(ctx, insert, args...); err != nil {
		return err
	}
	// An old task ID cannot be rebound, even after the source is re-enabled.
	const exact = `SELECT EXISTS (SELECT 1 FROM identity_auth.runtime_task_login_origin
		WHERE (tenant_id,environment_ref,task_id,employee_id,session_id,method)=($1,$2,$3,$4,$5,$6)
		AND connection_id IS NOT DISTINCT FROM $7 AND withdrawn_at IS NULL)`
	return requireRuntimeFact(ctx, tx, exact, args...)
}

func requireRuntimeFact(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	var allowed bool
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return errRuntimeFactDenied
	}
	return nil
}

func checkDelegationLoginOrigin(ctx context.Context, tx *sql.Tx, f RuntimeDelegationFact) error {
	if f.Employee == nil {
		return nil // Service-only delegation has no employee login origin.
	}
	if _, err := tx.ExecContext(ctx, sharedAuthPolicyLock, f.Tenant); err != nil {
		return err
	}
	var managed bool
	const policy = `SELECT EXISTS (SELECT 1 FROM identity_auth.identity_auth_policy WHERE tenant_id=$1)`
	if err := tx.QueryRowContext(ctx, policy, f.Tenant).Scan(&managed); err != nil || !managed {
		return err
	}
	// Until other employee delegation types have provenance, do not issue
	// them for a managed tenant through this candidate runtime store.
	if f.ContextKind != "TASK" {
		return errRuntimeFactDenied
	}
	const active = `SELECT EXISTS (SELECT 1 FROM identity_auth.runtime_task_login_origin o
		JOIN identity_auth.identity_auth_policy_method m USING (tenant_id,method,connection_id)
		WHERE o.tenant_id=$1 AND o.environment_ref=$2 AND o.task_id=($3::jsonb->>'task_id')
		AND o.employee_id=$4 AND o.withdrawn_at IS NULL AND m.enabled AND o.method<>'localaccount')`
	return requireRuntimeFact(ctx, tx, active, f.Tenant, f.Environment, string(f.Context), *f.Employee)
}

// RevokeTaskLoginOrigins runs under the policy writer's exclusive tenant lock.
// The task tombstone fences future attempts; delegation revocations fence all
// credentials already issued. Nothing commits separately from the policy.
func RevokeTaskLoginOrigins(
	ctx context.Context, tx *sql.Tx, next identity.AuthPolicy, removed []identity.AuthMethod,
) error {
	const unknown = `SELECT EXISTS (SELECT 1 FROM identity_auth.runtime_delegation d
		WHERE d.tenant_id=$1 AND d.employee_id IS NOT NULL AND d.expires_at>clock_timestamp()
		AND NOT EXISTS (SELECT 1 FROM identity_auth.runtime_revocation r
			WHERE (r.tenant_id,r.environment_ref,r.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref)
			AND r.credential_id IS NULL)
		AND NOT EXISTS (SELECT 1 FROM identity_auth.runtime_task_login_origin o WHERE d.context_kind='TASK'
			AND (o.tenant_id,o.environment_ref,o.task_id,o.employee_id)=
			(d.tenant_id,d.environment_ref,d.execution_context->>'task_id',d.employee_id)))`
	var unclassified bool
	if err := tx.QueryRowContext(ctx, unknown, next.Tenant).Scan(&unclassified); err != nil {
		return err
	}
	if unclassified {
		return identity.ErrPolicyUnavailable
	}
	for _, source := range removed {
		if err := withdrawTaskSource(ctx, tx, next.Tenant, source); err != nil {
			return err
		}
	}
	return nil
}

func withdrawTaskSource(ctx context.Context, tx *sql.Tx, tenant string, source identity.AuthMethod) error {
	const revoke = `WITH withdrawn AS (
		UPDATE identity_auth.runtime_task_login_origin SET withdrawn_at=clock_timestamp()
		WHERE tenant_id=$1 AND method=$2 AND connection_id=$3 AND withdrawn_at IS NULL
		RETURNING tenant_id,environment_ref,task_id,employee_id
	), locked AS MATERIALIZED (
		SELECT d.tenant_id,d.environment_ref,d.delegation_ref FROM identity_auth.runtime_delegation d
		JOIN withdrawn o ON (o.tenant_id,o.environment_ref,o.task_id,o.employee_id)=
			(d.tenant_id,d.environment_ref,d.execution_context->>'task_id',d.employee_id)
		WHERE d.context_kind='TASK' AND d.expires_at>clock_timestamp()
		ORDER BY d.environment_ref,d.delegation_ref FOR UPDATE OF d
	)
	INSERT INTO identity_auth.runtime_revocation(tenant_id,environment_ref,event_ref,delegation_ref,source_ref)
	SELECT tenant_id,environment_ref,'login-origin:' || delegation_ref,delegation_ref,'login-origin' FROM locked`
	_, err := tx.ExecContext(ctx, revoke, tenant, source.Method, source.ConnectionID)
	return err
}
