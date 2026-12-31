package pgstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

var _ identity.SessionBackend = (*SessionExchange)(nil)

const lookupSessionFields = `SELECT s.id,s.employee_id,s.session_expires_at,s.access_expires_at,s.revoked_at,s.device_thumbprint,s.logout_key_digest,clock_timestamp(),
 EXISTS (SELECT 1 FROM identity_employee_binding b WHERE b.environment_ref=l.environment_ref
 AND b.tenant_id=l.tenant_id AND b.connection_id=l.connection_id AND b.provider=$7
 AND b.provider_tenant_id=l.provider_tenant_id AND b.provider_app_id=l.provider_app_id
 AND b.provider_subject_id=l.provider_subject_id AND b.employee_id=l.employee_id
 AND b.active AND b.verified_until>clock_timestamp())
 FROM identity_platform_session s JOIN identity_login_transaction l ON l.id=s.login_transaction_id`

const lookupSessionScope = ` AND s.environment_ref=$2 AND s.tenant_id=$3 AND s.connection_id=$4
 AND l.provider_tenant_id=$5 AND l.provider_app_id=$6`
const lookupSession = lookupSessionFields + ` WHERE s.access_digest=$1` + lookupSessionScope
const lookupTaskSession = lookupSessionFields + ` WHERE s.id=$1` + lookupSessionScope

type sessionRecord struct {
	id, device, employee       string
	accessEnd, sessionEnd, now time.Time
	revoked                    sql.NullTime
	logoutKey                  []byte
	bindingActive              bool
}

func (s *SessionExchange) sessionArgs(lookup any) []any {
	sc := s.scope
	return []any{lookup, sc.Environment, sc.Tenant, sc.Connection, sc.Corp, sc.App, sc.providerName()}
}

func readSession(row *sql.Row) (sessionRecord, error) {
	var r sessionRecord
	err := row.Scan(&r.id, &r.employee, &r.sessionEnd, &r.accessEnd, &r.revoked, &r.device, &r.logoutKey, &r.now, &r.bindingActive)
	if errors.Is(err, sql.ErrNoRows) {
		err = identity.ErrCredentialInvalid
	}
	return r, err
}

func (r sessionRecord) validAt(now time.Time) error {
	if !now.Before(r.accessEnd) || !now.Before(r.sessionEnd) {
		return identity.ErrCredentialExpired
	}
	return nil
}

// VerifyPlatformSession authenticates identity only; it does not assign a role,
// team, resource grant, or gateway audience. Always reads the primary database.
func (s *SessionExchange) VerifyPlatformSession(ctx context.Context, token string) (identity.PlatformPrincipal, error) {
	p, err := s.TaskSessionByToken(ctx, token)
	return p.PlatformPrincipal, err
}

func (s *SessionExchange) TaskSessionByToken(ctx context.Context, token string) (identity.TaskSession, error) {
	return s.lookupTaskPrincipal(ctx, lookupSession, digest(token))
}

func (s *SessionExchange) TaskSessionByID(ctx context.Context, id string) (identity.TaskSession, error) {
	return s.lookupTaskPrincipal(ctx, lookupTaskSession, id)
}

func (s *SessionExchange) lookupTaskPrincipal(ctx context.Context, query string, key any) (identity.TaskSession, error) {
	if !s.scope.RequireAuthPolicy {
		return s.taskSession(s.scope.DB.QueryRowContext(ctx, query, s.sessionArgs(key)...))
	}
	tx, err := s.scope.beginLoginOperation(ctx)
	if err != nil {
		return identity.TaskSession{}, err
	}
	defer tx.Rollback()
	return s.taskSession(tx.QueryRowContext(ctx, query, s.sessionArgs(key)...))
}

func (s *SessionExchange) taskSession(row *sql.Row) (identity.TaskSession, error) {
	var out identity.TaskSession
	r, err := readSession(row)
	if err != nil {
		return out, err
	}
	return s.taskSessionRecord(r)
}

// Both authentication paths issue the same principal, after their own source
// and employee checks. A principal does not carry business authorization.
func (s *SessionExchange) taskSessionRecord(r sessionRecord) (identity.TaskSession, error) {
	if err := r.validAt(r.now); err != nil {
		return identity.TaskSession{}, err
	}
	if r.revoked.Valid || !r.bindingActive {
		return identity.TaskSession{}, identity.ErrIdentityDenied
	}
	return identity.TaskSession{PlatformPrincipal: identity.PlatformPrincipal{
		SessionID: r.id, EmployeeID: r.employee, TenantID: s.scope.Tenant, EnvironmentRef: s.scope.Environment,
		Audience: identity.PlatformAudience, AccessExpiresAt: r.accessEnd.UTC(),
	}, Device: r.device}, nil
}

func (s *SessionExchange) GetSession(ctx context.Context, id, token string) (identity.SessionStatus, error) {
	var out identity.SessionStatus
	tx, err := s.scope.beginLoginOperation(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	r, err := readSession(tx.QueryRowContext(ctx, lookupSession, s.sessionArgs(digest(token))...))
	if err != nil {
		return out, err
	}
	if err = r.validAt(r.now); err != nil {
		return out, err
	}
	if r.revoked.Valid || !r.bindingActive {
		return out, identity.ErrIdentityDenied
	}
	if r.id != id {
		return out, identity.ErrNotFound
	}
	return identity.SessionStatus{SessionID: r.id, Status: "active", SessionExpiresAt: r.sessionEnd.UTC()}, nil
}

func (s *SessionExchange) RevokeSession(ctx context.Context, id, token, key string, proof identity.SessionProof) (identity.SessionRevocation, error) {
	var out identity.SessionRevocation
	if !exchangeKeyPattern.MatchString(key) || identity.ValidateChallenge(proof.KeyThumbprint) != nil || proof.ProofID == "" || len(proof.ProofID) > 128 {
		return out, identity.ErrCredentialInvalid
	}
	tx, err := s.scope.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	r, err := readSession(tx.QueryRowContext(ctx, lookupSession+" FOR UPDATE OF s", s.sessionArgs(digest(token))...))
	if err != nil {
		return out, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, err
	}
	if err = r.validAt(now); err != nil {
		return out, err
	}
	if r.device != proof.KeyThumbprint || !now.Before(proof.ReplayUntil) || proof.ReplayUntil.After(now.Add(maxProofWindow)) {
		return out, identity.ErrCredentialInvalid
	}
	if r.id != id {
		return out, identity.ErrNotFound
	}
	hash := digest(key)
	if r.revoked.Valid {
		if subtle.ConstantTimeCompare(hash, r.logoutKey) != 1 || !now.Before(r.revoked.Time.Add(exchangeRecoveryTTL)) {
			return out, identity.ErrIdentityDenied
		}
	} else if !r.bindingActive {
		return out, identity.ErrIdentityDenied
	}
	if err = s.reserveProof(ctx, tx, proof); err != nil {
		return out, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, err
	}
	if err = r.validAt(now); err != nil {
		return out, err
	}
	if !now.Before(proof.ReplayUntil) {
		return out, identity.ErrCredentialInvalid
	}
	if r.revoked.Valid {
		if !now.Before(r.revoked.Time.Add(exchangeRecoveryTTL)) {
			return out, identity.ErrIdentityDenied
		}
		now = r.revoked.Time
	} else {
		if err = tx.QueryRowContext(ctx, `UPDATE identity_platform_session SET revoked_at=$2,logout_key_digest=$3,recovery_ciphertext=NULL WHERE id=$1 AND revoked_at IS NULL RETURNING revoked_at`, r.id, now, hash).Scan(&now); err != nil {
			return out, err
		}
	}
	if err = tx.Commit(); err != nil {
		return out, err
	}
	return identity.SessionRevocation{SessionID: r.id, RevokedAt: now.UTC()}, nil
}
