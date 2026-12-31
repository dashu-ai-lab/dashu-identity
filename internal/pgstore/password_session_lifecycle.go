package pgstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

var (
	_ identity.SessionBackend        = (*PasswordSessions)(nil)
	_ identity.SessionRenewalBackend = (*PasswordSessions)(nil)
)

const (
	localSessionByID     = "s.id=$1"
	localSessionByAccess = "s.access_digest=$1"
)

// Locate only a local-account session within the trusted deployment scope,
// then lock its account before the session row. The source and identity fields
// are immutable for runtime roles. No external-session fallback is permitted.
func (s *PasswordSessions) lockLocalSession(
	ctx context.Context, tx *sql.Tx, selector string, key any, write bool,
) (sessionRecord, error) {
	var out sessionRecord
	if selector != localSessionByID && selector != localSessionByAccess {
		return out, errExchangeState
	}
	allowed, err := s.lockPolicy(ctx, tx)
	if err != nil {
		return out, err
	}
	if !allowed {
		return out, identity.ErrIdentityDenied
	}
	sc := s.core.scope
	var id, account, employee string
	var generation int64
	query := `SELECT s.id,s.account_id,s.employee_id,s.password_generation FROM identity_platform_session s
		WHERE s.source_kind='localaccount' AND s.environment_ref=$2 AND s.tenant_id=$3 AND ` + selector
	err = tx.QueryRowContext(ctx, query, key, sc.Environment, sc.Tenant).Scan(&id, &account, &employee, &generation)
	if errors.Is(err, sql.ErrNoRows) {
		return out, identity.ErrCredentialInvalid
	}
	if err != nil {
		return out, err
	}
	if err = s.lockSessionAccount(ctx, tx, account, employee, generation); err != nil {
		return out, err
	}
	active, err := s.employee(ctx, tx, sc.Environment, sc.Tenant, employee)
	if err != nil {
		return out, err
	}
	if !active {
		return out, identity.ErrIdentityDenied
	}
	// Recheck the original selector after obtaining the account lock; a token
	// may have rotated while waiting. The row lock fences subsequent rotation.
	query = `SELECT s.id,s.employee_id,s.session_expires_at,s.access_expires_at,s.revoked_at,
		s.device_thumbprint,s.logout_key_digest,clock_timestamp(),true FROM identity_platform_session s
		WHERE s.source_kind='localaccount' AND s.environment_ref=$2 AND s.tenant_id=$3 AND s.id=$4 AND ` + selector
	if write {
		query += " FOR UPDATE OF s"
	} else {
		query += " FOR SHARE OF s"
	}
	out, err = readSession(tx.QueryRowContext(ctx, query, key, sc.Environment, sc.Tenant, id))
	if err != nil {
		return out, err
	}
	out.now, err = passwordDBTime(ctx, tx)
	return out, err
}

func (s *PasswordSessions) lockSessionAccount(
	ctx context.Context, tx *sql.Tx, account, employee string, generation int64,
) error {
	// A temporary password-attempt lock blocks new login, not already issued
	// sessions. Disablement and a password generation change always deny them.
	const query = `SELECT a.status<>'disabled' AND a.password_generation=$4
		AND EXISTS (SELECT 1 FROM identity_password_credential c WHERE c.account_id=a.account_id
		AND c.active AND c.generation=a.password_generation AND c.hash_algorithm='argon2id'
		AND c.hash_parameters=$5::jsonb)
		FROM identity_account a WHERE a.tenant_id=$1 AND a.account_id=$2 AND a.employee_id=$3 FOR SHARE OF a`
	var valid bool
	err := tx.QueryRowContext(ctx, query, s.core.scope.Tenant, account, employee, generation,
		identity.PasswordCredentialParameters).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !valid) {
		return identity.ErrIdentityDenied
	}
	return err
}

func (s *PasswordSessions) VerifyPlatformSession(
	ctx context.Context, token string,
) (identity.PlatformPrincipal, error) {
	p, err := s.TaskSessionByToken(ctx, token)
	return p.PlatformPrincipal, err
}

func (s *PasswordSessions) TaskSessionByToken(ctx context.Context, token string) (identity.TaskSession, error) {
	if identity.ValidateChallenge(token) != nil {
		return identity.TaskSession{}, identity.ErrCredentialInvalid
	}
	return s.readLocalPrincipal(ctx, localSessionByAccess, digest(token))
}

func (s *PasswordSessions) TaskSessionByID(ctx context.Context, id string) (identity.TaskSession, error) {
	if id == "" || len(id) > 128 {
		return identity.TaskSession{}, identity.ErrCredentialInvalid
	}
	return s.readLocalPrincipal(ctx, localSessionByID, id)
}

func (s *PasswordSessions) readLocalPrincipal(
	ctx context.Context, selector string, key any,
) (identity.TaskSession, error) {
	var out identity.TaskSession
	tx, err := s.core.scope.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	r, err := s.lockLocalSession(ctx, tx, selector, key, false)
	if err != nil {
		return out, err
	}
	return s.core.taskSessionRecord(r)
}

func (s *PasswordSessions) GetSession(ctx context.Context, id, token string) (identity.SessionStatus, error) {
	var out identity.SessionStatus
	if identity.ValidateChallenge(token) != nil {
		return out, identity.ErrCredentialInvalid
	}
	tx, err := s.core.scope.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	r, err := s.lockLocalSession(ctx, tx, localSessionByAccess, digest(token), false)
	if err != nil {
		return out, err
	}
	if _, err = s.core.taskSessionRecord(r); err != nil {
		return out, err
	}
	if r.id != id {
		return out, identity.ErrNotFound
	}
	return identity.SessionStatus{SessionID: r.id, Status: "active", SessionExpiresAt: r.sessionEnd.UTC()}, nil
}

// Logout only affects the selected session. The same valid device and key can
// recover its original receipt for the bounded window, never reactivate it.
func (s *PasswordSessions) RevokeSession(
	ctx context.Context, id, token, key string, proof identity.SessionProof,
) (identity.SessionRevocation, error) {
	var out identity.SessionRevocation
	if identity.ValidateChallenge(token) != nil || !validLocalOperationProof(key, proof) {
		return out, identity.ErrCredentialInvalid
	}
	tx, err := s.core.scope.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	r, err := s.lockLocalSession(ctx, tx, localSessionByAccess, digest(token), true)
	if err != nil {
		return out, err
	}
	if err = r.validAt(r.now); err != nil {
		return out, err
	}
	if r.device != proof.KeyThumbprint {
		return out, identity.ErrCredentialInvalid
	}
	if r.id != id {
		return out, identity.ErrNotFound
	}
	if err = s.reservePasswordProof(ctx, tx, proof); err != nil {
		return out, err
	}
	now, err := passwordDBTime(ctx, tx)
	if err != nil {
		return out, err
	}
	if err = r.validAt(now); err != nil {
		return out, err
	}
	if !now.Before(proof.ReplayUntil) {
		return out, identity.ErrCredentialInvalid
	}
	revoked, err := revokeLocalRecord(ctx, tx, r, key, now)
	if err != nil {
		return out, err
	}
	if err = tx.Commit(); err != nil {
		return out, err
	}
	return identity.SessionRevocation{SessionID: id, RevokedAt: revoked.UTC()}, nil
}

func revokeLocalRecord(ctx context.Context, tx *sql.Tx, r sessionRecord, key string, now time.Time) (time.Time, error) {
	hash := digest(key)
	if r.revoked.Valid {
		if subtle.ConstantTimeCompare(hash, r.logoutKey) != 1 || !now.Before(r.revoked.Time.Add(exchangeRecoveryTTL)) {
			return time.Time{}, identity.ErrIdentityDenied
		}
		return r.revoked.Time, nil
	}
	const query = `UPDATE identity_platform_session SET revoked_at=$2,logout_key_digest=$3,recovery_ciphertext=NULL
		WHERE id=$1 AND revoked_at IS NULL RETURNING revoked_at`
	err := tx.QueryRowContext(ctx, query, r.id, now, hash).Scan(&now)
	return now, err
}

func validLocalOperationProof(key string, proof identity.SessionProof) bool {
	return exchangeKeyPattern.MatchString(key) && identity.ValidateChallenge(proof.KeyThumbprint) == nil &&
		proof.ProofID != "" && len(proof.ProofID) <= 128
}
