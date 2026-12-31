package pgstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// Issuance shares the existing platform token format and absolute expiry.
// No login transaction, provider subject or external connection is fabricated.
func (s *PasswordSessions) issuePasswordSession(
	ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput, a passwordAccount, fingerprint []byte,
) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	now, err := passwordDBTime(ctx, tx)
	if err != nil {
		return empty, err
	}
	if !now.Before(in.Proof.ReplayUntil) {
		return empty, identity.ErrCredentialInvalid
	}
	out := identity.PlatformSession{
		SessionID: identity.NewLoginSecret(), AccessToken: identity.NewLoginSecret(),
		RefreshToken: identity.NewLoginSecret(), TokenType: "Bearer",
		AccessExpiresAt: now.Add(platformAccessTTL), RefreshExpiresAt: now.Add(platformRefreshTTL),
		SessionExpiresAt: now.Add(platformSessionTTL),
	}
	plain, err := json.Marshal(out)
	if err != nil {
		return empty, err
	}
	defer clear(plain)
	sealed := s.core.box.Seal(nil, nil, plain, s.passwordAAD(in, out.SessionID, a, fingerprint))
	if err = s.insertPasswordSession(ctx, tx, in, a, out, now, sealed); err != nil {
		return empty, err
	}
	if err = s.insertPasswordReceipt(ctx, tx, in, a, fingerprint, "succeeded", out.SessionID); err != nil {
		return empty, err
	}
	const reset = `UPDATE identity_account SET status='active',failed_attempts=0,locked_until=NULL,
		updated_at=clock_timestamp() WHERE account_id=$1`
	if _, err = tx.ExecContext(ctx, reset, a.id); err != nil {
		return empty, err
	}
	// Never publish a session if its proof expired while waiting on a DB lock.
	end, err := passwordDBTime(ctx, tx)
	if err != nil {
		return empty, err
	}
	if !end.Before(in.Proof.ReplayUntil) || !end.Before(out.AccessExpiresAt) {
		return empty, identity.ErrCredentialInvalid
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	return out, nil
}

func (s *PasswordSessions) insertPasswordSession(
	ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput, a passwordAccount,
	out identity.PlatformSession, now time.Time, sealed []byte,
) error {
	const insert = `INSERT INTO identity_platform_session
		(id,environment_ref,tenant_id,employee_id,device_thumbprint,exchange_key_digest,access_digest,refresh_digest,
		 created_at,access_expires_at,refresh_expires_at,session_expires_at,recover_until,recovery_ciphertext,
		 source_kind,account_id,password_generation)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'localaccount',$15,$16)
		ON CONFLICT (environment_ref,tenant_id,device_thumbprint,exchange_key_digest) DO NOTHING RETURNING id`
	var issued string
	err := tx.QueryRowContext(ctx, insert, out.SessionID, s.core.scope.Environment, s.core.scope.Tenant,
		a.employee, in.Proof.KeyThumbprint, digest("password:"+in.IdempotencyKey), digest(out.AccessToken),
		digest(out.RefreshToken), now, out.AccessExpiresAt, out.RefreshExpiresAt, out.SessionExpiresAt,
		now.Add(exchangeRecoveryTTL), sealed, a.id, a.generation).Scan(&issued)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrRequestMismatch
	}
	return err
}

// Receipt recovery uses the same current employee, account and proof checks
// as issuance. A rotated, revoked or expired session cannot return old tokens.
func (s *PasswordSessions) recoverPasswordSession(
	ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput, a passwordAccount,
	r passwordReceipt, fingerprint []byte,
) (identity.PlatformSession, error) {
	var out identity.PlatformSession
	var sealed, access, refresh []byte
	var generation int64
	var window, accessEnd, refreshEnd, sessionEnd time.Time
	var revoked sql.NullTime
	const query = `SELECT recovery_ciphertext,access_digest,refresh_digest,refresh_generation,
		recover_until,access_expires_at,refresh_expires_at,session_expires_at,revoked_at
		FROM identity_platform_session WHERE id=$1 AND environment_ref=$2 AND tenant_id=$3
		AND source_kind='localaccount' AND account_id=$4 AND password_generation=$5 AND device_thumbprint=$6
		FOR UPDATE`
	err := tx.QueryRowContext(ctx, query, r.session.String, s.core.scope.Environment, s.core.scope.Tenant,
		a.id, a.generation, in.Proof.KeyThumbprint).
		Scan(&sealed, &access, &refresh, &generation, &window, &accessEnd, &refreshEnd, &sessionEnd, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return out, identity.ErrCredentialInvalid
	}
	if err != nil {
		return out, err
	}
	now, err := passwordDBTime(ctx, tx)
	if err != nil {
		return out, err
	}
	if revoked.Valid || generation != 1 || len(sealed) == 0 || !now.Before(window) || !now.Before(accessEnd) ||
		!now.Before(refreshEnd) || !now.Before(sessionEnd) || !now.Before(in.Proof.ReplayUntil) {
		return out, commitPasswordError(tx, identity.ErrCredentialInvalid)
	}
	plain, err := s.core.box.Open(nil, nil, sealed, s.passwordAAD(in, r.session.String, a, fingerprint))
	if err != nil {
		return out, errExchangeState
	}
	defer clear(plain)
	if json.Unmarshal(plain, &out) != nil || out.SessionID != r.session.String || out.TokenType != "Bearer" ||
		!out.AccessExpiresAt.Equal(accessEnd) || !out.RefreshExpiresAt.Equal(refreshEnd) ||
		!out.SessionExpiresAt.Equal(sessionEnd) || subtle.ConstantTimeCompare(digest(out.AccessToken), access) != 1 ||
		subtle.ConstantTimeCompare(digest(out.RefreshToken), refresh) != 1 {
		return identity.PlatformSession{}, errExchangeState
	}
	if err = tx.Commit(); err != nil {
		return identity.PlatformSession{}, err
	}
	return out, nil
}

// The encrypted recovery payload is cryptographically bound to the request,
// device, account and session, not just its database row identifier.
func (s *PasswordSessions) passwordAAD(
	in identity.PasswordLoginInput, sessionID string, a passwordAccount, fingerprint []byte,
) []byte {
	sc := s.core.scope
	data, _ := json.Marshal([]any{"platform-password-session/v1", sc.Environment, sc.Tenant,
		in.Proof.KeyThumbprint, in.IdempotencyKey, a.id, a.generation, sessionID, fingerprint})
	return data
}
