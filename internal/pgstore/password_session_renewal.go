package pgstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// Renew a local session using the same generation rotation, consumed-token
// detection and encrypted short-window recovery as an external session.
// Account generation, policy and employee authority are checked first and
// locked throughout rotation, even when the access token has expired.
func (s *PasswordSessions) RenewSession(
	ctx context.Context, in identity.SessionRenewalInput,
) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	if identity.ValidateChallenge(in.RefreshToken) != nil || in.SessionID == "" || len(in.SessionID) > 128 ||
		!validLocalOperationProof(in.IdempotencyKey, in.Proof) {
		return empty, identity.ErrCredentialInvalid
	}
	tx, err := s.core.scope.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	r, err := s.lockLocalSession(ctx, tx, localSessionByID, in.SessionID, true)
	if err != nil {
		return empty, err
	}
	if r.device != in.Proof.KeyThumbprint {
		return empty, identity.ErrCredentialInvalid
	}
	if r.revoked.Valid {
		return empty, identity.ErrIdentityDenied
	}
	// No separate third-party binding deadline exists for an internal account.
	// The absolute session expiry bounds the shared rotation implementation.
	now, err := renewalTime(ctx, tx, in.Proof, r.sessionEnd, r.sessionEnd)
	if err != nil {
		return empty, err
	}
	record, err := readLocalRenewal(ctx, tx, r.id)
	if err != nil {
		return empty, err
	}
	if subtle.ConstantTimeCompare(record.current, digest(in.RefreshToken)) != 1 {
		return s.core.recoverRenewal(ctx, tx, in, record, r.sessionEnd, now)
	}
	return s.core.rotateSession(ctx, tx, in, record, r.sessionEnd, now)
}

func readLocalRenewal(ctx context.Context, tx *sql.Tx, id string) (renewalRecord, error) {
	var r renewalRecord
	const query = `SELECT refresh_digest,access_digest,recovery_ciphertext,refresh_generation,
		access_expires_at,refresh_expires_at,session_expires_at,recover_until
		FROM identity_platform_session WHERE id=$1 AND source_kind='localaccount'`
	err := tx.QueryRowContext(ctx, query, id).Scan(&r.current, &r.access, &r.ciphertext, &r.generation,
		&r.accessEnd, &r.refreshEnd, &r.sessionEnd, &r.recoverUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return r, identity.ErrCredentialInvalid
	}
	return r, err
}
