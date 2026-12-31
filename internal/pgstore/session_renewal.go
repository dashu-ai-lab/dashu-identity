package pgstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

var _ identity.SessionRenewalBackend = (*SessionExchange)(nil)

// Current generation is authoritative in the session row; the consumption
// record stores only facts needed to identify previous valid refresh tokens.
func (s *SessionExchange) RenewSession(ctx context.Context, in identity.SessionRenewalInput) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	if identity.ValidateChallenge(in.RefreshToken) != nil || in.SessionID == "" || len(in.SessionID) > 128 || !exchangeKeyPattern.MatchString(in.IdempotencyKey) || identity.ValidateChallenge(in.Proof.KeyThumbprint) != nil || in.Proof.ProofID == "" || len(in.Proof.ProofID) > 128 {
		return empty, identity.ErrCredentialInvalid
	}
	sc := s.scope
	tx, err := sc.beginLoginOperation(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	// Same lock order as exchange recovery: authoritative binding before session.
	// Scope and source columns are immutable for the runtime role.
	var subject, employee, device string
	err = tx.QueryRowContext(ctx, `SELECT l.provider_subject_id,s.employee_id,s.device_thumbprint
 FROM identity_platform_session s JOIN identity_login_transaction l ON l.id=s.login_transaction_id
 WHERE s.id=$1 AND s.environment_ref=$2 AND s.tenant_id=$3 AND s.connection_id=$4 AND l.provider_tenant_id=$5 AND l.provider_app_id=$6`, in.SessionID, sc.Environment, sc.Tenant, sc.Connection, sc.Corp, sc.App).Scan(&subject, &employee, &device)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, identity.ErrCredentialInvalid
	}
	if err != nil {
		return empty, err
	}
	if device != in.Proof.KeyThumbprint {
		return empty, identity.ErrCredentialInvalid
	}
	bindingEnd, err := sc.lockEmployeeBinding(ctx, tx, subject, employee)
	if err != nil {
		return empty, err
	}
	var current, access, ciphertext []byte
	var generation int64
	var accessEnd, refreshEnd, sessionEnd, recoverUntil time.Time
	var revoked sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT refresh_digest,access_digest,refresh_generation,access_expires_at,refresh_expires_at,session_expires_at,recover_until,recovery_ciphertext,revoked_at
 FROM identity_platform_session WHERE id=$1 AND environment_ref=$2 AND tenant_id=$3 AND connection_id=$4 FOR UPDATE`, in.SessionID, sc.Environment, sc.Tenant, sc.Connection).Scan(&current, &access, &generation, &accessEnd, &refreshEnd, &sessionEnd, &recoverUntil, &ciphertext, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, identity.ErrCredentialInvalid
	}
	if err != nil {
		return empty, err
	}
	now, err := renewalTime(ctx, tx, in.Proof, bindingEnd, sessionEnd)
	if err != nil {
		return empty, err
	}
	if revoked.Valid {
		return empty, identity.ErrIdentityDenied
	}
	record := renewalRecord{
		current: current, access: access, ciphertext: ciphertext, generation: generation,
		accessEnd: accessEnd, refreshEnd: refreshEnd, sessionEnd: sessionEnd, recoverUntil: recoverUntil,
	}
	if subtle.ConstantTimeCompare(current, digest(in.RefreshToken)) != 1 {
		return s.recoverRenewal(ctx, tx, in, record, bindingEnd, now)
	}
	return s.rotateSession(ctx, tx, in, record, bindingEnd, now)
}

// The caller holds the binding and session locks until the selected branch commits.
type renewalRecord struct {
	current, access, ciphertext                     []byte
	generation                                      int64
	accessEnd, refreshEnd, sessionEnd, recoverUntil time.Time
}

func (s *SessionExchange) recoverRenewal(
	ctx context.Context, tx *sql.Tx, in identity.SessionRenewalInput, record renewalRecord,
	bindingEnd, now time.Time,
) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	current, access, ciphertext, generation := record.current, record.access, record.ciphertext, record.generation
	accessEnd, refreshEnd, sessionEnd := record.accessEnd, record.refreshEnd, record.sessionEnd
	recoverUntil := record.recoverUntil
	tokenDigest, keyDigest := digest(in.RefreshToken), digest(in.IdempotencyKey)
	var consumedGeneration int64
	var originalKey []byte
	err := tx.QueryRowContext(ctx, `SELECT generation,renewal_key_digest FROM identity_refresh_consumption
 WHERE session_id=$1 AND refresh_digest=$2`, in.SessionID, tokenDigest).Scan(&consumedGeneration, &originalKey)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, identity.ErrCredentialInvalid
	}
	if err != nil {
		return empty, err
	}
	if subtle.ConstantTimeCompare(originalKey, keyDigest) != 1 {
		// A real consumed credential plus the correct fresh device proof, but a
		// different operation key, is a confirmed rotation protocol violation.
		// Unknown tokens, wrong devices and repeated proofs cannot revoke a session.
		if err = s.reserveProof(ctx, tx, in.Proof); err != nil {
			return empty, err
		}
		now, err = renewalTime(ctx, tx, in.Proof, bindingEnd, sessionEnd)
		if err != nil {
			return empty, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE identity_platform_session
 SET revoked_at=$2,logout_key_digest=NULL,recovery_ciphertext=NULL WHERE id=$1 AND revoked_at IS NULL`,
			in.SessionID, now)
		if err != nil {
			return empty, err
		}
		if err = tx.Commit(); err != nil {
			return empty, err
		}
		return empty, identity.ErrIdentityDenied
	}
	// A same-key retry of an older operation is not theft. It cannot revive
	// superseded credentials or extend the original result's recovery window.
	if consumedGeneration != generation-1 || len(ciphertext) == 0 || !now.Before(recoverUntil) ||
		!now.Before(accessEnd) || !now.Before(refreshEnd) {
		return empty, identity.ErrState
	}
	if err = s.reserveProof(ctx, tx, in.Proof); err != nil {
		return empty, err
	}
	now, err = renewalTime(ctx, tx, in.Proof, bindingEnd, sessionEnd)
	if err != nil {
		return empty, err
	}
	if !now.Before(recoverUntil) || !now.Before(accessEnd) || !now.Before(refreshEnd) {
		return empty, identity.ErrState
	}
	plain, err := s.box.Open(nil, nil, ciphertext, s.renewalAAD(in.SessionID, generation, in.IdempotencyKey))
	if err != nil {
		return empty, errExchangeState
	}
	defer clear(plain)
	var out identity.PlatformSession
	if json.Unmarshal(plain, &out) != nil || out.SessionID != in.SessionID || out.TokenType != "Bearer" ||
		!out.AccessExpiresAt.Equal(accessEnd) || !out.RefreshExpiresAt.Equal(refreshEnd) ||
		!out.SessionExpiresAt.Equal(sessionEnd) || subtle.ConstantTimeCompare(digest(out.AccessToken), access) != 1 ||
		subtle.ConstantTimeCompare(digest(out.RefreshToken), current) != 1 {
		return empty, errExchangeState
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	return out, nil
}

func (s *SessionExchange) rotateSession(
	ctx context.Context, tx *sql.Tx, in identity.SessionRenewalInput, record renewalRecord,
	bindingEnd, now time.Time,
) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	current, generation := record.current, record.generation
	refreshEnd, sessionEnd := record.refreshEnd, record.sessionEnd
	keyDigest := digest(in.IdempotencyKey)
	if !now.Before(refreshEnd) {
		return empty, identity.ErrCredentialExpired
	}
	var used bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM identity_refresh_consumption
 WHERE session_id=$1 AND renewal_key_digest=$2)`, in.SessionID, keyDigest).Scan(&used)
	if err != nil {
		return empty, err
	}
	if used {
		return empty, identity.ErrRequestMismatch
	}
	if err = s.reserveProof(ctx, tx, in.Proof); err != nil {
		return empty, err
	}
	now, err = renewalTime(ctx, tx, in.Proof, bindingEnd, sessionEnd)
	if err != nil {
		return empty, err
	}
	if !now.Before(refreshEnd) {
		return empty, identity.ErrCredentialExpired
	}
	out := identity.PlatformSession{SessionID: in.SessionID, AccessToken: identity.NewLoginSecret(), RefreshToken: identity.NewLoginSecret(), TokenType: "Bearer", AccessExpiresAt: earliest(now.Add(platformAccessTTL), sessionEnd), RefreshExpiresAt: earliest(now.Add(platformRefreshTTL), sessionEnd), SessionExpiresAt: sessionEnd.UTC()}
	window := earliest(now.Add(exchangeRecoveryTTL), earliest(refreshEnd, out.AccessExpiresAt))
	plain, err := json.Marshal(out)
	if err != nil {
		return empty, err
	}
	defer clear(plain)
	sealed := s.box.Seal(nil, nil, plain, s.renewalAAD(in.SessionID, generation+1, in.IdempotencyKey))
	_, err = tx.ExecContext(ctx, `INSERT INTO identity_refresh_consumption(session_id,generation,refresh_digest,renewal_key_digest) VALUES ($1,$2,$3,$4)`, in.SessionID, generation, current, keyDigest)
	if err != nil {
		return empty, err
	}
	// All expiry values and the consumed-record insert are committed with the
	// new generation. The absolute session expiry is never renewed.
	_, err = tx.ExecContext(ctx, `UPDATE identity_platform_session SET refresh_generation=refresh_generation+1,access_digest=$2,refresh_digest=$3,access_expires_at=$4,refresh_expires_at=$5,recover_until=$6,recovery_ciphertext=$7 WHERE id=$1`, in.SessionID, digest(out.AccessToken), digest(out.RefreshToken), out.AccessExpiresAt, out.RefreshExpiresAt, window, sealed)
	if err != nil {
		return empty, err
	}
	now, err = renewalTime(ctx, tx, in.Proof, bindingEnd, sessionEnd)
	if err != nil {
		return empty, err
	}
	if !now.Before(refreshEnd) || !now.Before(out.AccessExpiresAt) {
		return empty, identity.ErrCredentialExpired
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	return out, nil
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a.UTC()
	}
	return b.UTC()
}

func renewalTime(ctx context.Context, tx *sql.Tx, proof identity.SessionProof, bindingEnd, sessionEnd time.Time) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return now, err
	}
	now = now.UTC()
	if !now.Before(sessionEnd) {
		return now, identity.ErrCredentialExpired
	}
	if !now.Before(bindingEnd) {
		return now, identity.ErrIdentityDenied
	}
	if !now.Before(proof.ReplayUntil) || proof.ReplayUntil.After(now.Add(maxProofWindow)) {
		return now, identity.ErrCredentialInvalid
	}
	return now, nil
}

func (s *SessionExchange) renewalAAD(sessionID string, generation int64, key string) []byte {
	data, _ := json.Marshal([]string{"platform-session-renewal/v1", s.scope.Environment, s.scope.Tenant, s.scope.Connection, sessionID, strconv.FormatInt(generation, 10), key})
	return data
}
