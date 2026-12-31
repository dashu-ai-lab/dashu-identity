package pgstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

const (
	platformAccessTTL   = 10 * time.Minute
	platformRefreshTTL  = 8 * time.Hour
	platformSessionTTL  = 24 * time.Hour
	exchangeRecoveryTTL = 30 * time.Second
	maxProofWindow      = 5 * time.Minute
)

var (
	_                        identity.SessionExchangeBackend = (*SessionExchange)(nil)
	exchangeKeyPattern                                       = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	errExchangeConfiguration                                 = errors.New("invalid session exchange storage configuration")
	errExchangeState                                         = errors.New("invalid stored session exchange state")
)

// SessionExchange works on an explicitly scoped login connection. Call it only
// with claims from a trusted sender-proof verifier, never with raw header values.
type SessionExchange struct {
	scope Login
	box   cipher.AEAD
}

// The dedicated recovery key is provided by server-side secret management.
// Every replica for the scope needs the same key. Rotating it without retaining
// the previous version closes old recovery windows, but does not mint again.
func NewSessionExchange(login *Login, recoveryKey []byte) (*SessionExchange, error) {
	if login == nil || login.DB == nil || login.Environment == "" || login.Tenant == "" ||
		login.Connection == "" || login.Corp == "" || login.App == "" || login.providerName() == "" ||
		len(recoveryKey) != 32 {
		return nil, errExchangeConfiguration
	}
	block, err := aes.NewCipher(recoveryKey)
	if err != nil {
		return nil, errExchangeConfiguration
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, errExchangeConfiguration
	}
	return &SessionExchange{scope: *login, box: box}, nil
}

type loginForExchange struct {
	challenge, subject, employee, thumbprint string
	codeDigest                               []byte
	expiresAt, codeExpiresAt                 time.Time
	consumedAt                               sql.NullTime
}

func (s *SessionExchange) Exchange(ctx context.Context, in identity.SessionExchangeInput) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	if !exchangeKeyPattern.MatchString(in.IdempotencyKey) || in.TransactionID == "" || len(in.TransactionID) > 128 || identity.ValidateChallenge(in.ExchangeCode) != nil || identity.ValidateChallenge(in.Proof.KeyThumbprint) != nil || in.Proof.ProofID == "" || len(in.Proof.ProofID) > 128 {
		return empty, identity.ErrCredentialInvalid
	}
	sc := s.scope
	tx, err := sc.beginLoginOperation(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	var l loginForExchange
	err = tx.QueryRowContext(ctx, `SELECT challenge,provider_subject_id,employee_id,exchange_digest,expires_at,exchange_expires_at,consumed_at,COALESCE(device_key_thumbprint,'')
 FROM identity_login_transaction WHERE id=$1 AND environment_ref=$2 AND tenant_id=$3 AND connection_id=$4 AND provider_tenant_id=$5 AND provider_app_id=$6 AND status='ready' FOR UPDATE`, in.TransactionID, sc.Environment, sc.Tenant, sc.Connection, sc.Corp, sc.App).Scan(&l.challenge, &l.subject, &l.employee, &l.codeDigest, &l.expiresAt, &l.codeExpiresAt, &l.consumedAt, &l.thumbprint)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, identity.ErrCredentialInvalid
	}
	if err != nil {
		return empty, err
	}
	if l.thumbprint != in.Proof.KeyThumbprint || subtle.ConstantTimeCompare(l.codeDigest, digest(in.ExchangeCode)) != 1 || !identity.VerifyPKCE(l.challenge, in.CodeVerifier) {
		return empty, identity.ErrCredentialInvalid
	}
	// A directory update and issuance are serialized on the binding row. The
	// current employee must still be the one found during provider verification.
	bindingUntil, err := sc.lockEmployeeBinding(ctx, tx, l.subject, l.employee)
	if err != nil {
		return empty, err
	}
	// With the binding lock held, reject callbacks from before a verification gap.
	var eligible bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM identity_login_transaction l JOIN identity_employee_binding b ON b.environment_ref=l.environment_ref
 AND b.tenant_id=l.tenant_id AND b.connection_id=l.connection_id AND b.provider=$2
 AND b.provider_tenant_id=l.provider_tenant_id AND b.provider_app_id=l.provider_app_id
 AND b.provider_subject_id=l.provider_subject_id AND b.employee_id=l.employee_id
 WHERE l.id=$1 AND l.created_at IS NOT NULL AND (b.invalid_before IS NULL OR l.created_at>b.invalid_before)
 )`, in.TransactionID, sc.providerName()).Scan(&eligible)
	if err != nil {
		return empty, err
	}
	if !eligible {
		return empty, identity.ErrIdentityDenied
	}
	keyDigest := digest(in.IdempotencyKey)
	if l.consumedAt.Valid {
		out, err := s.recover(ctx, tx, in, l, bindingUntil, keyDigest)
		if err != nil {
			return empty, err
		}
		if err = tx.Commit(); err != nil {
			return empty, err
		}
		return out, nil
	}
	return s.issueSession(ctx, tx, in, l, bindingUntil, keyDigest)
}

func (s *SessionExchange) issueSession(
	ctx context.Context, tx *sql.Tx, in identity.SessionExchangeInput, l loginForExchange,
	bindingUntil time.Time, keyDigest []byte,
) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	sc := s.scope
	now, err := checkExchangeTime(ctx, tx, in.Proof, l, bindingUntil)
	if err != nil {
		return empty, err
	}
	if err = s.reserveProof(ctx, tx, in.Proof); err != nil {
		return empty, err
	}
	out := identity.PlatformSession{
		SessionID: identity.NewLoginSecret(), AccessToken: identity.NewLoginSecret(), RefreshToken: identity.NewLoginSecret(), TokenType: "Bearer",
		AccessExpiresAt: now.Add(platformAccessTTL), RefreshExpiresAt: now.Add(platformRefreshTTL), SessionExpiresAt: now.Add(platformSessionTTL),
	}
	recoverUntil := now.Add(exchangeRecoveryTTL)
	if l.codeExpiresAt.Before(recoverUntil) {
		recoverUntil = l.codeExpiresAt
	}
	if l.expiresAt.Before(recoverUntil) {
		recoverUntil = l.expiresAt
	}
	plain, err := json.Marshal(out)
	if err != nil {
		return empty, err
	}
	encrypted := s.box.Seal(nil, nil, plain, s.aad(in.TransactionID, out.SessionID, in.Proof.KeyThumbprint, in.IdempotencyKey))
	var issued string
	err = tx.QueryRowContext(ctx, `INSERT INTO identity_platform_session
 (id,login_transaction_id,environment_ref,tenant_id,connection_id,employee_id,device_thumbprint,exchange_key_digest,access_digest,refresh_digest,created_at,access_expires_at,refresh_expires_at,session_expires_at,recover_until,recovery_ciphertext)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
 ON CONFLICT (environment_ref,tenant_id,device_thumbprint,exchange_key_digest) DO NOTHING RETURNING id`, out.SessionID, in.TransactionID, sc.Environment, sc.Tenant, sc.Connection, l.employee, in.Proof.KeyThumbprint, keyDigest, digest(out.AccessToken), digest(out.RefreshToken), now, out.AccessExpiresAt, out.RefreshExpiresAt, out.SessionExpiresAt, recoverUntil, encrypted).Scan(&issued)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, identity.ErrRequestMismatch
	}
	if err != nil {
		return empty, err
	}
	// Recheck after any unique-index wait; all earlier inserts are rolled back
	// if the code, proof or directory verification expired before this write.
	consumed, err := checkExchangeTime(ctx, tx, in.Proof, l, bindingUntil)
	if err != nil {
		return empty, err
	}
	var id string
	err = tx.QueryRowContext(ctx, `UPDATE identity_login_transaction SET consumed_at=$2 WHERE id=$1 AND consumed_at IS NULL RETURNING id`, in.TransactionID, consumed).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, errExchangeState
	}
	if err != nil {
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	return out, nil
}

func (s *SessionExchange) recover(ctx context.Context, tx *sql.Tx, in identity.SessionExchangeInput, l loginForExchange, bindingUntil time.Time, keyDigest []byte) (identity.PlatformSession, error) {
	var out identity.PlatformSession
	var id, device string
	var storedKey, ciphertext []byte
	var window, accessEnd, refreshEnd, sessionEnd time.Time
	var generation int64
	var revoked sql.NullTime
	sc := s.scope
	err := tx.QueryRowContext(ctx, `SELECT id,device_thumbprint,exchange_key_digest,recovery_ciphertext,recover_until,access_expires_at,refresh_expires_at,session_expires_at,refresh_generation,revoked_at
 FROM identity_platform_session WHERE login_transaction_id=$1 AND environment_ref=$2 AND tenant_id=$3 AND connection_id=$4 AND employee_id=$5 FOR SHARE`, in.TransactionID, sc.Environment, sc.Tenant, sc.Connection, l.employee).Scan(&id, &device, &storedKey, &ciphertext, &window, &accessEnd, &refreshEnd, &sessionEnd, &generation, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return out, identity.ErrState
	}
	if err != nil {
		return out, err
	}
	if device != in.Proof.KeyThumbprint {
		return out, identity.ErrCredentialInvalid
	}
	if subtle.ConstantTimeCompare(keyDigest, storedKey) != 1 {
		return out, identity.ErrState
	}
	if revoked.Valid {
		return out, identity.ErrIdentityDenied
	}
	if generation != 1 || len(ciphertext) == 0 {
		return out, identity.ErrState
	}
	now, err := checkExchangeTime(ctx, tx, in.Proof, l, bindingUntil)
	if err != nil {
		return out, err
	}
	if !now.Before(window) || !now.Before(accessEnd) || !now.Before(refreshEnd) || !now.Before(sessionEnd) {
		return out, identity.ErrState
	}
	if err = s.reserveProof(ctx, tx, in.Proof); err != nil {
		return out, err
	}
	now, err = checkExchangeTime(ctx, tx, in.Proof, l, bindingUntil)
	if err != nil {
		return out, err
	}
	if !now.Before(window) || !now.Before(accessEnd) || !now.Before(refreshEnd) || !now.Before(sessionEnd) {
		return out, identity.ErrState
	}
	plain, err := s.box.Open(nil, nil, ciphertext, s.aad(in.TransactionID, id, device, in.IdempotencyKey))
	if err != nil {
		return out, errExchangeState
	}
	if err = json.Unmarshal(plain, &out); err != nil || out.SessionID != id || !out.AccessExpiresAt.Equal(accessEnd) || !out.RefreshExpiresAt.Equal(refreshEnd) || !out.SessionExpiresAt.Equal(sessionEnd) {
		return identity.PlatformSession{}, errExchangeState
	}
	return out, nil
}

func checkExchangeTime(ctx context.Context, tx *sql.Tx, proof identity.SessionProof, l loginForExchange, bindingUntil time.Time) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	now = now.UTC()
	if !now.Before(l.expiresAt) || !now.Before(l.codeExpiresAt) {
		return now, identity.ErrCredentialExpired
	}
	if !now.Before(bindingUntil) {
		return now, identity.ErrIdentityDenied
	}
	if !now.Before(proof.ReplayUntil) || proof.ReplayUntil.After(now.Add(maxProofWindow)) {
		return now, identity.ErrCredentialInvalid
	}
	return now, nil
}

func (s *SessionExchange) reserveProof(ctx context.Context, tx *sql.Tx, proof identity.SessionProof) error {
	var accepted bool
	err := tx.QueryRowContext(ctx, `INSERT INTO identity_session_proof_replay (environment_ref,device_thumbprint,proof_id_digest,expires_at)
 VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING true`, s.scope.Environment, proof.KeyThumbprint, digest(proof.ProofID), proof.ReplayUntil).Scan(&accepted)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrCredentialInvalid
	}
	return err
}

func (s *SessionExchange) aad(loginID, sessionID, device, key string) []byte {
	data, _ := json.Marshal([]string{"platform-session-exchange/v1", s.scope.Environment, s.scope.Tenant, s.scope.Connection, loginID, sessionID, device, key})
	return data
}
