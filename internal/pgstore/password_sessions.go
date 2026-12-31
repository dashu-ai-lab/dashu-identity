package pgstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

const (
	passwordTenantRate    = 60
	passwordAccountRate   = 8
	passwordConcurrent    = 2
	passwordLockThreshold = 5
	passwordLockDuration  = 15 * time.Minute
	passwordReceiptTTL    = 24 * time.Hour
)

// PasswordEmployeeAuthority checks the current employee fact while login holds
// the shared tenant policy lock and account row. Implementations must use a
// trusted employee authority, not request fields or a provider subject alias.
// A false result denies the employee; an error fails the operation closed.
type PasswordEmployeeAuthority func(context.Context, *sql.Tx, string, string, string) (bool, error)

// PasswordSessions owns a single trusted environment/tenant. The reusable
// session crypto and proof store are scoped without a third-party connection.
// Construction is not a capability publication or startup registration.
type PasswordSessions struct {
	core           SessionExchange
	fingerprintKey []byte
	dummyMaterial  string
	employee       PasswordEmployeeAuthority
	capacity       chan struct{}
}

var _ identity.PasswordLoginBackend = (*PasswordSessions)(nil)

func NewPasswordSessions(
	db *sql.DB, environment, tenant string, recoveryKey, fingerprintKey []byte, authority PasswordEmployeeAuthority,
) (*PasswordSessions, error) {
	if db == nil || environment == "" || tenant == "" || authority == nil || len(recoveryKey) != 32 ||
		len(fingerprintKey) != 32 || hmac.Equal(recoveryKey, fingerprintKey) {
		return nil, errExchangeConfiguration
	}
	block, err := aes.NewCipher(recoveryKey)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	// Generate a credential of the same cost for nonexistent and unavailable
	// accounts. The randomly chosen dummy password is never used as an account.
	dummy := []byte(identity.NewLoginSecret())
	material, err := identity.HashPassword(dummy)
	clear(dummy)
	if err != nil {
		return nil, err
	}
	return &PasswordSessions{
		core:           SessionExchange{scope: Login{DB: db, Environment: environment, Tenant: tenant}, box: box},
		fingerprintKey: append([]byte(nil), fingerprintKey...), dummyMaterial: material,
		employee: authority, capacity: make(chan struct{}, passwordConcurrent),
	}, nil
}

// AuthenticatePassword validates the device proof and account before issuing
// a session. A failed credential commits its proof and eligible lockout count;
// a successful credential commits the session and recovery receipt together.
func (s *PasswordSessions) AuthenticatePassword(
	ctx context.Context, in identity.PasswordLoginInput,
) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	if in.TenantID != s.core.scope.Tenant || len(in.Account) == 0 || len(in.Account) > 128 ||
		strings.TrimSpace(in.Account) != in.Account || len(in.Password) == 0 || len(in.Password) > 1024 ||
		!exchangeKeyPattern.MatchString(in.IdempotencyKey) ||
		identity.ValidateChallenge(in.Proof.KeyThumbprint) != nil ||
		in.Proof.ProofID == "" || len(in.Proof.ProofID) > 128 {
		return empty, identity.ErrCredentialInvalid
	}
	if err := s.admit(ctx, in.Account); err != nil {
		return empty, err
	}
	// Bound memory per process as well as database-side distributed admission.
	select {
	case s.capacity <- struct{}{}:
		defer func() { <-s.capacity }()
	default:
		return empty, identity.ErrPasswordRateLimited
	}
	tx, err := s.core.scope.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	allowed, err := s.lockPolicy(ctx, tx)
	if err != nil {
		return empty, err
	}
	if err = s.lockAttempt(ctx, tx, in); err != nil {
		return empty, err
	}
	if err = s.reservePasswordProof(ctx, tx, in.Proof); err != nil {
		return empty, err
	}
	return s.authenticateLocked(ctx, tx, in, allowed)
}

// A server-keyed, domain-separated digest is safe to persist for an operation
// fence; without the server key it is not an offline password verifier.
func (s *PasswordSessions) fingerprint(domain string, values ...string) []byte {
	mac := hmac.New(sha256.New, s.fingerprintKey)
	data, _ := json.Marshal(append([]string{domain}, values...))
	defer clear(data)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// Acquire tenant policy before any account or receipt lock. Policy writers,
// account management and session issuance must use the same lock hierarchy.
func (s *PasswordSessions) lockPolicy(ctx context.Context, tx *sql.Tx) (bool, error) {
	tenant := s.core.scope.Tenant
	if _, err := tx.ExecContext(ctx, sharedAuthPolicyLock, tenant); err != nil {
		return false, err
	}
	const query = `SELECT EXISTS (SELECT 1 FROM identity_auth_policy p JOIN identity_auth_policy_method m
		USING (tenant_id) WHERE p.tenant_id=$1 AND p.password_enabled
		AND m.method='localaccount' AND m.connection_id IS NULL AND m.enabled)`
	var allowed bool
	err := tx.QueryRowContext(ctx, query, tenant).Scan(&allowed)
	return allowed, err
}

func (s *PasswordSessions) lockAttempt(ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput) error {
	sc := s.core.scope
	key := s.fingerprint("password-attempt-lock/v1", sc.Environment, sc.Tenant,
		in.Proof.KeyThumbprint, in.IdempotencyKey)
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, hex.EncodeToString(key))
	return err
}

func (s *PasswordSessions) reservePasswordProof(ctx context.Context, tx *sql.Tx, proof identity.SessionProof) error {
	now, err := passwordDBTime(ctx, tx)
	if err != nil {
		return err
	}
	if !now.Before(proof.ReplayUntil) || proof.ReplayUntil.After(now.Add(maxProofWindow)) {
		return identity.ErrCredentialInvalid
	}
	return s.core.reserveProof(ctx, tx, proof)
}

func passwordDBTime(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}

// The tenant bucket is consumed before an account bucket, so fabricated
// usernames cannot evade throttling or grow counters without a tenant bound.
// Commit admission separately: rollback of authentication cannot undo limits.
func (s *PasswordSessions) admit(ctx context.Context, account string) error {
	sc := s.core.scope
	tx, err := sc.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Expired buckets are removed by the bounded maintenance operation, not
	// by an unbounded DELETE in the request's latency-critical transaction.
	err = s.consumeRate(ctx, tx, s.fingerprint("password-tenant-rate/v1"), passwordTenantRate)
	if err == nil {
		err = s.consumeRate(ctx, tx, s.fingerprint("password-account-rate/v1", account), passwordAccountRate)
	}
	if err != nil && !errors.Is(err, identity.ErrPasswordRateLimited) {
		return err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return commitErr
	}
	return err
}

func (s *PasswordSessions) consumeRate(ctx context.Context, tx *sql.Tx, bucket []byte, limit int) error {
	const query = `INSERT INTO identity_password_login_rate(environment_ref,tenant_id,bucket_key,window_start,attempts)
		VALUES ($1,$2,$3,clock_timestamp(),1)
		ON CONFLICT (environment_ref,tenant_id,bucket_key) DO UPDATE SET
		attempts=CASE WHEN identity_password_login_rate.window_start<=clock_timestamp()-interval '1 minute'
			THEN 1 ELSE identity_password_login_rate.attempts+1 END,
		window_start=CASE WHEN identity_password_login_rate.window_start<=clock_timestamp()-interval '1 minute'
			THEN clock_timestamp() ELSE identity_password_login_rate.window_start END
		WHERE identity_password_login_rate.attempts<$4
			OR identity_password_login_rate.window_start<=clock_timestamp()-interval '1 minute'
		RETURNING attempts`
	var count int
	err := tx.QueryRowContext(ctx, query, s.core.scope.Environment, s.core.scope.Tenant, bucket, limit).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrPasswordRateLimited
	}
	return err
}
