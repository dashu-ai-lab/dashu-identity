package pgstore

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type passwordAccount struct {
	id, employee, status, material string
	generation                     int64
	failures                       int
	lockedUntil                    sql.NullTime
	credentialOK                   bool
}

type passwordReceipt struct {
	account, status string
	generation      int64
	fingerprint     []byte
	session         sql.NullString
	expires         time.Time
}

// The account row serializes failed-attempt accounting with password resets
// and disablement. Credential writers must acquire the account lock first.
func (s *PasswordSessions) lockAccount(ctx context.Context, tx *sql.Tx, account string) (passwordAccount, error) {
	var a passwordAccount
	const query = `SELECT a.account_id,a.employee_id,a.status,a.password_generation,a.failed_attempts,a.locked_until,
		COALESCE(c.password_hash,''),COALESCE(c.active AND c.generation=a.password_generation
		AND c.hash_algorithm='argon2id' AND c.hash_parameters=$3::jsonb,false)
		FROM identity_account a LEFT JOIN identity_password_credential c USING (account_id)
		WHERE a.tenant_id=$1 AND a.account_normalized=$2 FOR UPDATE OF a`
	err := tx.QueryRowContext(ctx, query, s.core.scope.Tenant, account, identity.PasswordCredentialParameters).
		Scan(&a.id, &a.employee, &a.status, &a.generation, &a.failures, &a.lockedUntil, &a.material, &a.credentialOK)
	if errors.Is(err, sql.ErrNoRows) {
		return passwordAccount{}, nil
	}
	return a, err
}

func (a passwordAccount) loginAllowed(now time.Time) bool {
	return a.id != "" && a.credentialOK && (a.status == "active" ||
		(a.status == "locked" && a.lockedUntil.Valid && !now.Before(a.lockedUntil.Time)))
}

// Check the credential under the current account lock. Unknown, locked,
// disabled and malformed accounts execute the same expensive dummy operation;
// only a valid known account can produce a match.
func (s *PasswordSessions) matchPassword(a passwordAccount, password string, eligible bool) bool {
	input := []byte(password)
	defer clear(input)
	if eligible {
		match, err := identity.VerifyPassword(input, a.material)
		if err == nil {
			return match
		}
	}
	_, _ = identity.VerifyPassword(input, s.dummyMaterial)
	return false
}

// The operation is scoped independently of the account. Reusing a key for a
// different request can never create another session under that key.
func (s *PasswordSessions) authenticateLocked(
	ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput, policyAllowed bool,
) (identity.PlatformSession, error) {
	var empty identity.PlatformSession
	a, err := s.lockAccount(ctx, tx, in.Account)
	if err != nil {
		return empty, err
	}
	now, err := passwordDBTime(ctx, tx)
	if err != nil {
		return empty, err
	}
	receipt, err := s.readPasswordReceipt(ctx, tx, in)
	if err != nil {
		return empty, err
	}
	fingerprint := s.fingerprint("password-login-request/v1", in.Account, in.Password)
	eligible := policyAllowed && a.loginAllowed(now)
	matched := s.matchPassword(a, in.Password, eligible)
	now, err = passwordDBTime(ctx, tx)
	if err != nil {
		return empty, err
	}
	if !now.Before(in.Proof.ReplayUntil) {
		return empty, identity.ErrCredentialInvalid
	}
	same := receipt.account == a.id && receipt.generation == a.generation &&
		hmac.Equal(receipt.fingerprint, fingerprint)
	if !matched {
		return empty, s.finishFailedPassword(ctx, tx, in, a, receipt, fingerprint, eligible, same, now)
	}
	active, err := s.employee(ctx, tx, s.core.scope.Environment, s.core.scope.Tenant, a.employee)
	if err != nil {
		return empty, err
	}
	if !active {
		return empty, commitPasswordError(tx, identity.ErrCredentialInvalid)
	}
	if receipt.account != "" {
		if !same {
			return empty, commitPasswordError(tx, identity.ErrRequestMismatch)
		}
		if receipt.status != "succeeded" || !receipt.session.Valid || !now.Before(receipt.expires) {
			return empty, commitPasswordError(tx, identity.ErrCredentialInvalid)
		}
		return s.recoverPasswordSession(ctx, tx, in, a, receipt, fingerprint)
	}
	return s.issuePasswordSession(ctx, tx, in, a, fingerprint)
}

// Only an eligible account can receive a failure increment. A same-request
// replay with a fresh proof does not count twice. An expired lock starts a new
// failure window; an ongoing lock is never extended by rejected requests.
func (s *PasswordSessions) finishFailedPassword(
	ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput, a passwordAccount,
	r passwordReceipt, fingerprint []byte, eligible, same bool, now time.Time,
) error {
	if eligible && !(r.account != "" && same) {
		failures := a.failures + 1
		if a.status == "locked" {
			failures = 1
		}
		status := "active"
		var lockedUntil any
		if failures >= passwordLockThreshold {
			status = "locked"
			lockedUntil = now.Add(passwordLockDuration)
		}
		const update = `UPDATE identity_account SET failed_attempts=$2,status=$3,locked_until=$4,
			updated_at=clock_timestamp() WHERE account_id=$1`
		if _, err := tx.ExecContext(ctx, update, a.id, failures, status, lockedUntil); err != nil {
			return err
		}
		if r.account == "" {
			if err := s.insertPasswordReceipt(ctx, tx, in, a, fingerprint, "failed", nil); err != nil {
				return err
			}
		}
	}
	return commitPasswordError(tx, identity.ErrCredentialInvalid)
}

func commitPasswordError(tx *sql.Tx, cause error) error {
	if err := tx.Commit(); err != nil {
		return err
	}
	return cause
}

func (s *PasswordSessions) readPasswordReceipt(
	ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput,
) (passwordReceipt, error) {
	var r passwordReceipt
	const query = `SELECT account_id,password_generation,request_digest,status,session_id,expires_at
		FROM identity_password_login_receipt WHERE environment_ref=$1 AND tenant_id=$2
		AND device_thumbprint=$3 AND idem_key=$4`
	err := tx.QueryRowContext(ctx, query, s.core.scope.Environment, s.core.scope.Tenant,
		in.Proof.KeyThumbprint, in.IdempotencyKey).
		Scan(&r.account, &r.generation, &r.fingerprint, &r.status, &r.session, &r.expires)
	if errors.Is(err, sql.ErrNoRows) {
		return passwordReceipt{}, nil
	}
	return r, err
}

func (s *PasswordSessions) insertPasswordReceipt(
	ctx context.Context, tx *sql.Tx, in identity.PasswordLoginInput, a passwordAccount,
	fingerprint []byte, status string, session any,
) error {
	const insert = `INSERT INTO identity_password_login_receipt
		(environment_ref,tenant_id,device_thumbprint,idem_key,account_id,password_generation,
		 request_digest,proof_id,status,session_id,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,clock_timestamp()+$11*interval '1 second')`
	_, err := tx.ExecContext(ctx, insert, s.core.scope.Environment, s.core.scope.Tenant, in.Proof.KeyThumbprint,
		in.IdempotencyKey, a.id, a.generation, fingerprint, in.Proof.ProofID, status, session,
		int(passwordReceiptTTL.Seconds()))
	return err
}
