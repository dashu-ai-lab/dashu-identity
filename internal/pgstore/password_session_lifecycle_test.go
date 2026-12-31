package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func TestPostgresPasswordSessionLifecycle(t *testing.T) {
	ctx, _, store := passwordFixture(t)
	login := passwordInput("alice", fixturePlatformPassword)
	out, err := store.AuthenticatePassword(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.VerifyPlatformSession(ctx, out.AccessToken)
	if err != nil || p.EmployeeID != "employee" || p.TenantID != "tenant" || p.SessionID != out.SessionID {
		t.Fatalf("internal platform principal mismatch: %v", err)
	}
	if _, err = store.GetSession(ctx, "other-session", out.AccessToken); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("must not read other sessions: %v", err)
	}
	if _, err = store.GetSession(ctx, out.SessionID, out.AccessToken); err != nil {
		t.Fatal(err)
	}
	proof := retryPassword(login).Proof
	in := identity.SessionRenewalInput{SessionID: out.SessionID, RefreshToken: out.RefreshToken,
		IdempotencyKey: identity.NewLoginSecret(), Proof: proof}
	renewed, err := store.RenewSession(ctx, in)
	if err != nil || renewed.AccessToken == out.AccessToken || renewed.RefreshToken == out.RefreshToken ||
		renewed.SessionID != out.SessionID || !renewed.SessionExpiresAt.Equal(out.SessionExpiresAt) {
		t.Fatalf("internal session rotation mismatch: %v", err)
	}
	in.Proof = retryPassword(login).Proof
	if repeat, err := store.RenewSession(ctx, in); err != nil || repeat != renewed {
		t.Fatalf("renewal recovery must return original generation: %v", err)
	}
	if _, err = store.VerifyPlatformSession(ctx, out.AccessToken); !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("old access must be denied: %v", err)
	}
	if _, err = store.AuthenticatePassword(ctx, retryPassword(login)); !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("initial login must not recover rotated generation: %v", err)
	}
	key := identity.NewLoginSecret()
	rev, err := store.RevokeSession(ctx, renewed.SessionID, renewed.AccessToken, key, retryPassword(login).Proof)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.RevokeSession(ctx, renewed.SessionID, renewed.AccessToken, key, retryPassword(login).Proof)
	if err != nil || got != rev {
		t.Fatalf("logout retry changed receipt: %v", err)
	}
	if _, err = store.VerifyPlatformSession(ctx, renewed.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("revoked token still accepted: %v", err)
	}
}

func TestPostgresPasswordSessionAuthority(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"password reset", "UPDATE identity_account SET password_generation=2 WHERE account_id='acct'"},
		{"account disabled", "UPDATE identity_account SET status='disabled' WHERE account_id='acct'"},
		{"employee disabled", "UPDATE public.employee_authority_fixture SET active=false WHERE employee_id='employee'"},
		{"source disabled", "UPDATE identity_auth_policy_method SET enabled=false WHERE method='localaccount'"},
		{"credential disabled", "UPDATE identity_password_credential SET active=false WHERE account_id='acct'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db, store := passwordFixture(t)
			login := passwordInput("alice", fixturePlatformPassword)
			out, err := store.AuthenticatePassword(ctx, login)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.ExecContext(ctx, tc.change); err != nil {
				t.Fatal(err)
			}
			if _, err = store.VerifyPlatformSession(ctx, out.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
				t.Fatalf("stale source authorized: %v", err)
			}
			in := identity.SessionRenewalInput{SessionID: out.SessionID, RefreshToken: out.RefreshToken,
				IdempotencyKey: identity.NewLoginSecret(), Proof: retryPassword(login).Proof}
			if _, err = store.RenewSession(ctx, in); !errors.Is(err, identity.ErrIdentityDenied) {
				t.Fatalf("stale source renewed: %v", err)
			}
		})
	}
}

func TestPostgresPasswordPolicyRemovalIsPermanent(t *testing.T) {
	ctx, db, store := passwordFixture(t)
	external, ext := issueExternalSourceSession(t, ctx, db)
	const configure = `UPDATE identity_auth_policy SET external_login_enabled=true,allow_multi_source=true;
		INSERT INTO identity_auth_policy_method(tenant_id,method,enabled,connection_id)
		VALUES ('tenant','wecom',true,'corp')`
	if _, err := db.ExecContext(ctx, configure); err != nil {
		t.Fatal(err)
	}
	login := passwordInput("alice", fixturePlatformPassword)
	out, err := store.AuthenticatePassword(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	// Test-only deployment and runtime dependencies. The policy transaction
	// still performs real source-scoped platform-session withdrawal.
	transition, err := NewPasswordAwareSourcePolicyTransition(
		func(context.Context, *sql.Tx, identity.AuthPolicy) error { return nil },
		func(context.Context, *sql.Tx, identity.AuthPolicy, []identity.AuthMethod) error { return nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	policies, err := NewAuthPolicies(db, transition)
	if err != nil {
		t.Fatal(err)
	}
	revision := int64(1)
	change := identity.AuthPolicyChange{ExpectedRevision: &revision, Reason: "test source removal",
		AuthPolicySettings: identity.AuthPolicySettings{DirectorySource: "internal", EnrollmentMode: "admin",
			Methods: []identity.AuthMethod{{Method: "wecom", ConnectionID: "corp"}}}}
	if _, err = policies.PutAuthPolicy(ctx, "tenant", "fixture-admin", identity.NewLoginSecret(), change); err != nil {
		t.Fatal(err)
	}
	revision = 2
	change.AllowMultiSource = true
	change.Methods = append(change.Methods, identity.AuthMethod{Method: "localaccount"})
	if _, err = policies.PutAuthPolicy(ctx, "tenant", "fixture-admin", identity.NewLoginSecret(), change); err != nil {
		t.Fatal(err)
	}
	if _, err = store.VerifyPlatformSession(ctx, out.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("removed source revived its old session: %v", err)
	}
	if _, err = external.VerifyPlatformSession(ctx, ext.AccessToken); err != nil {
		t.Fatalf("unrelated source was revoked: %v", err)
	}
}

func TestPostgresPasswordSecretCleanup(t *testing.T) {
	ctx, db, store := passwordFixture(t)
	out, err := store.AuthenticatePassword(ctx, passwordInput("alice", fixturePlatformPassword))
	if err != nil {
		t.Fatal(err)
	}
	const expire = `UPDATE identity_platform_session SET recover_until=created_at WHERE source_kind='localaccount';
		UPDATE identity_password_login_receipt SET created_at=now()-interval '2 days',expires_at=now()-interval '1 day';
		UPDATE identity_password_login_rate SET window_start=now()-interval '2 days'`
	if _, err = db.ExecContext(ctx, expire); err != nil {
		t.Fatal(err)
	}
	if err = store.PurgePasswordSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	const query = `SELECT EXISTS (SELECT 1 FROM identity_platform_session WHERE id=$1 AND recovery_ciphertext IS NULL)
		AND NOT EXISTS (SELECT 1 FROM identity_password_login_receipt)
		AND NOT EXISTS (SELECT 1 FROM identity_password_login_rate)`
	var cleaned bool
	if err = db.QueryRowContext(ctx, query, out.SessionID).Scan(&cleaned); err != nil || !cleaned {
		t.Fatalf("password maintenance failed: %v", err)
	}
	if _, err = store.VerifyPlatformSession(ctx, out.AccessToken); err != nil {
		t.Fatalf("cleanup removed living session: %v", err)
	}
}

func TestPostgresPasswordConcurrentRecovery(t *testing.T) {
	ctx, db, store := passwordFixture(t)
	in := passwordInput("alice", fixturePlatformPassword)
	type result struct {
		session identity.PlatformSession
		err     error
	}
	results := make(chan result, 2)
	for _, input := range []identity.PasswordLoginInput{in, retryPassword(in)} {
		go func(input identity.PasswordLoginInput) {
			out, err := store.AuthenticatePassword(ctx, input)
			results <- result{out, err}
		}(input)
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.session != second.session {
		t.Fatalf("concurrent same-key login must issue only one session: %v %v", first.err, second.err)
	}
	var count int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity_platform_session`).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("unexpected session count %d: %v", count, err)
	}
}
