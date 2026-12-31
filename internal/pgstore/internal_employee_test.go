package pgstore

import (
	"errors"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func TestPostgresInternalAccountLifecycle(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/015_internal_employee_directory.sql",
		"candidate/016_internal_account_provisioning.sql", "candidate/017_internal_account_lifecycle.sql")
	const register = `SELECT identity_auth.put_internal_employee('tenant','employee',0,true,'admin','test')`
	if _, err := db.ExecContext(ctx, register); err != nil {
		t.Fatal(err)
	}
	store.employee = InternalEmployeeAuthority
	login := func(p string) (identity.PlatformSession, error) {
		return store.AuthenticatePassword(ctx, passwordInput("alice", p))
	}
	old, err := login(fixturePlatformPassword)
	if err != nil {
		t.Fatal(err)
	}
	change := func(action string, generation int64, password []byte) (int64, error) {
		return ChangeInternalAccount(ctx, db, "tenant", "acct", "admin", "test lifecycle", action, generation, password)
	}
	if _, err := change("password_reset", 1, []byte(fixturePlatformPassword)); !errors.Is(err, identity.ErrInvalidLogin) {
		t.Fatalf("current password reuse should be rejected: %v", err)
	}
	const replacement = "new-fixture-password-only"
	if gen, err := change("password_reset", 1, []byte(replacement)); err != nil || gen != 2 {
		t.Fatalf("reset: %d %v", gen, err)
	}
	if _, err := store.VerifyPlatformSession(ctx, old.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("reset did not revoke old session: %v", err)
	}
	if _, err := login(fixturePlatformPassword); !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("old password still authenticates: %v", err)
	}
	const lock = `UPDATE identity_account SET status='locked',locked_until=now()+interval '1 minute' WHERE account_id='acct'`
	if _, err := db.ExecContext(ctx, lock); err != nil {
		t.Fatal(err)
	}
	if gen, err := change("unlocked", 2, nil); err != nil || gen != 2 {
		t.Fatalf("unlock: %d %v", gen, err)
	}
	fresh, err := login(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := change("disabled", 2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := change("unlocked", 2, nil); err == nil {
		t.Fatal("unlock must not restore a disabled account")
	}
	if _, err := store.VerifyPlatformSession(ctx, fresh.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("disable did not revoke its session: %v", err)
	}
	var count int
	const audit = `SELECT count(*) FROM identity_account_audit WHERE account_id='acct' AND actor_ref='admin'`
	if err := db.QueryRowContext(ctx, audit).Scan(&count); err != nil || count != 3 {
		t.Fatalf("unexpected management audit: %d %v", count, err)
	}
}

func TestPostgresProvisionInternalAccount(t *testing.T) {
	ctx, db, _ := passwordFixture(t, "candidate/015_internal_employee_directory.sql",
		"candidate/016_internal_account_provisioning.sql")
	provision := func(account, login, reason string, password []byte) error {
		return ProvisionInternalAccount(ctx, db, "tenant", "employee3", account, login, "admin", reason, password)
	}
	password := []byte(fixturePlatformPassword)
	defer clear(password)
	assertSourceSQLState(t, provision("acct3", "carol", "new account", password), "42501")
	const enroll = `SELECT identity_auth.put_internal_employee('tenant','employee3',0,true,'directory-admin','test')`
	if _, err := db.ExecContext(ctx, enroll); err != nil {
		t.Fatal(err)
	}
	if err := provision("acct3", "carol", "new account", []byte("too short")); !errors.Is(err, identity.ErrInvalidLogin) {
		t.Fatalf("weak initial password accepted: %v", err)
	}
	assertSourceSQLState(t, provision("acct3", "alice", "duplicate login", password), "23505")
	if err := provision("acct3", "carol", "new account", password); err != nil {
		t.Fatal(err)
	}
	assertSourceSQLState(t, provision("acct4", "carol2", "duplicate employee", password), "23505")
	var complete bool
	const evidence = `SELECT c.generation=1 AND c.password_hash LIKE '$argon2id$%' AND EXISTS (
		SELECT 1 FROM identity_account_audit a WHERE a.account_id=c.account_id AND a.actor_ref='admin' AND a.action='created')
		FROM identity_password_credential c WHERE c.account_id='acct3'`
	if err := db.QueryRowContext(ctx, evidence).Scan(&complete); err != nil || !complete {
		t.Fatalf("account, credential and audit not committed together: %v", err)
	}
}

// These accounts are scoped to the disposable PostgreSQL component test.
// The role names describe their intended use; Identity does not assign resource rights.
func TestPostgresCatalogPilotAccounts(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/015_internal_employee_directory.sql", "candidate/016_internal_account_provisioning.sql")
	store.employee = InternalEmployeeAuthority
	for _, account := range []string{"catalog-reader", "catalog-control"} {
		employee := "employee-" + account
		if _, err := db.ExecContext(ctx, `SELECT identity_auth.put_internal_employee('tenant',$1,0,true,'directory-admin','isolated catalog pilot')`, employee); err != nil {
			t.Fatal(err)
		}
		password := []byte(fixturePlatformPassword)
		err := ProvisionInternalAccount(ctx, db, "tenant", employee, "acct-"+account, account, "directory-admin", "isolated catalog pilot", password)
		clear(password)
		if err != nil {
			t.Fatal(err)
		}
		session, err := store.AuthenticatePassword(ctx, passwordInput(account, fixturePlatformPassword))
		if err != nil {
			t.Fatalf("isolated account %s could not log in: %v", account, err)
		}
		actor, err := store.VerifyPlatformSession(ctx, session.AccessToken)
		if err != nil || actor.EmployeeID != employee || actor.TenantID != "tenant" {
			t.Fatalf("isolated account %s did not resolve to its own employee: %v", account, err)
		}
	}
}

func TestPostgresInternalEmployeeAuthority(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/015_internal_employee_directory.sql")
	store.employee = InternalEmployeeAuthority
	change := func(employee string, revision int64, active bool) (int64, error) {
		var next int64
		const query = `SELECT identity_auth.put_internal_employee('tenant',$1,$2,$3,'directory-admin','test change')`
		err := db.QueryRowContext(ctx, query, employee, revision, active).Scan(&next)
		return next, err
	}
	login := func(account string) (identity.PlatformSession, error) {
		return store.AuthenticatePassword(ctx, passwordInput(account, fixturePlatformPassword))
	}
	if _, err := login("alice"); !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("an account without employee authority must be rejected: %v", err)
	}
	for _, employee := range []string{"employee", "employee2"} {
		if next, err := change(employee, 0, true); err != nil || next != 1 {
			t.Fatalf("directory registration: %d %v", next, err)
		}
	}
	old, err := login("alice")
	if err != nil {
		t.Fatal(err)
	}
	other, err := login("bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = change("employee", 0, false); err == nil {
		t.Fatal("stale directory revision was accepted")
	}
	if _, err = store.VerifyPlatformSession(ctx, old.AccessToken); err != nil {
		t.Fatalf("rejected change must not revoke the original session: %v", err)
	}
	if _, err = change("employee", 1, false); err != nil {
		t.Fatal(err)
	}
	if _, err = login("alice"); !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("inactive employee authenticated: %v", err)
	}
	if _, err = change("employee", 2, true); err != nil {
		t.Fatal(err)
	}
	if _, err = store.VerifyPlatformSession(ctx, old.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("employee reactivation restored a revoked session: %v", err)
	}
	if _, err = store.VerifyPlatformSession(ctx, other.AccessToken); err != nil {
		t.Fatalf("unrelated employee session revoked: %v", err)
	}
	if _, err = login("alice"); err != nil {
		t.Fatalf("reactivated employee cannot start a new session: %v", err)
	}
	var audited int
	const audit = `SELECT count(*) FROM identity_auth.internal_employee_change WHERE employee_id='employee'`
	if err = db.QueryRowContext(ctx, audit).Scan(&audited); err != nil || audited != 3 {
		t.Fatalf("employee change audit: count=%d error=%v", audited, err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE identity_auth_policy SET external_login_enabled=true`); err != nil {
		t.Fatal(err)
	}
	if _, err = change("employee", 3, false); err == nil {
		t.Fatal("internal-only directory writer used with external issuers enabled")
	}
	if _, err = login("alice"); !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("unsupported mixed directory must fail closed: %v", err)
	}
}
