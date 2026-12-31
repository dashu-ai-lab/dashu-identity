package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5/pgconn"
)

const fixturePlatformPassword = "password-fixture-only"

func passwordFixture(t *testing.T, extraMigrations ...string) (context.Context, *sql.DB, *PasswordSessions) {
	t.Helper()
	migrations := append(append([]string{}, pilotSchemaMigrations...), "008_internal_accounts.sql",
		"candidate/012_platform_session_source.sql", "candidate/013_password_login_receipt_scope.sql",
		"candidate/014_password_login_rate.sql")
	ctx, db, _ := openTestPostgres(t, append(migrations, extraMigrations...)...)
	const setup = `CREATE TABLE public.employee_authority_fixture (employee_id text PRIMARY KEY, active boolean);
		INSERT INTO public.employee_authority_fixture VALUES ('employee',true),('employee2',true);
		INSERT INTO identity_auth_policy(tenant_id,password_enabled,directory_source,enrollment_mode,updated_by)
		VALUES ('tenant',true,'internal','admin','fixture-admin');
		INSERT INTO identity_auth_policy_method(tenant_id,method,enabled) VALUES ('tenant','localaccount',true);
		INSERT INTO identity_account(tenant_id,employee_id,account_id,account_normalized,status)
		VALUES ('tenant','employee','acct','alice','active'),('tenant','employee2','acct2','bob','active');`
	if _, err := db.ExecContext(ctx, setup); err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"acct", "acct2"} {
		material, err := identity.HashPassword([]byte(fixturePlatformPassword))
		if err != nil {
			t.Fatal(err)
		}
		const credential = `INSERT INTO identity_password_credential
			(account_id,password_hash,hash_algorithm,hash_parameters,generation) VALUES ($1,$2,'argon2id',$3::jsonb,1)`
		_, err = db.ExecContext(ctx, credential, account, material, identity.PasswordCredentialParameters)
		if err != nil {
			t.Fatal(err)
		}
	}
	// This is a test-only employee authority, read from PostgreSQL. Production
	// must use an explicitly wired authoritative service, not this fixture.
	authority := func(ctx context.Context, tx *sql.Tx, env, tenant, emp string) (bool, error) {
		var active bool
		if env != "test" || tenant != "tenant" {
			return false, nil
		}
		err := tx.QueryRowContext(ctx, `SELECT active FROM public.employee_authority_fixture
			WHERE employee_id=$1 FOR SHARE`, emp).Scan(&active)
		return active, err
	}
	store, err := NewPasswordSessions(db, "test", "tenant", digest("fixture-recovery"),
		digest("fixture-fingerprint"), authority)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, db, store
}

func passwordInput(account, password string) identity.PasswordLoginInput {
	return identity.PasswordLoginInput{
		TenantID: "tenant", Account: account, Password: password,
		IdempotencyKey: identity.NewLoginSecret(), Proof: sourceTestProof(),
	}
}

func retryPassword(in identity.PasswordLoginInput) identity.PasswordLoginInput {
	in.Proof.ProofID = identity.NewLoginSecret()
	in.Proof.ReplayUntil = time.Now().Add(time.Minute)
	return in
}

func TestPostgresPasswordLoginRecovery(t *testing.T) {
	ctx, db, store := passwordFixture(t)
	in := passwordInput("alice", fixturePlatformPassword)
	out, err := store.AuthenticatePassword(ctx, in)
	if err != nil || out.SessionID == "" {
		t.Fatalf("issue password session: %v", err)
	}
	for _, tc := range []struct {
		name  string
		input identity.PasswordLoginInput
		want  error
	}{
		{"replayed proof", in, identity.ErrCredentialInvalid},
		{"same key fresh proof", retryPassword(in), nil},
		{"same key other account", func() identity.PasswordLoginInput {
			other := retryPassword(in)
			other.Account = "bob"
			return other
		}(), identity.ErrRequestMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.AuthenticatePassword(ctx, tc.input)
			if !errors.Is(err, tc.want) {
				t.Fatalf("password replay: %v", err)
			}
			if err == nil && got != out {
				t.Fatal("retry did not recover original session")
			}
		})
	}
	var count int
	const query = `SELECT count(*) FROM identity_platform_session s JOIN identity_password_login_receipt r
		ON s.id=r.session_id WHERE s.source_kind='localaccount' AND s.login_transaction_id IS NULL
		AND s.connection_id IS NULL AND s.account_id='acct' AND s.employee_id='employee'`
	if err = db.QueryRowContext(ctx, query).Scan(&count); err != nil || count != 1 {
		t.Fatalf("one internal session and receipt required: count=%d err=%v", count, err)
	}
}

func TestPostgresPasswordTaskLoginOrigin(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/008_runtime_facts.sql",
		"candidate/011_task_login_origin.sql", "candidate/021_password_task_login_origin.sql")
	first, err := store.AuthenticatePassword(ctx, passwordInput("alice", fixturePlatformPassword))
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.AuthenticatePassword(ctx, passwordInput("alice", fixturePlatformPassword))
	if err != nil || first.SessionID == second.SessionID {
		t.Fatalf("expected a separate session: %v", err)
	}
	for _, tc := range []struct {
		name, employee, session string
		want                    error
	}{
		{"wrong_employee", "employee2", first.SessionID, identity.ErrIdentityDenied},
		{"record", "employee", first.SessionID, nil},
		{"retry", "employee", first.SessionID, nil},
		{"different_session", "employee", second.SessionID, errRuntimeFactDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := store.RecordTaskLoginOrigin(ctx, "task", tc.employee, tc.session); !errors.Is(err, tc.want) {
				t.Fatalf("record source: %v; want %v", err, tc.want)
			}
		})
	}
	if _, err := db.ExecContext(ctx, `UPDATE public.employee_authority_fixture SET active=false WHERE employee_id='employee'`); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordTaskLoginOrigin(ctx, "another", "employee", first.SessionID); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("inactive employee was not denied: %v", err)
	}
	var count int
	var exact bool
	err = db.QueryRowContext(ctx, `SELECT count(*),COALESCE(bool_and(task_id='task' AND session_id=$1
		AND tenant_id='tenant' AND environment_ref='test' AND employee_id='employee'
		AND method='localaccount' AND connection_id IS NULL),false) FROM identity_auth.runtime_task_login_origin`,
		first.SessionID).Scan(&count, &exact)
	if err != nil || count != 1 || !exact {
		t.Fatalf("expected one exact password origin: count=%d exact=%t err=%v", count, exact, err)
	}
	for _, src := range []struct {
		method     string
		connection any
	}{
		{"localaccount", "platform-account"},
		{"wecom", nil},
	} {
		_, err := db.ExecContext(ctx, `INSERT INTO identity_auth.runtime_task_login_origin
			(tenant_id,environment_ref,task_id,employee_id,session_id,method,connection_id)
			VALUES ('tenant','test','invalid','employee',$1,$2,$3)`, first.SessionID, src.method, src.connection)
		var check *pgconn.PgError
		if !errors.As(err, &check) || check.Code != "23514" {
			t.Fatalf("invalid %s source must fail check constraint: %v", src.method, err)
		}
	}
}

func TestPostgresPasswordLoginLockout(t *testing.T) {
	ctx, db, store := passwordFixture(t)
	wrong := passwordInput("alice", "incorrect")
	for i := 0; i < passwordLockThreshold; i++ {
		if i > 0 {
			wrong = passwordInput("alice", "incorrect")
		}
		if _, err := store.AuthenticatePassword(ctx, wrong); !errors.Is(err, identity.ErrCredentialInvalid) {
			t.Fatal(err)
		}
		if i == 0 {
			_, err := store.AuthenticatePassword(ctx, retryPassword(wrong))
			if !errors.Is(err, identity.ErrCredentialInvalid) {
				t.Fatal(err)
			}
		}
	}
	var locked bool
	const state = `SELECT status='locked' AND failed_attempts=$1 AND locked_until>clock_timestamp()
		FROM identity_account WHERE account_id='acct'`
	if err := db.QueryRowContext(ctx, state, passwordLockThreshold).Scan(&locked); err != nil || !locked {
		t.Fatalf("lockout not applied: %v", err)
	}
	_, err := store.AuthenticatePassword(ctx, passwordInput("alice", fixturePlatformPassword))
	if !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatal("locked account must not log in")
	}
	if _, err := db.ExecContext(ctx, `UPDATE identity_account SET locked_until=now()-interval '1 second'
		WHERE account_id='acct'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticatePassword(ctx, passwordInput("alice", fixturePlatformPassword)); err != nil {
		t.Fatal(err)
	}
	const reset = `SELECT status='active' AND failed_attempts=0 AND locked_until IS NULL
		FROM identity_account WHERE account_id='acct'`
	if err := db.QueryRowContext(ctx, reset).Scan(&locked); err != nil || !locked {
		t.Fatalf("successful unlock did not reset state: %v", err)
	}
}

func TestPostgresPasswordLoginDeniedAndRate(t *testing.T) {
	ctx, db, store := passwordFixture(t)
	for _, tc := range []struct{ name, account, change string }{
		{"unknown", "missing", ""},
		{"disabled", "bob", "UPDATE identity_account SET status='disabled' WHERE account_id='acct2'"},
		{"employee inactive", "alice", "UPDATE public.employee_authority_fixture SET active=false " +
			"WHERE employee_id='employee'"},
		{"policy disabled", "alice", "UPDATE identity_auth_policy_method SET enabled=false " +
			"WHERE method='localaccount'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.change != "" {
				if _, err := db.ExecContext(ctx, tc.change); err != nil {
					t.Fatal(err)
				}
			}
			_, err := store.AuthenticatePassword(ctx, passwordInput(tc.account, fixturePlatformPassword))
			if !errors.Is(err, identity.ErrCredentialInvalid) {
				t.Fatalf("uniform login rejection: %v", err)
			}
		})
	}
	for i := 1; i < passwordAccountRate; i++ {
		_, err := store.AuthenticatePassword(ctx, passwordInput("missing", fixturePlatformPassword))
		if !errors.Is(err, identity.ErrCredentialInvalid) {
			t.Fatal(err)
		}
	}
	_, err := store.AuthenticatePassword(ctx, passwordInput("missing", fixturePlatformPassword))
	if !errors.Is(err, identity.ErrPasswordRateLimited) {
		t.Fatalf("unknown accounts must be rate limited: %v", err)
	}
	var count int
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM identity_platform_session`).Scan(&count)
	if err != nil || count != 0 {
		t.Fatalf("denied requests must not issue sessions: %d %v", count, err)
	}
}
