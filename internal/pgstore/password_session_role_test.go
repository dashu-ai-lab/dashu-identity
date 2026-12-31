package pgstore

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5"
)

func TestPostgresPasswordRuntimeRole(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/015_internal_employee_directory.sql",
		"candidate/016_internal_account_provisioning.sql")
	const enroll = `SELECT identity_auth.put_internal_employee('tenant','employee',0,true,'directory-admin','test')`
	if _, err := db.ExecContext(ctx, enroll); err != nil {
		t.Fatal(err)
	}
	store.employee = InternalEmployeeAuthority
	role := pgx.Identifier{"password_rt_" + identity.NewLoginSecret()}.Sanitize()
	if _, err := db.ExecContext(ctx, "CREATE ROLE "+role+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := db.ExecContext(context.Background(), "RESET ROLE; DROP OWNED BY "+role+"; DROP ROLE "+role)
		if err != nil {
			t.Error(err)
		}
	})
	grant, err := os.ReadFile("../../schema/candidate/grant_password_runtime.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, strings.ReplaceAll(string(grant), `:"password_role"`, role)); err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err = db.ExecContext(ctx, "SET ROLE "+role); err != nil {
		t.Fatal(err)
	}
	login := passwordInput("alice", fixturePlatformPassword)
	out, err := store.AuthenticatePassword(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.VerifyPlatformSession(ctx, out.AccessToken); err != nil {
		t.Fatal(err)
	}
	renewal := identity.SessionRenewalInput{SessionID: out.SessionID, RefreshToken: out.RefreshToken,
		IdempotencyKey: identity.NewLoginSecret(), Proof: retryPassword(login).Proof}
	if _, err = store.RenewSession(ctx, renewal); err != nil {
		t.Fatal(err)
	}
	if err = store.PurgePasswordSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, query string }{
		{"employee rewrite", `UPDATE identity_account SET employee_id='other'`},
		{"directory scan", `SELECT * FROM identity_auth.internal_employee`},
		{"directory mutation", enroll},
		{"account provisioning", `SELECT identity_auth.provision_internal_account('a','b','c','d','e','f','g')`},
		{"password reset", `UPDATE identity_password_credential SET password_hash='fake'`},
		{"policy escalation", `UPDATE identity_auth_policy SET password_enabled=true`},
		{"external transaction", `INSERT INTO identity_login_transaction(id) VALUES ('fake')`},
		{"source rewrite", `UPDATE identity_platform_session SET source_kind='external'`},
		{"receipt rewrite", `UPDATE identity_password_login_receipt SET request_digest=decode('01','hex')`},
		{"session deletion", `DELETE FROM identity_platform_session`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := db.ExecContext(ctx, tc.query)
			assertSourceSQLState(t, err, "42501")
		})
	}
}
