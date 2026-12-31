package pgstore

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
)

func TestPostgresPasswordReceiptScope(t *testing.T) {
	migrations := append(append([]string{}, pilotSchemaMigrations...),
		"008_internal_accounts.sql", "candidate/012_platform_session_source.sql",
		"candidate/013_password_login_receipt_scope.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	device := strings.Repeat("A", 43)
	otherDevice := strings.Repeat("B", 43)
	seedReceiptSessions(t, ctx, db, device)
	const key = "password-request-key-01"
	const anotherKey = "password-request-key-02"
	const insert = `INSERT INTO identity_password_login_receipt
		(environment_ref,tenant_id,account_id,device_thumbprint,idem_key,request_digest,
		 proof_id,password_generation,status,session_id,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,'proof',$7,$8,$9,now()+interval '1 minute')`
	for _, tc := range []struct {
		name, env, tenant, account, device, key, digest, status, state string
		generation                                                     int
		session                                                        any
	}{
		{"success", "test", "tenant", "acct", device, key, "first", "succeeded", "", 1, "local-session"},
		{"same key", "test", "tenant", "acct", device, key, "first", "succeeded", "23505", 1, "local-session"},
		{"different request", "test", "tenant", "acct", device, key, "second", "failed", "23505", 1, nil},
		{"different account", "test", "tenant", "acct2", device, key, "second", "failed", "23505", 1, nil},
		{"other device", "test", "tenant", "acct", otherDevice, key, "second", "failed", "", 1, nil},
		{"other environment", "other", "tenant", "acct", device, key, "second", "failed", "", 1, nil},
		{"wrong tenant", "test", "other", "acct", device, anotherKey, "second", "failed", "23503", 1, nil},
		{"duplicate session", "test", "tenant", "acct", device, anotherKey, "first", "succeeded",
			"23505", 1, "local-session"},
		{"wrong session device", "test", "tenant", "acct", otherDevice, anotherKey, "first", "succeeded",
			"23503", 1, "unclaimed-session"},
		{"wrong session account", "test", "tenant", "acct2", device, anotherKey, "first", "succeeded",
			"23503", 1, "unclaimed-session"},
		{"wrong session generation", "test", "tenant", "acct", device, anotherKey, "first", "succeeded",
			"23503", 2, "unclaimed-session"},
		{"wrong session environment", "other", "tenant", "acct", device, anotherKey, "first", "succeeded",
			"23503", 1, "unclaimed-session"},
		{"success missing session", "test", "tenant", "acct", device, anotherKey, "first", "succeeded",
			"23514", 1, nil},
		{"failed has session", "test", "tenant", "acct", device, anotherKey, "first", "failed", "23514", 1,
			"local-session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := db.ExecContext(ctx, insert, tc.env, tc.tenant, tc.account, tc.device, tc.key,
				digest(tc.digest), tc.generation, tc.status, tc.session)
			assertSourceSQLState(t, err, tc.state)
		})
	}
}

func TestPostgresPasswordReceiptMigrationRejectsUnscopedHistory(t *testing.T) {
	migrations := append(append([]string{}, pilotSchemaMigrations...),
		"008_internal_accounts.sql", "candidate/012_platform_session_source.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	seedReceiptSessions(t, ctx, db, strings.Repeat("A", 43))
	const legacy = `INSERT INTO identity_password_login_receipt
		(tenant_id,account_id,idem_key,request_digest,proof_id,status,expires_at)
		VALUES ('tenant','acct','old-key',$1,'old-proof','failed',now()+interval '1 minute')`
	if _, err := db.ExecContext(ctx, legacy, digest("legacy")); err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../../schema/candidate/013_password_login_receipt_scope.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = conn.ExecContext(ctx, string(migration))
	assertSourceSQLState(t, err, "P0001")
	if _, err = conn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	var preserved bool
	const check = `SELECT EXISTS (SELECT 1 FROM identity_password_login_receipt WHERE idem_key='old-key')
		AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='identity_auth'
			AND table_name='identity_password_login_receipt' AND column_name='environment_ref')`
	if err = conn.QueryRowContext(ctx, check).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("failed migration must preserve historical receipt and schema: %v", err)
	}
}

func seedReceiptSessions(t *testing.T, ctx context.Context, db *sql.DB, device string) {
	t.Helper()
	const accounts = `INSERT INTO identity_account (tenant_id,employee_id,account_id,account_normalized,status)
		VALUES ('tenant','employee','acct','alice','active'), ('tenant','employee2','acct2','bob','active')`
	if _, err := db.ExecContext(ctx, accounts); err != nil {
		t.Fatal(err)
	}
	const session = `INSERT INTO identity_platform_session
		(id,environment_ref,tenant_id,employee_id,device_thumbprint,exchange_key_digest,access_digest,refresh_digest,
		 created_at,access_expires_at,refresh_expires_at,session_expires_at,recover_until,
		 source_kind,account_id,password_generation)
		VALUES ($1,'test','tenant','employee',$2,$3,$4,$5,now(),now()+interval '10 minutes',
		 now()+interval '8 hours',now()+interval '1 day',now(),'localaccount','acct',1)`
	for _, id := range []string{"local-session", "unclaimed-session"} {
		_, err := db.ExecContext(ctx, session, id, device, digest(id+":key"), digest(id+":access"),
			digest(id+":refresh"))
		if err != nil {
			t.Fatal(err)
		}
	}
}
