package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/wecom"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresPlatformSessionSourceMigration(t *testing.T) {
	migrations := append(append([]string{}, pilotSchemaMigrations...), "008_internal_accounts.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	store, old := issueExternalSourceSession(t, ctx, db)
	migration, err := os.ReadFile("../../schema/candidate/012_platform_session_source.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	var external bool
	const classified = `SELECT source_kind='external' AND account_id IS NULL AND password_generation IS NULL
		FROM identity_platform_session WHERE id=$1`
	if err = db.QueryRowContext(ctx, classified, old.SessionID).Scan(&external); err != nil || !external {
		t.Fatalf("legacy classification: %t %v", external, err)
	}
	// The old verifier and issuer must continue working without new columns in their SQL.
	p, err := store.VerifyPlatformSession(ctx, old.AccessToken)
	if err != nil || p.SessionID != old.SessionID || p.EmployeeID != "employee" {
		t.Fatalf("legacy session verification: %v", err)
	}
	input := readyExchange(t, ctx, &store.scope, sourceTestProof())
	if _, err = store.Exchange(ctx, input); err != nil {
		t.Fatal(err)
	}
	verifyAccountSourceConstraints(t, ctx, db, old.SessionID)
	verifyMigratedExternalLifecycle(t, ctx, store, old)
	// The legacy external adapter must not accidentally recognize a local fixture.
	_, err = store.VerifyPlatformSession(ctx, "source-local-fixture-access")
	if !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("legacy verifier must reject local sessions: %v", err)
	}
}

func verifyMigratedExternalLifecycle(
	t *testing.T, ctx context.Context, store *SessionExchange, old identity.PlatformSession,
) {
	t.Helper()
	session, err := store.TaskSessionByToken(ctx, old.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	proof := sourceTestProof()
	proof.KeyThumbprint = session.Device
	in := identity.SessionRenewalInput{
		SessionID: old.SessionID, RefreshToken: old.RefreshToken,
		IdempotencyKey: identity.NewLoginSecret(), Proof: proof,
	}
	renewed, err := store.RenewSession(ctx, in)
	if err != nil || renewed.SessionID != old.SessionID || renewed.AccessToken == old.AccessToken {
		t.Fatalf("external renewal after migration: %v", err)
	}
	proof.ProofID = identity.NewLoginSecret()
	if _, err = store.RevokeSession(ctx, renewed.SessionID, renewed.AccessToken,
		identity.NewLoginSecret(), proof); err != nil {
		t.Fatal(err)
	}
	if _, err = store.VerifyPlatformSession(ctx, renewed.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("revoked external session after migration: %v", err)
	}
}

func sourceTestProof() identity.SessionProof {
	return identity.SessionProof{
		KeyThumbprint: identity.NewLoginSecret(), ProofID: identity.NewLoginSecret(),
		ReplayUntil: time.Now().Add(time.Minute),
	}
}

func issueExternalSourceSession(
	t *testing.T, ctx context.Context, db *sql.DB,
) (*SessionExchange, identity.PlatformSession) {
	t.Helper()
	provider, err := wecom.New(wecom.Config{
		ConnectionID: "corp", CorpID: "corp1", AgentID: 123,
		PublicOrigin: "https://identity.example.invalid", AppSecret: "test-only",
	})
	if err != nil {
		t.Fatal(err)
	}
	login := &Login{
		DB: db, Environment: "test", Tenant: "tenant", Connection: "corp",
		Corp: "corp1", App: "123", Origin: "https://identity.example.invalid", Provider: provider,
	}
	if err = login.ConfigureBrowserKey(digest("source-test-browser-key")); err != nil {
		t.Fatal(err)
	}
	const binding = `INSERT INTO identity_employee_binding
		(environment_ref,provider,provider_tenant_id,provider_app_id,provider_subject_id,
		 tenant_id,employee_id,active,verified_until,connection_id)
		VALUES ('test','wecom','corp1','123','user1','tenant','employee',true,now()+interval '10 minutes','corp')`
	if _, err = db.ExecContext(ctx, binding); err != nil {
		t.Fatal(err)
	}
	store, err := NewSessionExchange(login, digest("source-test-recovery-key"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := store.Exchange(ctx, readyExchange(t, ctx, login, sourceTestProof()))
	if err != nil {
		t.Fatal(err)
	}
	return store, out
}

func verifyAccountSourceConstraints(t *testing.T, ctx context.Context, db *sql.DB, externalID string) {
	t.Helper()
	const account = `INSERT INTO identity_account (tenant_id,employee_id,account_id,account_normalized,status)
		VALUES ('tenant','employee','acct','alice','active')`
	if _, err := db.ExecContext(ctx, account); err != nil {
		t.Fatal(err)
	}
	const insert = `INSERT INTO identity_platform_session
		(id,environment_ref,tenant_id,employee_id,device_thumbprint,exchange_key_digest,
		 access_digest,refresh_digest,created_at,access_expires_at,refresh_expires_at,session_expires_at,
		 recover_until,source_kind,account_id,password_generation,login_transaction_id,connection_id)
		VALUES ($1,'test',$2,$3,$4,$5,$6,$7,now(),now()+interval '10 minutes',now()+interval '8 hours',
		 now()+interval '1 day',now(),$8,$9,$10,$11,$12)`
	var transaction, connection string
	const origin = `SELECT login_transaction_id,connection_id FROM identity_platform_session WHERE id=$1`
	if err := db.QueryRowContext(ctx, origin, externalID).Scan(&transaction, &connection); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tenant, employee, source, state        string
		account, generation, transaction, connection any
	}{
		{"local", "tenant", "employee", "localaccount", "", "acct", 1, nil, nil},
		{"no account", "tenant", "employee", "localaccount", "23514", nil, 1, nil, nil},
		{"no generation", "tenant", "employee", "localaccount", "23514", "acct", nil, nil, nil},
		{"zero generation", "tenant", "employee", "localaccount", "23514", "acct", 0, nil, nil},
		{"wrong tenant", "other", "employee", "localaccount", "23503", "acct", 1, nil, nil},
		{"wrong employee", "tenant", "other", "localaccount", "23503", "acct", 1, nil, nil},
		{"unknown account", "tenant", "employee", "localaccount", "23503", "unknown", 1, nil, nil},
		{"mixed connection", "tenant", "employee", "localaccount", "23514", "acct", 1, nil, connection},
		{"mixed transaction", "tenant", "employee", "localaccount", "23514", "acct", 1, transaction, nil},
		{"empty external", "tenant", "employee", "external", "23514", nil, nil, nil, nil},
		{"external no connection", "tenant", "employee", "external", "23514", nil, nil, transaction, nil},
		{"foreign external", "tenant", "employee", "external", "23503", nil, nil, "missing", connection},
		{"unknown source", "tenant", "employee", "unknown", "23514", nil, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "source-" + tc.name
			_, err := db.ExecContext(ctx, insert, id, tc.tenant, tc.employee, identity.NewLoginSecret(),
				digest(id+":key"), digest(id+"-fixture-access"), digest(id+":refresh"),
				tc.source, tc.account, tc.generation, tc.transaction, tc.connection)
			assertSourceSQLState(t, err, tc.state)
		})
	}
}

func assertSourceSQLState(t *testing.T, err error, expected string) {
	t.Helper()
	if expected == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != expected {
		t.Fatalf("want SQLSTATE %s, got %v", expected, err)
	}
}
