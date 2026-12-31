package pgstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/wecom"
)

func TestPostgresPolicySourceRevocation(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "008_internal_accounts.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	login, sessions := managedPolicyFixture(t, ctx, db, "tenant", "corp", "corp1")
	other, otherSessions := managedPolicyFixture(t, ctx, db, "other", "corp", "corp2")
	// Fixture validates deployment scope and represents the absence of runtime
	// delegations; it does not establish production runtime revocation readiness.
	transition, err := NewSourcePolicyTransition(
		func(context.Context, *sql.Tx, identity.AuthPolicy) error { return nil },
		func(context.Context, *sql.Tx, identity.AuthPolicy, []identity.AuthMethod) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	policies, err := NewAuthPolicies(db, transition)
	if err != nil {
		t.Fatal(err)
	}
	set := func(tenant string, revision int64, connection string) {
		t.Helper()
		c := identity.AuthPolicyChange{ExpectedRevision: &revision, Reason: "test policy",
			AuthPolicySettings: identity.AuthPolicySettings{
				Methods:         []identity.AuthMethod{{Method: "wecom", ConnectionID: connection}},
				DirectorySource: "internal", EnrollmentMode: "admin"}}
		if _, err := policies.PutAuthPolicy(ctx, tenant, "admin", identity.NewLoginSecret(), c); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("POST", "/", nil).WithContext(ctx)
	_, err = login.Create(req, identity.CreateInput{ConnectionID: "corp"}, identity.NewLoginSecret())
	if !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatal(err)
	}
	set("tenant", 0, "corp")
	set("other", 0, "corp")
	proof := func() identity.SessionProof {
		return identity.SessionProof{KeyThumbprint: base64.RawURLEncoding.EncodeToString(digest("test-device")),
			ProofID: identity.NewLoginSecret(), ReplayUntil: time.Now().Add(time.Minute)}
	}
	in := readyExchange(t, ctx, login, proof())
	old, err := sessions.Exchange(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	pending := readyExchange(t, ctx, login, proof())
	unrelated, err := otherSessions.Exchange(ctx, readyExchange(t, ctx, other, proof()))
	if err != nil {
		t.Fatal(err)
	}
	verifyPolicyWriterWaits(t, ctx, login, policies)
	set("tenant", 1, "new-corp")
	assertDenied := func() {
		t.Helper()
		if _, err := sessions.TaskSessionByID(ctx, old.SessionID); !errors.Is(err, identity.ErrIdentityDenied) {
			t.Fatal(err)
		}
	}
	assertDenied()
	renew := identity.SessionRenewalInput{SessionID: old.SessionID, RefreshToken: old.RefreshToken,
		IdempotencyKey: identity.NewLoginSecret(), Proof: proof()}
	if _, err := sessions.RenewSession(ctx, renew); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatal(err)
	}
	if _, err := sessions.Exchange(ctx, pending); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatal(err)
	}
	set("tenant", 2, "corp")
	assertDenied()
	if _, err := sessions.Exchange(ctx, pending); err == nil {
		t.Fatal("old authorization code revived")
	}
	if _, err := otherSessions.TaskSessionByToken(ctx, unrelated.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Exchange(ctx, readyExchange(t, ctx, login, proof())); err != nil {
		t.Fatal(err)
	}
	var active bool
	err = db.QueryRowContext(ctx, `SELECT active FROM identity_employee_binding WHERE tenant_id='tenant'`).Scan(&active)
	if err != nil || !active {
		t.Fatalf("employee binding changed: %v %v", active, err)
	}
}

func verifyPolicyWriterWaits(t *testing.T, ctx context.Context, login *Login, policies *AuthPolicies) {
	t.Helper()
	tx, err := login.beginLoginOperation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	bounded, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	revision := int64(1)
	change := identity.AuthPolicyChange{ExpectedRevision: &revision, Reason: "concurrent change",
		AuthPolicySettings: identity.AuthPolicySettings{
			Methods:         []identity.AuthMethod{{Method: "wecom", ConnectionID: "new-corp"}},
			DirectorySource: "internal", EnrollmentMode: "admin"}}
	if _, err := policies.PutAuthPolicy(bounded, login.Tenant, "admin", identity.NewLoginSecret(), change); err == nil {
		t.Fatal("policy writer passed active login transaction")
	}
	if bounded.Err() == nil {
		t.Fatal("expected lock wait until deadline")
	}
}

func managedPolicyFixture(
	t *testing.T, ctx context.Context, db *sql.DB, tenant, connection, corp string,
) (*Login, *SessionExchange) {
	t.Helper()
	origin := "https://identity.example.invalid"
	p, err := wecom.New(wecom.Config{ConnectionID: connection, CorpID: corp, AgentID: 123,
		PublicOrigin: origin, AppSecret: "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	login := &Login{DB: db, Environment: "test", Tenant: tenant, Connection: connection,
		Corp: corp, App: "123", Origin: origin, Provider: p, RequireAuthPolicy: true}
	if err := login.ConfigureBrowserKey(digest("policy-test-browser-key")); err != nil {
		t.Fatal(err)
	}
	const seed = `INSERT INTO identity_employee_binding(environment_ref,provider,provider_tenant_id,
		provider_app_id,provider_subject_id,tenant_id,employee_id,active,verified_until,connection_id)
		VALUES ('test','wecom',$1,'123','user1',$2,'employee',true,clock_timestamp()+interval '10 minutes',$3)`
	if _, err := db.ExecContext(ctx, seed, corp, tenant, connection); err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionExchange(login, digest("policy-test-recovery-key"))
	if err != nil {
		t.Fatal(err)
	}
	return login, sessions
}
