package pgstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/wecom"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Uses a disposable database, never the application tables. The test login never
// contacts the real identity provider or returns a session credential.
func openTestPostgres(t *testing.T, migrations ...string) (context.Context, *sql.DB, *pgx.ConnConfig) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set IDENTITY_TEST_POSTGRES_DSN to a disposable PostgreSQL database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test PostgreSQL configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = admin.Close() })
	database := "identity_test_" + identity.NewLoginSecret()
	quoted := pgx.Identifier{database}.Sanitize()
	if _, err = admin.ExecContext(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if _, err := admin.ExecContext(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error(err)
		}
	})
	cfg.Database = database
	cfg.RuntimeParams["search_path"] = "public"
	migrate := stdlib.OpenDB(*cfg)
	defer migrate.Close()
	for _, name := range migrations {
		migration, err := os.ReadFile("../../schema/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = migrate.ExecContext(ctx, string(migration)); err != nil {
			t.Fatal(err)
		}
	}
	cfg.RuntimeParams["search_path"] = "pg_catalog,identity_auth,pg_temp"
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })
	return ctx, db, cfg
}

func TestPostgresUpgradeIdentityScope(t *testing.T) {
	ctx, db, _ := openTestPostgres(t, "001_login.sql", "002_session_exchange.sql", "003_device_bound_exchange.sql")
	_, err := db.ExecContext(ctx, `
INSERT INTO public.identity_employee_binding VALUES ('test','wecom','corp1','123','user1','tenant','employee',true,now()+interval '10 minutes');
INSERT INTO public.identity_login_transaction
 (id,environment_ref,tenant_id,connection_id,provider_tenant_id,provider_app_id,idem_key,challenge,redirect_uri,client_state,launch_ticket,provider_state,state_digest,status)
 VALUES ('old-created','test','tenant','corp','corp1','123','key','challenge','uri','state','launch','provider',decode('01','hex'),'created');
INSERT INTO public.identity_login_transaction
 (id,environment_ref,tenant_id,connection_id,provider_tenant_id,provider_app_id,idem_key,challenge,redirect_uri,client_state,state_digest,status,device_key_thumbprint,provider_subject_id,employee_id,exchange_digest,exchange_expires_at,consumed_at)
 VALUES ('old-ready','test','tenant','corp','corp1','123','key2','challenge','uri','state',decode('02','hex'),'ready',repeat('a',43),'user1','employee',decode('03','hex'),now()+interval '1 minute',now());
INSERT INTO public.identity_platform_session
 (id,login_transaction_id,environment_ref,tenant_id,connection_id,provider_tenant_id,provider_app_id,provider_subject_id,employee_id,device_thumbprint,exchange_key_digest,access_digest,refresh_digest,created_at,access_expires_at,refresh_expires_at,session_expires_at,recover_until)
 VALUES ('old-session','old-ready','test','tenant','corp','corp1','123','user1','employee',repeat('a',43),decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),now(),now()+interval '10 minutes',now()+interval '8 hours',now()+interval '1 day',now());`)
	if err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../../schema/004_minimal_scope.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	var ok bool
	err = db.QueryRowContext(ctx, `SELECT
 (SELECT expires_at<=now() FROM identity_auth.identity_login_transaction WHERE id='old-created')
 AND (SELECT connection_id IS NULL FROM identity_auth.identity_employee_binding WHERE provider_subject_id='user1')
 AND EXISTS (SELECT 1 FROM identity_auth.identity_platform_session WHERE id='old-session')
 AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='identity_auth'
   AND ((table_name='identity_login_transaction' AND column_name IN ('launch_ticket','provider_state'))
   OR (table_name='identity_platform_session' AND column_name IN ('provider_tenant_id','provider_app_id','provider_subject_id'))))`).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("legacy upgrade did not preserve scope and invalidate browser secrets: %t %v", ok, err)
	}
	err = db.QueryRowContext(ctx, `SELECT count(*)=2 FROM pg_constraint
WHERE convalidated AND ((conrelid='identity_auth.identity_login_transaction'::regclass AND conname='ck_identity_login_state_fields')
 OR (conrelid='identity_auth.identity_platform_session'::regclass AND conname='fk_identity_session_login_scope'))`).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("missing validated 004 constraints: %t %v", ok, err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE identity_auth.identity_platform_session SET employee_id='other-employee' WHERE id='old-session'`); err == nil {
		t.Fatal("upgraded session may drift from its login employee")
	}
	if _, err = db.ExecContext(ctx, `UPDATE identity_auth.identity_login_transaction SET employee_id='invalid-created-employee' WHERE id='old-created'`); err == nil {
		t.Fatal("upgraded login accepted incompatible state fields")
	}
}

var pilotSchemaMigrations = []string{
	"001_login.sql", "002_session_exchange.sql", "003_device_bound_exchange.sql",
	"004_minimal_scope.sql", "005_session_logout.sql", "006_refresh_rotation.sql", "007_binding_sync.sql",
}

func TestPostgresRuntimeFacts(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "candidate/008_runtime_facts.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	store := RuntimeFacts{DB: db}
	employee := "employee"
	b := RuntimeBinding{Tenant: "tenant", Environment: "test", Holder: "worker-1", Audience: "model-gateway", TargetKind: "MODEL_GATEWAY", PolicyRevision: "revision-1",
		Context: []byte(`{"kind":"TASK","task_id":"task","attempt_id":"attempt","claim_id":"claim","epoch":1}`),
		Config:  []byte(`{"id":"config","version_id":"v1","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`),
		Target:  []byte(`{"model_id":"model-v1"}`)}
	var now time.Time
	if err := db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(binding RuntimeBinding, id string, want bool) {
		t.Helper()
		got, err := store.ActiveCredential(ctx, binding, id)
		if err != nil || got != want {
			t.Fatalf("credential state %v (%v), want %v", got, err, want)
		}
	}
	fact := RuntimeDelegationFact{RuntimeBinding: b, Ref: "delegation", Subject: "worker", ContextKind: "TASK", Employee: &employee, ExpiresAt: now.Add(time.Minute)}
	must(store.RecordDelegation(ctx, fact))
	// Same delegation replay is idempotent; a different body under the same
	// stable reference is rejected rather than silently replacing the fact.
	must(store.RecordDelegation(ctx, fact))
	mismatch := fact
	mismatch.Audience = "mcp-gateway"
	if err := store.RecordDelegation(ctx, mismatch); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("same delegation with different facts accepted: %v", err)
	}
	lookup := RuntimeDelegationLookup{Tenant: b.Tenant, Environment: b.Environment, Ref: fact.Ref, Holder: b.Holder,
		ContextKind: fact.ContextKind, Context: b.Context, Config: b.Config}
	resolved, err := store.ResolveActiveDelegation(ctx, lookup)
	must(err)
	if resolved.Ref != fact.Ref || resolved.Subject != fact.Subject || resolved.Employee == nil || *resolved.Employee != employee ||
		resolved.Audience != b.Audience || resolved.TargetKind != b.TargetKind || resolved.PolicyRevision != b.PolicyRevision || !resolved.ExpiresAt.Equal(fact.ExpiresAt) {
		t.Fatal("read did not return the stored delegation snapshot")
	}
	for _, tc := range []struct {
		name   string
		change func(*RuntimeDelegationLookup)
	}{
		{"tenant", func(v *RuntimeDelegationLookup) { v.Tenant = "other" }},
		{"environment", func(v *RuntimeDelegationLookup) { v.Environment = "other" }},
		{"holder", func(v *RuntimeDelegationLookup) { v.Holder = "other" }},
		{"reference", func(v *RuntimeDelegationLookup) { v.Ref = "missing" }},
		{"context-kind", func(v *RuntimeDelegationLookup) { v.ContextKind = "INTERACTIVE" }},
		{"older-lease", func(v *RuntimeDelegationLookup) {
			v.Context = []byte(`{"kind":"TASK","task_id":"task","attempt_id":"attempt","claim_id":"claim","epoch":0}`)
		}},
		{"config", func(v *RuntimeDelegationLookup) { v.Config = []byte(`{"id":"other"}`) }},
		{"malformed-context", func(v *RuntimeDelegationLookup) { v.Context = []byte(`{`) }},
	} {
		t.Run("lookup-"+tc.name, func(t *testing.T) {
			bad := lookup
			tc.change(&bad)
			got, err := store.ResolveActiveDelegation(ctx, bad)
			if !errors.Is(err, errRuntimeFactDenied) || got.Ref != "" || len(got.Target) != 0 {
				t.Fatalf("invalid lookup was not safely denied: %v", err)
			}
		})
	}
	check(b, "credential-1", false) // Reading a delegation never creates a credential.
	must(store.RecordCredential(ctx, resolved, "credential-1", nil, now.Add(45*time.Second)))
	must(store.RecordCredential(ctx, fact, "credential-1", nil, now.Add(45*time.Second)))
	priorMismatch := now.Add(46 * time.Second)
	if err := store.RecordCredential(ctx, fact, "credential-1", nil, priorMismatch); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("same credential with different expiry accepted: %v", err)
	}
	check(b, "credential-1", true)
	wrong := b
	wrong.Audience = "mcp-gateway"
	check(wrong, "credential-1", false)
	wrong = b
	wrong.Holder = "worker-2"
	check(wrong, "credential-1", false)
	for _, tc := range []struct {
		name   string
		change func(*RuntimeDelegationFact)
	}{
		{"holder", func(f *RuntimeDelegationFact) { f.Holder = "worker-2" }},
		{"subject", func(f *RuntimeDelegationFact) { f.Subject = "other-worker" }},
		{"employee", func(f *RuntimeDelegationFact) { other := "other-employee"; f.Employee = &other }},
		{"employee-null", func(f *RuntimeDelegationFact) { f.Employee = nil }},
		{"context-kind", func(f *RuntimeDelegationFact) { f.ContextKind = "INTERACTIVE" }},
		{"delegation-expiry", func(f *RuntimeDelegationFact) { f.ExpiresAt = f.ExpiresAt.Add(time.Second) }},
		{"policy-revision", func(f *RuntimeDelegationFact) { f.PolicyRevision = "revision-2" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := fact
			tc.change(&bad)
			for _, id := range []string{"credential-1", "not-created"} {
				if err := store.RecordCredential(ctx, bad, id, nil, now.Add(45*time.Second)); !errors.Is(err, errRuntimeFactDenied) {
					t.Fatalf("mismatched snapshot accepted for %s: %v", id, err)
				}
			}
		})
	}
	check(b, "not-created", false)
	wrong = b
	wrong.Context = []byte(`{"kind":"TASK","task_id":"task","attempt_id":"attempt","claim_id":"claim","epoch":2}`)
	check(wrong, "credential-1", false)
	wrong = b
	wrong.Target = []byte(`{"model_id":"other-model"}`)
	check(wrong, "credential-1", false)
	if err := store.RecordCredential(ctx, fact, "late", nil, now.Add(2*time.Minute)); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("credential outlived delegation: %v", err)
	}
	prior := "credential-1"
	type renewalResult struct {
		id  string
		err error
	}
	start, results := make(chan struct{}), make(chan renewalResult, 2)
	for _, id := range []string{"credential-2a", "credential-2b"} {
		go func() {
			<-start
			results <- renewalResult{id, store.RecordCredential(ctx, fact, id, &prior, now.Add(50*time.Second))}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || !errors.Is(second.err, errRuntimeFactDenied) {
		t.Fatalf("expected one renewal winner and one rejection: %v; %v", first.err, second.err)
	}
	successor := first.id
	check(b, second.id, false)
	must(store.RecordCredential(ctx, fact, successor, &prior, now.Add(50*time.Second)))
	must(store.RecordRevocation(ctx, b.Tenant, b.Environment, "delegation", "event-1", "identity-source", &prior))
	must(store.RecordRevocation(ctx, b.Tenant, b.Environment, "delegation", "event-1", "identity-source", &prior))
	if err := store.RecordRevocation(ctx, b.Tenant, b.Environment, "delegation", "event-1", "identity-source", nil); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("revocation replay accepted different target: %v", err)
	}
	check(b, prior, false)
	if err := store.RecordCredential(ctx, fact, prior, nil, now.Add(45*time.Second)); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("revoked credential replay was acknowledged: %v", err)
	}
	check(b, successor, true)
	// Revoking an individual credential does not revoke its parent delegation.
	beforeRevocation, err := store.ResolveActiveDelegation(ctx, lookup)
	must(err)
	must(store.RecordRevocation(ctx, b.Tenant, b.Environment, "delegation", "event-2", "identity-source", nil))
	if _, err := store.ResolveActiveDelegation(ctx, lookup); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("revoked delegation was resolved: %v", err)
	}
	if err := store.RecordCredential(ctx, beforeRevocation, "revoked-between-read-and-write", nil, now.Add(55*time.Second)); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("prior lookup bypassed revocation at commit: %v", err)
	}
	check(b, "revoked-between-read-and-write", false)
	check(b, successor, false)
	if err := store.RecordCredential(ctx, fact, successor, &prior, now.Add(50*time.Second)); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("revoked delegation replay was acknowledged: %v", err)
	}
	if err := store.RecordCredential(ctx, fact, "credential-3", nil, now.Add(55*time.Second)); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("issued after revocation: %v", err)
	}
	expired := fact
	expired.Ref = "expired-delegation"
	must(store.RecordDelegation(ctx, expired))
	// Move the fixture's timestamps together; no timing-sensitive sleep.
	_, err = db.ExecContext(ctx, `UPDATE identity_auth.runtime_delegation
 SET issued_at=clock_timestamp()-interval '2 minutes', expires_at=clock_timestamp()-interval '1 minute'
 WHERE (tenant_id,environment_ref,delegation_ref)=($1,$2,$3)`, expired.Tenant, expired.Environment, expired.Ref)
	must(err)
	lookup.Ref = expired.Ref
	if _, err := store.ResolveActiveDelegation(ctx, lookup); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("expired delegation was resolved: %v", err)
	}
}

func TestPostgresWorkerRuntimeResolver(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "candidate/008_runtime_facts.sql", "candidate/009_worker_bearer.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	store := RuntimeFacts{DB: db}
	r := WorkerRuntimeResolver{Facts: store, ModelAudience: "models", MCPAudience: "tools"}
	h := identity.WorkerHolder{Tenant: "tenant", Environment: "test", Lane: "lane", Instance: "worker", Proof: identity.NewLoginSecret()}
	if _, err := db.ExecContext(ctx, `INSERT INTO identity_auth.worker_holder(certificate_thumbprint,tenant_id,environment_ref,lane_key,worker_ref,not_before,expires_at)
 VALUES($1,$2,$3,$4,$5,statement_timestamp()-interval '1 minute',statement_timestamp()+interval '5 minutes')`, h.Proof, h.Tenant, h.Environment, h.Lane, h.Instance); err != nil {
		t.Fatal(err)
	}
	ref := func(id string) identity.WorkerRef {
		return identity.WorkerRef{ID: id, Version: "v1", Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	}
	task := identity.CurrentWorkerTask{Tenant: h.Tenant, Environment: h.Environment, Lane: h.Lane, Instance: h.Instance, Employee: "employee", Mode: "BACKGROUND", Bootstrap: "bootstrap",
		Fence: identity.WorkerFence{WorkerClaim: identity.WorkerClaim{Task: "task", Attempt: "attempt", Claim: "claim", Epoch: 2}, Config: ref("config")},
		Model: ref("model"), Expires: time.Now().Add(2 * time.Minute), MCPResources: []string{"search"}}
	marshal := func(v any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	binding := identity.WorkerContext{Kind: "TASK", WorkerClaim: task.Fence.WorkerClaim}
	for _, tc := range []struct {
		id, kind, audience string
		scope              json.RawMessage
	}{
		{"model-delegation", "MODEL_GATEWAY", r.ModelAudience, marshal(map[string]any{"model_ref": task.Model})},
		{"tools-delegation", "MCP_GATEWAY", r.MCPAudience, marshal(map[string]any{"resource_ids": []string{"search"}})},
		{"cross-audience", "MCP_GATEWAY", r.ModelAudience, marshal(map[string]any{"resource_ids": []string{"search"}})},
	} {
		err := store.RecordDelegation(ctx, RuntimeDelegationFact{RuntimeBinding: RuntimeBinding{Tenant: h.Tenant, Environment: h.Environment, Holder: h.Proof,
			Audience: tc.audience, TargetKind: tc.kind, PolicyRevision: "rev-1", Context: marshal(binding), Config: marshal(task.Fence.Config), Target: tc.scope},
			Ref: tc.id, Subject: h.Instance, ContextKind: "TASK", Employee: &task.Employee, ExpiresAt: task.Expires.Add(-time.Minute).Truncate(time.Microsecond)})
		if err != nil {
			t.Fatal(err)
		}
	}
	in := identity.WorkerExchangeInput{Fence: task.Fence, Delegation: "model-delegation", Mode: "EXCHANGE"}
	model, err := r.ResolveWorkerDelegation(ctx, h, task, in)
	if err != nil || model.Context != binding || model.Target.Config != task.Fence.Config || model.Audience != r.ModelAudience || len(model.Models) != 1 || model.Models[0] != task.Model {
		t.Fatalf("model delegation not resolved: %v", err)
	}
	toolsIn := in
	toolsIn.Delegation = "tools-delegation"
	tools, err := r.ResolveWorkerDelegation(ctx, h, task, toolsIn)
	if err != nil || tools.Audience != r.MCPAudience || tools.Models == nil || len(tools.Models) != 0 || len(tools.Target.Resources) != 1 || tools.Target.Resources[0] != "search" {
		t.Fatalf("MCP delegation not resolved: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*identity.WorkerHolder, *identity.CurrentWorkerTask, *identity.WorkerExchangeInput)
	}{
		{"different-certificate", func(h *identity.WorkerHolder, _ *identity.CurrentWorkerTask, _ *identity.WorkerExchangeInput) {
			h.Proof = "other-cert"
		}},
		{"different-employee", func(_ *identity.WorkerHolder, task *identity.CurrentWorkerTask, _ *identity.WorkerExchangeInput) {
			task.Employee = "other"
		}},
		{"different-instance", func(h *identity.WorkerHolder, task *identity.CurrentWorkerTask, _ *identity.WorkerExchangeInput) {
			h.Instance = "other"
			task.Instance = h.Instance
		}},
		{"new-lease", func(_ *identity.WorkerHolder, task *identity.CurrentWorkerTask, in *identity.WorkerExchangeInput) {
			task.Fence.Epoch++
			in.Fence = task.Fence
		}},
		{"changed-model", func(_ *identity.WorkerHolder, task *identity.CurrentWorkerTask, _ *identity.WorkerExchangeInput) {
			task.Model.ID = "other"
		}},
		{"wrong-gateway-audience", func(_ *identity.WorkerHolder, _ *identity.CurrentWorkerTask, in *identity.WorkerExchangeInput) {
			in.Delegation = "cross-audience"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, task, in := h, task, in
			tc.change(&h, &task, &in)
			if receipt, err := r.ResolveWorkerDelegation(ctx, h, task, in); err != identity.WorkerRuntimeFault(409001) || receipt.Ref != "" {
				t.Fatalf("mismatch not rejected: %v", err)
			}
		})
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM identity_auth.runtime_credential").Scan(&count); err != nil || count != 0 {
		t.Fatalf("lookup created a credential: count=%d err=%v", count, err)
	}
	load := func(id string) RuntimeDelegationFact {
		t.Helper()
		f, err := store.ResolveActiveDelegation(ctx, RuntimeDelegationLookup{Tenant: h.Tenant, Environment: h.Environment, Ref: id, Holder: h.Proof,
			ContextKind: "TASK", Context: marshal(binding), Config: marshal(task.Fence.Config)})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	fact, other := load(in.Delegation), load(toolsIn.Delegation)
	key := "worker-exchange-original"
	later := fact.ExpiresAt.Add(-5 * time.Second)
	start := make(chan struct{})
	type result struct {
		fact RuntimeCredentialFact
		err  error
	}
	results := make(chan result, 2)
	for _, id := range []string{"candidate-a", "candidate-b"} {
		go func() {
			<-start
			out, err := store.RecordWorkerCredential(ctx, fact, id, nil, later, key)
			results <- result{out, err}
		}()
	}
	close(start)
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.fact.ID == "" || a.fact.ID != b.fact.ID || !a.fact.ExpiresAt.Equal(b.fact.ExpiresAt) {
		t.Fatalf("concurrent original commands did not converge: %v / %v", a.err, b.err)
	}
	// A new store value represents a retry after the original response was lost.
	fresh := RuntimeFacts{DB: db}
	original, err := fresh.RecordWorkerCredential(ctx, fact, "third-proposal", nil, later.Add(-time.Second), key)
	if err != nil || original.ID != a.fact.ID || !original.ExpiresAt.Equal(a.fact.ExpiresAt) {
		t.Fatalf("lost response did not recover original facts: %v", err)
	}
	for _, tc := range []struct {
		name  string
		fact  RuntimeDelegationFact
		prior *string
	}{
		{"different-delegation", other, nil}, {"different-prior", fact, &original.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := fresh.RecordWorkerCredential(ctx, tc.fact, "different-command", tc.prior, later, key); !errors.Is(err, errRuntimeCommandConflict) || out.ID != "" {
				t.Fatalf("same key accepted different command: %v", err)
			}
		})
	}
	if err := fresh.RecordCredential(ctx, fact, original.ID, nil, original.ExpiresAt); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("unkeyed operation acknowledged a keyed result: %v", err)
	}
	if err := store.RecordRevocation(ctx, h.Tenant, h.Environment, fact.Ref, "revoke-original", "test", &original.ID); err != nil {
		t.Fatal(err)
	}
	if out, err := fresh.RecordWorkerCredential(ctx, fact, "after-revocation", nil, later, key); !errors.Is(err, errRuntimeFactDenied) || out.ID != "" {
		t.Fatalf("revoked result recovered: %v", err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM identity_auth.runtime_credential").Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected exactly one durable result: count=%d err=%v", count, err)
	}
	t.Run("real-issuer", func(t *testing.T) {
		newIssuer := func(fill byte) *WorkerCredentialIssuer {
			t.Helper()
			issuer, err := NewWorkerCredentialIssuer(r, bytes.Repeat([]byte{fill}, 32), 30*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			return issuer
		}
		issuer, replica := newIssuer(1), newIssuer(1)
		issueKey := "worker-real-exchange"
		changed := model
		changed.Policy = "changed-policy"
		if out, _, err := issuer.RedeemWorkerDelegation(ctx, h, task, in, changed, issueKey); err != identity.WorkerRuntimeFault(409001) || out.Token != "" {
			t.Fatalf("issuer accepted a different authorized snapshot: %v", err)
		}
		first, _, err := issuer.RedeemWorkerDelegation(ctx, h, task, in, model, issueKey)
		if err != nil || first.Token == "" || first.Type != "Bearer" || first.Audience != model.Audience || first.Fence != in.Fence || !first.Expires.After(time.Now()) || first.Expires.After(model.Expires) {
			t.Fatalf("issuer did not produce a scoped credential: %v", err)
		}
		verifyWorkerTokenCases(t, replica, fact.RuntimeBinding, first)
		gatewayIn := identity.WorkerGatewayInput{Credential: first.ID, Fence: first.Fence, Audience: first.Audience, Target: first.Target, Proof: h.Proof}
		for _, tc := range []struct {
			name string
			code identity.WorkerRuntimeFault
		}{
			{"valid", 0}, {"wrong-id", 401001}, {"wrong-secret", 401001}, {"wrong-holder", 401001}, {"wrong-employee", 409001}, {"wrong-subject", 409001}, {"wrong-model", 401001}, {"wrong-audience", 403001}, {"wrong-epoch", 401001}, {"wrong-key", 503002},
		} {
			t.Run("gateway-"+tc.name, func(t *testing.T) {
				v, holder, current, req, token := replica, h, task, gatewayIn, first.Token
				switch tc.name {
				case "wrong-id":
					req.Credential = "other"
				case "wrong-secret":
					token = token[:len(token)-43] + strings.Repeat("A", 43)
				case "wrong-holder":
					holder.Proof, req.Proof = "other", "other"
				case "wrong-employee":
					current.Employee = "other"
				case "wrong-subject":
					holder.Instance, current.Instance = "other", "other"
				case "wrong-model":
					current.Model.Version = "other"
				case "wrong-audience":
					req.Audience = "tools"
				case "wrong-epoch":
					current.Fence.Epoch++
					req.Fence = current.Fence
				case "wrong-key":
					v = newIssuer(2)
				}
				got, err := v.CheckWorkerGatewayToken(ctx, holder, current, req, token)
				if tc.code == 0 {
					if err != nil || got.Delegation != model.Ref || got.Policy != model.Policy || !got.Expires.Equal(first.Expires) {
						t.Fatalf("unexpected identity fact: %v", err)
					}
				} else if err != tc.code || got != (identity.WorkerGatewayTokenFact{}) {
					t.Fatalf("expected %d, got %v", tc.code, err)
				}
			})
		}
		if ok, err := newIssuer(2).VerifyWorkerToken(ctx, fact.RuntimeBinding, first.Token); ok || err == nil {
			t.Fatal("wrong recovery key did not fail closed")
		}
		var ciphertext []byte
		if err := db.QueryRowContext(ctx, `SELECT recovery_ciphertext FROM identity_auth.runtime_credential WHERE tenant_id=$1 AND environment_ref=$2 AND credential_id=$3`, h.Tenant, h.Environment, first.ID).Scan(&ciphertext); err != nil || len(ciphertext) == 0 || bytes.Contains(ciphertext, []byte(first.Token)) {
			t.Fatalf("credential recovery was not encrypted: %v", err)
		}
		recovered, _, err := replica.RedeemWorkerDelegation(ctx, h, task, in, model, issueKey)
		if err != nil || recovered.Token != first.Token || recovered.ID != first.ID || !recovered.Expires.Equal(first.Expires) {
			t.Fatalf("replica did not recover the original credential: %v", err)
		}
		if out, _, err := newIssuer(2).RedeemWorkerDelegation(ctx, h, task, in, model, issueKey); err != identity.WorkerRuntimeFault(503002) || out.Token != "" {
			t.Fatalf("wrong recovery key produced a token: %v", err)
		}
		decrypted, _, err := replica.RedeemWorkerDelegation(ctx, h, task, in, model, issueKey)
		if err != nil || decrypted.Token != first.Token {
			t.Fatalf("wrong key retry changed the stored result: %v", err)
		}
		renew := in
		renew.Mode, renew.Prior = "RENEW", &first.ID
		if out, _, err := issuer.RedeemWorkerDelegation(ctx, h, task, renew, model, issueKey); err != identity.WorkerRuntimeFault(409002) || out.Token != "" {
			t.Fatalf("same key accepted changed command: %v", err)
		}
		next, _, err := issuer.RedeemWorkerDelegation(ctx, h, task, renew, model, "worker-real-renewal")
		if err != nil || next.Token == "" || next.Token == first.Token || next.ID == first.ID {
			t.Fatalf("renewal did not issue a distinct token: %v", err)
		}
		if err := store.RecordRevocation(ctx, h.Tenant, h.Environment, model.Ref, "revoke-real-first", "test", &first.ID); err != nil {
			t.Fatal(err)
		}
		if out, _, err := replica.RedeemWorkerDelegation(ctx, h, task, in, model, issueKey); err != identity.WorkerRuntimeFault(409001) || out.Token != "" {
			t.Fatalf("revoked token returned on replay: %v", err)
		}
		if out, _, err := replica.RedeemWorkerDelegation(ctx, h, task, renew, model, "worker-real-renewal"); err != nil || out.Token != next.Token {
			t.Fatalf("renewal replay did not return the still-active successor: %v", err)
		}
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM identity_auth.runtime_credential").Scan(&count); err != nil || count != 3 {
			t.Fatalf("failed attempts or replays wrote extra credentials: count=%d err=%v", count, err)
		}
		checkToken := func(token string, want bool) {
			t.Helper()
			if ok, err := replica.VerifyWorkerToken(ctx, fact.RuntimeBinding, token); ok != want || err != nil {
				t.Fatalf("verification=%t want %t, err=%v", ok, want, err)
			}
		}
		checkToken(first.Token, false)
		checkToken(next.Token, true)
		if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, gatewayIn, first.Token); err != identity.WorkerRuntimeFault(403001) {
			t.Fatalf("revoked credential not rejected: %v", err)
		}
		if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, gatewayIn, first.Token[:len(first.Token)-43]+strings.Repeat("A", 43)); err != identity.WorkerRuntimeFault(401001) {
			t.Fatalf("wrong secret exposed revocation: %v", err)
		}
		gatewayIn.Credential = next.ID
		if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, gatewayIn, next.Token); err != nil {
			t.Fatalf("active successor rejected: %v", err)
		}
		if err := store.RecordRevocation(ctx, h.Tenant, h.Environment, model.Ref, "revoke-real-delegation", "test", nil); err != nil {
			t.Fatal(err)
		}
		checkToken(next.Token, false)
		if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, gatewayIn, next.Token); err != identity.WorkerRuntimeFault(403001) {
			t.Fatalf("revoked delegation not rejected: %v", err)
		}
		t.Run("mcp-expiry", func(t *testing.T) {
			ctx := t.Context()
			credential, _, err := issuer.RedeemWorkerDelegation(ctx, h, task, toolsIn, tools, "worker-real-mcp-0001")
			if err != nil {
				t.Fatal(err)
			}
			b := other.RuntimeBinding
			if ok, err := replica.VerifyWorkerToken(ctx, b, credential.Token); !ok || err != nil {
				t.Fatalf("MCP verification=%t, err=%v", ok, err)
			}
			mcpIn := identity.WorkerGatewayInput{Credential: credential.ID, Fence: credential.Fence, Audience: credential.Audience, Target: credential.Target, Proof: h.Proof}
			if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, mcpIn, credential.Token); err != nil {
				t.Fatalf("MCP gateway check failed: %v", err)
			}
			wrongScope := mcpIn
			wrongScope.Target.Resources = []string{"not-allowed"}
			if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, wrongScope, credential.Token); err != identity.WorkerRuntimeFault(403001) {
				t.Fatalf("wrong MCP scope accepted: %v", err)
			}
			if _, err := db.ExecContext(ctx, "UPDATE identity_auth.worker_holder SET revoked_at=clock_timestamp() WHERE certificate_thumbprint=$1", h.Proof); err != nil {
				t.Fatal(err)
			}
			// Even a holder snapshot read before revocation is rejected by the
			// final identity token read. The issued token itself remains unexpired.
			if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, mcpIn, credential.Token); err != identity.WorkerRuntimeFault(403001) {
				t.Fatalf("withdrawn holder passed final token check: %v", err)
			}
			if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, mcpIn, credential.Token[:len(credential.Token)-43]+strings.Repeat("A", 43)); err != identity.WorkerRuntimeFault(401001) {
				t.Fatalf("invalid secret disclosed holder revocation: %v", err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE identity_auth.runtime_credential
 SET issued_at=statement_timestamp()-interval '2 minutes', expires_at=statement_timestamp()-interval '1 minute'
 WHERE (tenant_id,environment_ref,credential_id)=($1,$2,$3)`, b.Tenant, b.Environment, credential.ID); err != nil {
				t.Fatal(err)
			}
			if ok, err := replica.VerifyWorkerToken(ctx, b, credential.Token); ok || err != nil {
				t.Fatalf("expired credential verification=%t, err=%v", ok, err)
			}
			if _, err := replica.CheckWorkerGatewayToken(ctx, h, task, mcpIn, credential.Token); err != identity.WorkerRuntimeFault(401001) {
				t.Fatalf("expired MCP credential accepted: %v", err)
			}
		})
	})
}

func verifyWorkerTokenCases(t *testing.T, verifier *WorkerCredentialIssuer, binding RuntimeBinding,
	credential identity.WorkerCredentialReceipt) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		change func(*RuntimeBinding, *string)
		want   bool
	}{
		{"active", func(*RuntimeBinding, *string) {}, true},
		{"id-is-not-token", func(_ *RuntimeBinding, token *string) { *token = credential.ID }, false},
		{"same-id-wrong-secret", func(_ *RuntimeBinding, token *string) {
			i := len(*token) - 43
			replacement := byte('A')
			if (*token)[i] == replacement {
				replacement = 'B'
			}
			*token = (*token)[:i] + string(replacement) + (*token)[i+1:]
		}, false},
		{"other-tenant", func(b *RuntimeBinding, _ *string) { b.Tenant = "other" }, false},
		{"other-environment", func(b *RuntimeBinding, _ *string) { b.Environment = "other" }, false},
		{"other-holder", func(b *RuntimeBinding, _ *string) { b.Holder = "other" }, false},
		{"other-policy", func(b *RuntimeBinding, _ *string) { b.PolicyRevision = "other" }, false},
		{"other-lease", func(b *RuntimeBinding, _ *string) { b.Context = json.RawMessage(`{}`) }, false},
		{"other-config", func(b *RuntimeBinding, _ *string) { b.Config = json.RawMessage(`{}`) }, false},
		{"other-target", func(b *RuntimeBinding, _ *string) { b.Target = json.RawMessage(`{}`) }, false},
		{"other-gateway", func(b *RuntimeBinding, _ *string) {
			b.TargetKind, b.Audience = "MCP_GATEWAY", verifier.resolver.MCPAudience
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, token := binding, credential.Token
			tc.change(&b, &token)
			if got, err := verifier.VerifyWorkerToken(t.Context(), b, token); err != nil || got != tc.want {
				t.Fatalf("verification=%t want %t, err=%v", got, tc.want, err)
			}
		})
	}
}

func TestPostgresApprovalSingleDecision(t *testing.T) {
	ctx, db, _ := openTestPostgres(t)
	schema, err := os.ReadFile("../../../control-plane-api/schema/v4/approval_service.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, string(schema)); err != nil {
		t.Fatal(err)
	}
	withTenant := func(fn func(*sql.Tx) error) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `SELECT set_config('control_plane.tenant_id','tenant',true)`); err != nil {
			return err
		}
		if err = fn(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	must := func(fn func(*sql.Tx) error) {
		t.Helper()
		if err := withTenant(fn); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string, args ...any) func(*sql.Tx) error {
		return func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }
	}
	must(exec(`INSERT INTO review.policies(tenant_id,policy_key,version_no,action,approver_role_ref,approver_scope_ref) VALUES ('tenant','release',1,'PUBLISH','owner','resource-scope');`))
	create := func(object string) string {
		var id string
		must(func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `INSERT INTO review.requests(tenant_id,policy_id,action,requester_ref,object_ref,input_digest,input,reason,expires_at)
SELECT tenant_id,id,'PUBLISH','requester',$1,repeat('a',64),'{}','review',now()+interval '5 minutes' FROM review.policies WHERE policy_key='release' RETURNING id`, object).Scan(&id)
		})
		return id
	}
	decide := func(id, actor, choice string) func(*sql.Tx) error {
		return exec(`INSERT INTO review.decisions(tenant_id,request_id,approver_ref,decision,reason) VALUES ('tenant',$1,$2,$3,'fixture decision')`, id, actor, choice)
	}
	check := func(id, state string, decisions int) {
		t.Helper()
		must(func(tx *sql.Tx) error {
			var got string
			var n int
			err := tx.QueryRowContext(ctx, `SELECT status,(SELECT count(*) FROM review.decisions d WHERE d.tenant_id=r.tenant_id AND d.request_id=r.id) FROM review.requests r WHERE id=$1`, id).Scan(&got, &n)
			if err != nil {
				return err
			}
			if got != state || n != decisions {
				return fmt.Errorf("got %s/%d, want %s/%d", got, n, state, decisions)
			}
			return nil
		})
	}
	id := create("one")
	if err := withTenant(decide(id, "requester", "APPROVE")); err == nil {
		t.Fatal("accepted self-approval")
	}
	if err := withTenant(exec(`UPDATE review.requests SET status='APPROVED',decided_at=now() WHERE id=$1`, id)); err == nil {
		t.Fatal("terminal without decision")
	}
	start, result := make(chan struct{}), make(chan error, 2)
	for _, owner := range []string{"owner-a", "owner-b"} {
		go func(owner string) { <-start; result <- withTenant(decide(id, owner, "APPROVE")) }(owner)
	}
	close(start)
	a, b := <-result, <-result
	if (a == nil) == (b == nil) {
		t.Fatalf("one and only one decision must commit: %v, %v", a, b)
	}
	loser := a
	if loser == nil {
		loser = b
	}
	var pgErr *pgconn.PgError
	if !errors.As(loser, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("second decision must fail at the terminal-state guard: %v", loser)
	}
	check(id, "APPROVED", 1)
	must(exec(`UPDATE review.requests SET consumed_by='original-op', consumed_at=clock_timestamp() WHERE id=$1`, id))
	if err := withTenant(exec(`UPDATE review.requests SET consumed_by='different-op' WHERE id=$1`, id)); err == nil {
		t.Fatal("allowed second consumer")
	}
	returned := create("two")
	must(decide(returned, "owner-a", "RETURN"))
	check(returned, "RETURNED", 1)
	if err := withTenant(decide(returned, "owner-b", "APPROVE")); err == nil {
		t.Fatal("approved returned request")
	}
}

func TestPostgresLoginLifecycle(t *testing.T) {
	ctx, db, cfg := openTestPostgres(t, "001_login.sql", "002_session_exchange.sql", "003_device_bound_exchange.sql", "004_minimal_scope.sql")
	p, err := wecom.New(wecom.Config{ConnectionID: "corp", CorpID: "corp1", AgentID: 123, PublicOrigin: "https://identity.example.invalid", AppSecret: "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	st := Login{DB: db, Environment: "test", Tenant: "tenant", Connection: "corp", Corp: "corp1", App: "123", Origin: "https://identity.example.invalid", Provider: p}
	if err := st.ConfigureBrowserKey(digest("login-test-browser-key")); err != nil {
		t.Fatal(err)
	}
	in := identity.CreateInput{ConnectionID: "corp", CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", RedirectURI: "http://127.0.0.1:49152/identity/callback", ClientState: "client_state"}
	req := httptest.NewRequest("POST", "/", nil).WithContext(ctx)
	tx, err := st.Create(req, in, "test_idempotency_key")
	if err != nil {
		t.Fatal(err)
	}
	restartDB := stdlib.OpenDB(*cfg)
	defer restartDB.Close()
	restart := st
	restart.DB = restartDB
	tx2, err := restart.Create(req, in, "test_idempotency_key")
	if err != nil || tx2 != tx {
		t.Fatalf("idempotent replay mismatch: %v", err)
	}
	changed := in
	changed.ClientState = "changed"
	if _, err = restart.Create(req, changed, "test_idempotency_key"); !errors.Is(err, identity.ErrRequestMismatch) {
		t.Fatalf("expected conflict: %v", err)
	}
	launch, _ := url.Parse(tx.AuthorizationURL)
	auth, err := restart.Authorization(req, tx.ID, launch.Query().Get("launch_ticket"))
	if err != nil {
		t.Fatal(err)
	}
	upstream, _ := url.Parse(auth)
	state := upstream.Query().Get("state")
	type result struct {
		claim wecom.ClaimedLogin
		err   error
	}
	results := make(chan result, 8)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Add(1)
		go func() { defer wg.Done(); c, e := restart.Claim(ctx, "corp", state); results <- result{c, e} }()
	}
	wg.Wait()
	close(results)
	var claim wecom.ClaimedLogin
	wins := 0
	for x := range results {
		if x.err == nil {
			wins++
			claim = x.claim
		} else if !errors.Is(x.err, identity.ErrState) {
			t.Fatal(x.err)
		}
	}
	if wins != 1 {
		t.Fatalf("claim winners: %d", wins)
	}
	key := identity.SubjectKey{Provider: "wecom", ProviderTenantID: "corp1", ProviderAppID: "123", ProviderSubjectID: "user1"}
	if _, err = restart.ResolveActiveEmployee(ctx, "tenant", key); !errors.Is(err, wecom.ErrRejected) {
		t.Fatalf("unknown member: %v", err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO identity_employee_binding VALUES ('test','wecom','corp1','123','user1','tenant','employee',true,statement_timestamp()+interval '1 minute','corp')`); err != nil {
		t.Fatal(err)
	}
	otherConnection := restart
	otherConnection.Connection = "other"
	if _, err := otherConnection.ResolveActiveEmployee(ctx, "tenant", key); !errors.Is(err, wecom.ErrRejected) {
		t.Fatalf("binding was used by a different connection: %v", err)
	}
	employee, err := restart.ResolveActiveEmployee(ctx, "tenant", key)
	if err != nil || employee != "employee" {
		t.Fatalf("binding lookup failed: %v", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE identity_employee_binding SET active=false`); err != nil {
		t.Fatal(err)
	}
	if _, err = restart.Complete(ctx, claim, key, employee); !errors.Is(err, wecom.ErrRejected) {
		t.Fatalf("revoked before completion: %v", err)
	}
	// Use a fresh login after restoring the test binding. A rejected callback
	// is never retried in the HTTP layer.
	if _, err = db.ExecContext(ctx, `UPDATE identity_employee_binding SET active=true`); err != nil {
		t.Fatal(err)
	}
	second, err := st.Create(req, in, "another_idempotency_key")
	if err != nil {
		t.Fatal(err)
	}
	launch, _ = url.Parse(second.AuthorizationURL)
	auth, err = restart.Authorization(req, second.ID, launch.Query().Get("launch_ticket"))
	if err != nil {
		t.Fatal(err)
	}
	upstream, _ = url.Parse(auth)
	claim, err = restart.Claim(ctx, "corp", upstream.Query().Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	completed, err := restart.Complete(ctx, claim, key, employee)
	if err != nil || completed.RedirectURI != in.RedirectURI || completed.ClientState != in.ClientState || len(completed.ExchangeCode) != 43 {
		t.Fatalf("completion failed: %v", err)
	}
	if _, err = restart.Complete(ctx, claim, key, employee); !errors.Is(err, wecom.ErrRejected) {
		t.Fatalf("completion replay: %v", err)
	}
	var matches, cleared bool
	if err = db.QueryRowContext(ctx, `SELECT exchange_digest=$2,claim_digest IS NULL FROM identity_login_transaction WHERE id=$1`, second.ID, digest(completed.ExchangeCode)).Scan(&matches, &cleared); err != nil || !matches || !cleared {
		t.Fatalf("secret retention mismatch: %v", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE identity_employee_binding SET verified_until=statement_timestamp()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if _, err = restart.ResolveActiveEmployee(ctx, "tenant", key); !errors.Is(err, wecom.ErrRejected) {
		t.Fatalf("stale employee binding: %v", err)
	}
	type creation struct {
		tx  identity.LoginTransaction
		err error
	}
	created := make(chan creation, 8)
	const keyConcurrent = "concurrent_idem_key"
	for i := range cap(created) {
		store := &st
		if i%2 == 0 {
			store = &restart
		}
		go func(store *Login) { tx, err := store.Create(req, in, keyConcurrent); created <- creation{tx, err} }(store)
	}
	first := <-created
	if first.err != nil {
		t.Fatal(first.err)
	}
	for range cap(created) - 1 {
		r := <-created
		if r.err != nil || r.tx != first.tx {
			t.Fatalf("concurrent initiation did not converge: %v", r.err)
		}
	}
	launch, _ = url.Parse(first.tx.AuthorizationURL)
	auth, err = st.Authorization(req, first.tx.ID, launch.Query().Get("launch_ticket"))
	if err != nil {
		t.Fatal(err)
	}
	upstream, _ = url.Parse(auth)
	if _, err = db.ExecContext(ctx, `UPDATE identity_login_transaction SET expires_at=statement_timestamp()-interval '1 second' WHERE id=$1`, first.tx.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = restart.Authorization(req, first.tx.ID, launch.Query().Get("launch_ticket")); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("expired launch ticket: %v", err)
	}
	if _, err = restart.Claim(ctx, "corp", upstream.Query().Get("state")); !errors.Is(err, identity.ErrState) {
		t.Fatalf("expired callback: %v", err)
	}
	if _, err = restart.Create(req, in, keyConcurrent); !errors.Is(err, identity.ErrState) {
		t.Fatalf("expired input recreated: %v", err)
	}
}
