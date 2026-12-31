package pgstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func TestPostgresTaskLoginOrigin(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "008_internal_accounts.sql",
		"candidate/008_runtime_facts.sql", "candidate/011_task_login_origin.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	store := RuntimeFacts{DB: db}
	set := originPolicyWriter(t, ctx, db)
	old := identity.AuthMethod{Method: "wecom", ConnectionID: "old-corp"}
	keep := identity.AuthMethod{Method: "feishu", ConnectionID: "keep-corp"}
	mustOrigin(t, set("tenant", 0, old, keep))
	mustOrigin(t, set("other", 0, old))
	a, aID := newOriginSession(t, ctx, db, "tenant", old.ConnectionID, "corp1")
	secondSession := exchangeOriginSession(t, ctx, a)
	c, cID := newOriginSession(t, ctx, db, "other", old.ConnectionID, "corp3")
	expires := time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute)
	first := originDelegation("tenant", "delegation-a", expires)
	if err := store.RecordDelegation(ctx, first); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("accepted missing provenance: %v", err)
	}
	if err := a.RecordTaskLoginOrigin(ctx, "task", "wrong", aID); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("accepted mismatched submitter: %v", err)
	}
	mustOrigin(t, a.RecordTaskLoginOrigin(ctx, "task", "employee", aID))
	mustOrigin(t, a.RecordTaskLoginOrigin(ctx, "task", "employee", aID))
	if err := a.RecordTaskLoginOrigin(ctx, "task", "employee", secondSession); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("accepted session replacement: %v", err)
	}
	// The second provider backend is not implemented. Seed its trusted origin
	// to verify the actual SQL revoker does not sweep the employee's other task.
	_, err := db.ExecContext(ctx, `INSERT INTO identity_auth.runtime_task_login_origin
		(tenant_id,environment_ref,task_id,employee_id,session_id,method,connection_id)
		VALUES ('tenant','test','kept-task','employee','fixture-session','feishu','keep-corp')`)
	mustOrigin(t, err)
	mustOrigin(t, c.RecordTaskLoginOrigin(ctx, "task", "employee", cID))
	kept := originDelegation("tenant", "delegation-b", expires)
	kept.Context = []byte(`{"kind":"TASK","task_id":"kept-task","attempt_id":"a","claim_id":"c","epoch":1}`)
	other := originDelegation("other", "delegation-a", expires)
	for _, f := range []RuntimeDelegationFact{first, kept, other} {
		mustOrigin(t, store.RecordDelegation(ctx, f))
		_, err := store.RecordWorkerCredential(ctx, f, "credential-"+f.Ref, nil, expires, "key-"+f.Ref+"-0001")
		mustOrigin(t, err)
	}
	assertOriginWithdrawalWaits(t, ctx, store, first, keep)
	mustOrigin(t, set("tenant", 1, keep))
	for _, tc := range []struct {
		name string
		fact RuntimeDelegationFact
		want bool
	}{{"withdrawn", first, false}, {"same employee other connection", kept, true}, {"other tenant", other, true}} {
		t.Run(tc.name, func(t *testing.T) {
			active, err := store.ActiveCredential(ctx, tc.fact.RuntimeBinding, "credential-"+tc.fact.Ref)
			if err != nil || active != tc.want {
				t.Fatalf("active=%v want=%v err=%v", active, tc.want, err)
			}
		})
	}
	assertOriginCannotResume(t, ctx, store, first)
	mustOrigin(t, set("tenant", 2, old, keep))
	assertOriginCannotResume(t, ctx, store, first)

	legacy := originDelegation("legacy", "unclassified", expires)
	mustOrigin(t, store.RecordDelegation(ctx, legacy))
	if err := set("legacy", 0, old); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("unclassified delegation allowed policy adoption: %v", err)
	}
}

func TestPostgresTaskOriginHTTP(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "008_internal_accounts.sql",
		"candidate/008_runtime_facts.sql", "candidate/011_task_login_origin.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	set := originPolicyWriter(t, ctx, db)
	method := identity.AuthMethod{Method: "wecom", ConnectionID: "corp"}
	mustOrigin(t, set("tenant", 0, method))
	login, store := managedPolicyFixture(t, ctx, db, "tenant", "corp", "corp1")
	proof := identity.SessionProof{KeyThumbprint: base64.RawURLEncoding.EncodeToString(digest("origin-test-device")),
		ProofID: identity.NewLoginSecret(), ReplayUntil: time.Now().Add(time.Minute)}
	session, err := store.Exchange(ctx, readyExchange(t, ctx, login, proof))
	mustOrigin(t, err)
	service, err := identity.NewTaskBFF(store, digest("origin-test-task-bff"))
	mustOrigin(t, err)
	request := taskOriginHTTPRequests(t, service, session.AccessToken)
	request(false, "wrong-peer", "tenant", 403)
	request(true, "wrong-tenant", "other", 403)
	request(true, "accepted-task", "tenant", 200)
	request(true, "accepted-task", "tenant", 200)
	mustOrigin(t, set("tenant", 1, identity.AuthMethod{Method: "wecom", ConnectionID: "different"}))
	request(true, "late-task", "tenant", 403)
	var n int
	mustOrigin(t, db.QueryRowContext(ctx, `SELECT count(*) FROM identity_auth.runtime_task_login_origin`).Scan(&n))
	if n != 1 {
		t.Fatalf("wrong origin count: %d", n)
	}
}

func TestPostgresPasswordTaskOriginHTTP(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/008_runtime_facts.sql",
		"candidate/011_task_login_origin.sql", "candidate/021_password_task_login_origin.sql")
	session, err := store.AuthenticatePassword(ctx, passwordInput("alice", fixturePlatformPassword))
	mustOrigin(t, err)
	service, err := identity.NewTaskBFF(store, digest("password-origin-fixture"))
	mustOrigin(t, err)
	request := taskOriginHTTPRequests(t, service, session.AccessToken)
	request(false, "wrong-peer", "tenant", http.StatusForbidden)
	request(true, "wrong-tenant", "other", http.StatusForbidden)
	request(true, "accepted-task", "tenant", http.StatusOK)
	request(true, "accepted-task", "tenant", http.StatusOK)

	// Storage and the test-only admission endpoint are not execution authority.
	tx, err := db.BeginTx(ctx, nil)
	mustOrigin(t, err)
	defer tx.Rollback()
	fact := originDelegation("tenant", "password-origin", time.Now().Add(time.Minute))
	fact.Context = []byte(`{"kind":"TASK","task_id":"accepted-task","attempt_id":"a","claim_id":"c","epoch":1}`)
	err = checkDelegationLoginOrigin(ctx, tx, fact)
	if !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("password origin must not yet authorize Worker delegation: %v", err)
	}
	mustOrigin(t, tx.Rollback())

	_, err = db.ExecContext(ctx, `UPDATE identity_auth.identity_auth_policy SET password_enabled=false WHERE tenant_id='tenant'`)
	mustOrigin(t, err)
	request(true, "late-task", "tenant", http.StatusForbidden)
	var n int
	mustOrigin(t, db.QueryRowContext(ctx, `SELECT count(*) FROM identity_auth.runtime_task_login_origin
		WHERE method='localaccount' AND connection_id IS NULL AND session_id=$1`, session.SessionID).Scan(&n))
	if n != 1 {
		t.Fatalf("wrong password origin count: %d", n)
	}
}

func taskOriginHTTPRequests(t *testing.T, service *identity.TaskBFF, accessToken string) func(bool, string, string, int) {
	t.Helper()
	issueBody, err := json.Marshal(map[string]string{"audience": identity.TaskBFFAudience, "access_token": accessToken})
	mustOrigin(t, err)
	issue := httptest.NewRequest("POST", "/", bytes.NewReader(issueBody))
	issue.Header.Set("Content-Type", "application/json")
	receipt := httptest.NewRecorder()
	service.Handler(true).ServeHTTP(receipt, issue)
	var issued struct {
		Data struct {
			Token      string `json:"service_token"`
			Delegation string `json:"delegation"`
		} `json:"data"`
	}
	if receipt.Code != 200 || json.Unmarshal(receipt.Body.Bytes(), &issued) != nil || issued.Data.Token == "" {
		t.Fatalf("credential issuance status %d", receipt.Code)
	}
	path, gov, control := originHTTPFixture(t, service)
	return func(governance bool, task, tenant string, want int) {
		t.Helper()
		client := control
		if governance {
			client = gov
		}
		body, err := json.Marshal(map[string]string{"audience": identity.TaskBFFAudience, "service_token": issued.Data.Token,
			"delegation": issued.Data.Delegation, "task_id": task, "tenant_id": tenant,
			"environment_ref": "test", "employee_id": "employee"})
		mustOrigin(t, err)
		res, err := client.Post(path, "application/json", bytes.NewReader(body))
		mustOrigin(t, err)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("task origin status %d, want %d", res.StatusCode, want)
		}
	}
}

func originHTTPFixture(t *testing.T, service *identity.TaskBFF) (string, *http.Client, *http.Client) {
	t.Helper()
	pool := x509.NewCertPool()
	govDER, govKey, govPin := testPeerCertificate(t, 401, pool)
	otherDER, otherKey, _ := testPeerCertificate(t, 402, pool)
	origin, err := service.LoginOriginHandler(govPin)
	mustOrigin(t, err)
	// Both peers pass TLS, but only Governance's pin can use this operation.
	h := identity.NewHandler(identity.Options{
		Internal:   func(_ *http.Request, op string) bool { return op == identity.TaskLoginOriginOperation },
		Operations: map[string]http.Handler{identity.TaskLoginOriginOperation: origin},
	})
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client := func(der []byte, key *ecdsa.PrivateKey) *http.Client {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		}}}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	return srv.URL + identity.Internal + "/task-login-origins", client(govDER, govKey), client(otherDER, otherKey)
}

func assertOriginWithdrawalWaits(t *testing.T, ctx context.Context, store RuntimeFacts, first RuntimeDelegationFact,
	keep identity.AuthMethod,
) {
	t.Helper()
	tx, err := store.DB.BeginTx(ctx, nil)
	mustOrigin(t, err)
	defer tx.Rollback()
	// The same row is locked by credential issuance. Withdrawal must wait,
	// and on cancellation neither the task tombstone nor the policy may commit.
	mustOrigin(t, store.lockDelegation(ctx, tx, first.Tenant, first.Environment, first.Ref))
	bounded, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if err := originPolicyWriter(t, bounded, store.DB)(first.Tenant, 1, keep); err == nil || bounded.Err() == nil {
		t.Fatalf("withdrawal did not wait for credential lock: %v", err)
	}
	mustOrigin(t, tx.Rollback())
	mustOrigin(t, store.RecordDelegation(ctx, first))
}

func assertOriginCannotResume(t *testing.T, ctx context.Context, store RuntimeFacts, first RuntimeDelegationFact) {
	t.Helper()
	if err := store.RecordDelegation(ctx, first); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("old delegation replay: %v", err)
	}
	_, err := store.RecordWorkerCredential(ctx, first, "new-credential", nil,
		first.ExpiresAt, "key-"+first.Ref+"-0001")
	if !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("credential replay: %v", err)
	}
	retry := first
	retry.Ref = "retry-delegation"
	retry.Context = []byte(`{"kind":"TASK","task_id":"task","attempt_id":"a2","claim_id":"c2","epoch":2}`)
	if err := store.RecordDelegation(ctx, retry); !errors.Is(err, errRuntimeFactDenied) {
		t.Fatalf("new attempt bypassed tombstone: %v", err)
	}
}

func originPolicyWriter(t *testing.T, ctx context.Context, db *sql.DB) func(string, int64, ...identity.AuthMethod) error {
	t.Helper()
	// Deployment authority is an injected fixture; the real SQL revoker runs.
	transition, err := NewSourcePolicyTransition(
		func(context.Context, *sql.Tx, identity.AuthPolicy) error { return nil }, RevokeTaskLoginOrigins)
	mustOrigin(t, err)
	policies, err := NewAuthPolicies(db, transition)
	mustOrigin(t, err)
	return func(tenant string, revision int64, methods ...identity.AuthMethod) error {
		c := identity.AuthPolicyChange{ExpectedRevision: &revision, Reason: "test provenance",
			AuthPolicySettings: identity.AuthPolicySettings{Methods: methods, AllowMultiSource: len(methods) > 1,
				DirectorySource: "internal", EnrollmentMode: "admin"}}
		_, err := policies.PutAuthPolicy(ctx, tenant, "admin", identity.NewLoginSecret(), c)
		return err
	}
}

func newOriginSession(t *testing.T, ctx context.Context, db *sql.DB, tenant, connection, corp string) (
	*SessionExchange, string,
) {
	t.Helper()
	_, sessions := managedPolicyFixture(t, ctx, db, tenant, connection, corp)
	return sessions, exchangeOriginSession(t, ctx, sessions)
}

func exchangeOriginSession(t *testing.T, ctx context.Context, sessions *SessionExchange) string {
	t.Helper()
	proof := identity.SessionProof{KeyThumbprint: base64.RawURLEncoding.EncodeToString(digest("origin-test-device")),
		ProofID: identity.NewLoginSecret(), ReplayUntil: time.Now().Add(time.Minute)}
	v, err := sessions.Exchange(ctx, readyExchange(t, ctx, &sessions.scope, proof))
	mustOrigin(t, err)
	return v.SessionID
}

func originDelegation(tenant, ref string, expires time.Time) RuntimeDelegationFact {
	employee := "employee"
	return RuntimeDelegationFact{
		Ref: ref, Subject: "worker", ContextKind: "TASK", Employee: &employee, ExpiresAt: expires,
		RuntimeBinding: RuntimeBinding{Tenant: tenant, Environment: "test", Holder: "holder", Audience: "gateway",
			TargetKind: "MODEL_GATEWAY", PolicyRevision: "v1",
			Context: []byte(`{"kind":"TASK","task_id":"task","attempt_id":"a","claim_id":"c","epoch":1}`),
			Config: []byte(`{"id":"config","version_id":"v1","digest":"sha256:` +
				`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`),
			Target: []byte(`{"model_id":"model"}`)}}
}

func mustOrigin(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
