package pgstore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func TestPostgresAuthPolicyManagement(t *testing.T) {
	ctx, db, _ := openTestPostgres(t, "001_login.sql", "002_session_exchange.sql", "003_device_bound_exchange.sql", "004_minimal_scope.sql", "008_internal_accounts.sql")
	if _, err := db.ExecContext(ctx, `CREATE TABLE public.transition_probe (revision bigint PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	store, err := NewAuthPolicies(db, func(ctx context.Context, tx *sql.Tx, previous, next identity.AuthPolicy) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.transition_probe VALUES($1)`, next.Revision); err != nil {
			return err
		}
		if previous.Revision == 1 && len(next.Methods) == 1 {
			return identity.ErrPolicyUnavailable
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var writesRevoked, authorityUnavailable atomic.Bool
	handlers, err := identity.NewAuthPolicyHandlers(store, func(r *http.Request, tenant, operation string) (string, error) {
		if authorityUnavailable.Load() {
			return "", identity.ErrPolicyUnavailable
		}
		if tenant != "tenant-a" {
			return "", identity.ErrNotFound
		}
		if writesRevoked.Load() && operation == identity.PutAuthPolicyOperation {
			return "", identity.ErrPolicyForbidden
		}
		return "admin-a", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h := identity.NewHandler(identity.Options{Operations: handlers, Internal: func(*http.Request, string) bool { return true }})
	peer := &x509.Certificate{Raw: []byte{1}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}
	tlsState := &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
	call := func(method, tenant, key, body string, state *tls.ConnectionState, expected ...int) int {
		t.Helper()
		r := httptest.NewRequest(method, identity.Internal+"/auth-policies/"+tenant, strings.NewReader(body)).WithContext(ctx)
		r.TLS = state
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("X-Actor-ID", "untrusted-actor")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		wantCode, check := map[int]int{200: 0, 403: 403001, 404: 404001, 409: 409001, 503: 503002}[w.Code]
		if len(expected) > 0 {
			wantCode, check = expected[0], true
		}
		if check {
			var payload struct {
				Code *int                `json:"code"`
				Data identity.AuthPolicy `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil || payload.Code == nil ||
				*payload.Code != wantCode {
				t.Errorf("HTTP %d: expected code %d", w.Code, wantCode)
			}
			if len(expected) > 1 && payload.Data.Revision != int64(expected[1]) {
				t.Errorf("revision = %d, want %d", payload.Data.Revision, expected[1])
			}
		}
		return w.Code
	}
	const create = `{"expected_revision":0,"methods":[{"method":"wecom","connection_id":"conn-a"},{"method":"localaccount"}],"allow_multi_source":true,"directory_source":"internal","enrollment_mode":"admin","reason":"Initial setup"}`
	const key = "create-policy-0001"
	if got := call("PUT", "tenant-a", key, create, nil); got != 403 {
		t.Fatal(got)
	}
	if got := call("PUT", "tenant-b", key, create, tlsState); got != 404 {
		t.Fatal(got)
	}
	if got := call("GET", "tenant-a", "", "", tlsState); got != 404 {
		t.Fatal(got)
	}
	if got := call("PUT", "tenant-a", key, strings.Replace(create, `"method":"localaccount"`, `"method":"localaccount","method":"localaccount"`, 1), tlsState); got != 400 {
		t.Fatal(got)
	}
	const localOnly = `{"expected_revision":0,"methods":[{"method":"localaccount"}],"allow_multi_source":false,"directory_source":"internal","enrollment_mode":"admin","reason":"Initial setup"}`
	for name, body := range map[string]string{
		"boolean null":     strings.Replace(localOnly, `"allow_multi_source":false`, `"allow_multi_source":null`, 1),
		"local link null":  strings.Replace(localOnly, `"localaccount"}`, `"localaccount","connection_id":null}`, 1),
		"local link given": strings.Replace(localOnly, `"localaccount"}`, `"localaccount","connection_id":"conn-a"}`, 1),
		"external null":    strings.Replace(create, `"connection_id":"conn-a"`, `"connection_id":null`, 1),
		"external empty":   strings.Replace(create, `"connection_id":"conn-a"`, `"connection_id":""`, 1),
		"external missing": strings.Replace(create, `,"connection_id":"conn-a"`, "", 1),
	} {
		if got := call("PUT", "tenant-a", key, body, tlsState); got != 400 {
			t.Fatalf("%s: HTTP %d", name, got)
		}
	}
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- call("PUT", "tenant-a", key, create, tlsState) }()
	}
	for range 2 {
		if got := <-results; got != 200 {
			t.Fatal(got)
		}
	}
	writesRevoked.Store(true)
	if got := call("GET", "tenant-a", "", "", tlsState); got != 200 {
		t.Fatalf("read-only administrator GET = %d", got)
	}
	if got := call("PUT", "tenant-a", key, create, tlsState); got != 403 {
		t.Fatalf("idempotent replay after write grant revoked = %d", got)
	}
	if got := call("PUT", "tenant-a", "denied-fresh-write-0001", strings.Replace(create, `"expected_revision":0`, `"expected_revision":1`, 1), tlsState); got != 403 {
		t.Fatalf("fresh write after write grant revoked = %d", got)
	}
	writesRevoked.Store(false)
	authorityUnavailable.Store(true)
	if got := call("GET", "tenant-a", "", "", tlsState); got != 503 {
		t.Fatalf("GET with authorization authority unavailable = %d", got)
	}
	if got := call("PUT", "tenant-a", "unavailable-write-0001", strings.Replace(create, `"expected_revision":0`, `"expected_revision":1`, 1), tlsState); got != 503 {
		t.Fatalf("PUT with authorization authority unavailable = %d", got)
	}
	authorityUnavailable.Store(false)
	if got := call("PUT", "tenant-a", key, strings.Replace(create, "Initial setup", "Different reason", 1), tlsState, 409002); got != 409 {
		t.Fatal(got)
	}
	if got := call("PUT", "tenant-a", "stale-policy-0001", create, tlsState); got != 409 {
		t.Fatal(got)
	}
	const remove = `{"expected_revision":1,"methods":[{"method":"localaccount"}],"allow_multi_source":false,"directory_source":"internal","enrollment_mode":"admin","reason":"Retire provider"}`
	if got := call("PUT", "tenant-a", "remove-policy-0001", remove, tlsState); got != 503 {
		t.Fatal(got)
	}
	p, err := store.GetAuthPolicy(ctx, "tenant-a")
	if err != nil || p.Revision != 1 || len(p.Methods) != 2 || p.Methods[0].Method != "localaccount" || p.Methods[1].ConnectionID != "conn-a" {
		t.Fatalf("rollback: %+v %v", p, err)
	}
	update := strings.Replace(strings.Replace(create, `revision":0`, `revision":1`, 1), `"admin"`, `"invite"`, 1)
	if got := call("PUT", "tenant-a", "update-policy-0001", update, tlsState); got != 200 {
		t.Fatal(got)
	}
	if got := call("PUT", "tenant-a", key, create, tlsState, 0, 1); got != 200 {
		t.Fatal(got)
	}
	if got := call("GET", "tenant-a", "", "", tlsState, 0, 2); got != 200 {
		t.Fatal(got)
	}
	if got := call("GET", "tenant-a", "", "", tlsState); got != 200 {
		t.Fatal(got)
	}
	var audited, transitioned int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM identity_auth.identity_auth_policy_audit WHERE actor_ref='admin-a'), (SELECT count(*) FROM public.transition_probe)`).Scan(&audited, &transitioned); err != nil || audited != 2 || transitioned != 2 {
		t.Fatalf("audit=%d transition=%d err=%v", audited, transitioned, err)
	}
}
