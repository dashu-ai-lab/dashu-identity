package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type wiringPolicyStore struct {
	policy AuthPolicy
}

func (s wiringPolicyStore) GetAuthPolicy(context.Context, string) (AuthPolicy, error) {
	return s.policy, nil
}

func (s wiringPolicyStore) PutAuthPolicy(context.Context, string, string, string, AuthPolicyChange) (AuthPolicy, error) {
	return s.policy, nil
}

func policyTlsState(raw []byte) *tls.ConnectionState {
	peer := &x509.Certificate{Raw: raw, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}
	return &tls.ConnectionState{
		HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}},
	}
}

func TestAuthPolicyWiringFailsClosed(t *testing.T) {
	authorize := func(*http.Request, string, string) (string, error) { return "admin-a", nil }
	sum := sha256.Sum256([]byte("management-cert"))
	pin := hex.EncodeToString(sum[:])
	cases := []struct {
		name    string
		store   AuthPolicyBackend
		auth    AuthPolicyAuthorizer
		pins    []string
	}{
		{"no-store", nil, authorize, []string{pin}},
		{"no-authorizer", wiringPolicyStore{}, nil, []string{pin}},
		{"no-pins", wiringPolicyStore{}, authorize, nil},
		{"bad-pin", wiringPolicyStore{}, authorize, []string{"not-hex"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if w, err := NewAuthPolicyWiring(tc.store, tc.auth, tc.pins); err == nil || w != nil {
				t.Fatalf("expected fail-closed, got wiring=%v err=%v", w, err)
			}
		})
	}
}

func TestAuthPolicyWiringPinsAndOperationScope(t *testing.T) {
	rawGood, rawBad := []byte("management-cert"), []byte("other-cert")
	good := sha256.Sum256(rawGood)
	authorize := func(r *http.Request, tenant, operation string) (string, error) {
		if r.Header.Get("X-Actor-ID") != "" {
			t.Fatal("body/header self-asserted actor must not be trusted")
		}
		return "admin-a", nil
	}
	w, err := NewAuthPolicyWiring(wiringPolicyStore{}, authorize, []string{hex.EncodeToString(good[:])})
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{Internal: func(_ *http.Request, op string) bool { return op == "otherOperation" }}
	if err := w.Install(opts); err != nil {
		t.Fatal(err)
	}
	if opts.Operations[GetAuthPolicyOperation] == nil || opts.Operations[PutAuthPolicyOperation] == nil {
		t.Fatal("policy handlers not installed")
	}
	if !opts.Internal(httptest.NewRequest(http.MethodGet, "/", nil), "otherOperation") {
		t.Fatal("existing internal authorizer was not preserved")
	}
	for _, tc := range []struct {
		name string
		op   string
		tls  *tls.ConnectionState
		want bool
	}{
		{"pinned-get", GetAuthPolicyOperation, policyTlsState(rawGood), true},
		{"pinned-put", PutAuthPolicyOperation, policyTlsState(rawGood), true},
		{"wrong-cert", GetAuthPolicyOperation, policyTlsState(rawBad), false},
		{"no-tls", GetAuthPolicyOperation, nil, false},
		{"unrelated-operation-preserved", "otherOperation", policyTlsState(rawGood), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.TLS = tc.tls
			if got := opts.Internal(r, tc.op); got != tc.want {
				t.Fatalf("Internal=%v want %v", got, tc.want)
			}
		})
	}
}

func TestAuthPolicyWiringRejectsConflict(t *testing.T) {
	sum := sha256.Sum256([]byte("management-cert"))
	w, err := NewAuthPolicyWiring(wiringPolicyStore{}, func(*http.Request, string, string) (string, error) {
		return "admin-a", nil
	}, []string{hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{Operations: map[string]http.Handler{GetAuthPolicyOperation: http.NotFoundHandler()}}
	if err := w.Install(opts); err != ErrPolicyUnavailable {
		t.Fatalf("expected conflict, got %v", err)
	}
	if opts.Internal != nil {
		t.Fatal("Internal must not be modified when Install fails")
	}
}

func TestAuthPolicyWiringHandlerUsesAuthorizer(t *testing.T) {
	raw := []byte("management-cert")
	sum := sha256.Sum256(raw)
	authorize := func(r *http.Request, tenant, operation string) (string, error) {
		if tenant != "tenant-a" {
			return "", ErrNotFound
		}
		if operation == PutAuthPolicyOperation {
			return "", ErrPolicyForbidden
		}
		return "admin-a", nil
	}
	w, err := NewAuthPolicyWiring(wiringPolicyStore{}, authorize, []string{hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{}
	if err := w.Install(opts); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(*opts)
	call := func(method, tenant string) int {
		r := httptest.NewRequest(method, Internal+"/auth-policies/"+tenant, strings.NewReader("{}"))
		r.TLS = policyTlsState(raw)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := call(http.MethodGet, "tenant-a"); got != 200 {
		t.Fatalf("GET tenant-a = %d, want 200", got)
	}
	if got := call(http.MethodGet, "tenant-b"); got != 404 {
		t.Fatalf("GET tenant-b = %d, want 404", got)
	}
	if got := call(http.MethodPut, "tenant-a"); got != 403 {
		t.Fatalf("PUT tenant-a = %d, want 403", got)
	}
}
