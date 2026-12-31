package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type accountStoreStub struct {
	created []CreateAccountInput
	updated []UpdateAccountInput
	reset   []ResetPasswordInput
	unlock  []AccountActionInput
	disable []AccountActionInput
	fail    error
}

func (s *accountStoreStub) CreateAccount(_ context.Context, in CreateAccountInput) (AccountResult, error) {
	if s.fail != nil {
		return AccountResult{}, s.fail
	}
	s.created = append(s.created, in)
	return AccountResult{AccountID: in.AccountID, Generation: 1, Status: "active"}, nil
}
func (s *accountStoreStub) UpdateAccount(_ context.Context, in UpdateAccountInput) (AccountResult, error) {
	if s.fail != nil {
		return AccountResult{}, s.fail
	}
	s.updated = append(s.updated, in)
	return AccountResult{AccountID: in.AccountID, Generation: 1, Revision: in.ExpectedRevision + 1, Status: "active"}, nil
}
func (s *accountStoreStub) ResetPassword(_ context.Context, in ResetPasswordInput) (AccountResult, error) {
	if s.fail != nil {
		return AccountResult{}, s.fail
	}
	s.reset = append(s.reset, in)
	return AccountResult{AccountID: in.AccountID, Generation: in.Generation + 1, Status: "active"}, nil
}
func (s *accountStoreStub) UnlockAccount(_ context.Context, in AccountActionInput) (AccountResult, error) {
	if s.fail != nil {
		return AccountResult{}, s.fail
	}
	s.unlock = append(s.unlock, in)
	return AccountResult{AccountID: in.AccountID, Generation: in.Generation + 1, Status: "active"}, nil
}
func (s *accountStoreStub) DisableAccount(_ context.Context, in AccountActionInput) (AccountResult, error) {
	if s.fail != nil {
		return AccountResult{}, s.fail
	}
	s.disable = append(s.disable, in)
	return AccountResult{AccountID: in.AccountID, Generation: in.Generation + 1, Status: "disabled"}, nil
}

func accountTLS() *tls.ConnectionState {
	peer := &x509.Certificate{Raw: []byte{1}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}
	return &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
}

func TestAccountManagementHandlers(t *testing.T) {
	store := &accountStoreStub{}
	authorize := func(r *http.Request, tenant, op string) (string, error) {
		if tenant != "tenant-a" {
			return "", ErrNotFound
		}
		if r.Header.Get("X-Deny") == "1" {
			return "", ErrPolicyForbidden
		}
		return "admin-a", nil
	}
	handlers, err := NewAccountManagementHandlers(store, authorize)
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{Operations: handlers, Internal: func(*http.Request, string) bool { return true }}
	h := NewHandler(*opts)
	call := func(op, method, path, body string, state *tls.ConnectionState) (int, map[string]any) {
		t.Helper()
		r := httptest.NewRequest(method, Internal+path, strings.NewReader(body))
		r.TLS = state
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "account-key-00001")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var parsed map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &parsed)
		return w.Code, parsed
	}
	const pwd = "a-very-long-password-123"
	// create
	if code, _ := call(CreateInternalAccountOp, http.MethodPost, "/accounts",
		`{"tenant_id":"tenant-a","employee_id":"emp-1","account_id":"acc-1","login":"alice","reason":"onboard","password":"`+pwd+`"}`, accountTLS()); code != 200 {
		t.Fatalf("create = %d", code)
	}
	if len(store.created) != 1 || store.created[0].Actor != "admin-a" || string(store.created[0].Password) != pwd {
		t.Fatalf("unexpected create input: %+v", store.created)
	}
	// actor must be resolved, not self-asserted
	if code, _ := call(CreateInternalAccountOp, http.MethodPost, "/accounts",
		`{"tenant_id":"tenant-a","employee_id":"emp-1","account_id":"acc-2","login":"alice","reason":"onboard","password":"`+pwd+`"}`, nil); code != 403 {
		t.Fatalf("create without TLS = %d, want 403", code)
	}
	// hidden tenant
	if code, _ := call(CreateInternalAccountOp, http.MethodPost, "/accounts",
		`{"tenant_id":"tenant-b","employee_id":"emp-1","account_id":"acc-3","login":"alice","reason":"onboard","password":"`+pwd+`"}`, accountTLS()); code != 404 {
		t.Fatalf("create tenant-b = %d, want 404", code)
	}
	// update
	if code, _ := call(UpdateInternalAccountOp, http.MethodPatch, "/accounts/acc-1",
		`{"tenant_id":"tenant-a","expected_revision":1,"reason":"rename","login":"alice2"}`, accountTLS()); code != 200 {
		t.Fatalf("update = %d", code)
	}
	// reset
	if code, _ := call(ResetInternalPasswordOp, http.MethodPost, "/accounts/acc-1/password-resets",
		`{"tenant_id":"tenant-a","generation":2,"reason":"reset","password":"`+pwd+`"}`, accountTLS()); code != 200 {
		t.Fatalf("reset = %d", code)
	}
	// unlock
	if code, _ := call(UnlockInternalAccountOp, http.MethodPost, "/accounts/acc-1/unlock",
		`{"tenant_id":"tenant-a","generation":3,"reason":"unlock"}`, accountTLS()); code != 200 {
		t.Fatalf("unlock = %d", code)
	}
	// disable
	if code, _ := call(DisableInternalAccountOp, http.MethodPost, "/accounts/acc-1/disable",
		`{"tenant_id":"tenant-a","generation":4,"reason":"offboard"}`, accountTLS()); code != 200 {
		t.Fatalf("disable = %d", code)
	}
	if len(store.reset) != 1 || len(store.unlock) != 1 || len(store.disable) != 1 {
		t.Fatalf("mutations not recorded: %+v", store)
	}
	// invalid reason
	if code, _ := call(DisableInternalAccountOp, http.MethodPost, "/accounts/acc-1/disable",
		`{"tenant_id":"tenant-a","generation":4,"reason":"  "}`, accountTLS()); code != 400 {
		t.Fatalf("blank reason = %d, want 400", code)
	}
	// backend state conflict
	store.fail = ErrState
	if code, _ := call(DisableInternalAccountOp, http.MethodPost, "/accounts/acc-1/disable",
		`{"tenant_id":"tenant-a","generation":4,"reason":"offboard"}`, accountTLS()); code != 409 {
		t.Fatalf("state conflict = %d, want 409", code)
	}
}

func TestAccountManagementFailsClosed(t *testing.T) {
	if _, err := NewAccountManagementHandlers(nil, func(*http.Request, string, string) (string, error) {
		return "admin", nil
	}); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
	if _, err := NewAccountManagementHandlers(&accountStoreStub{}, nil); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
}
