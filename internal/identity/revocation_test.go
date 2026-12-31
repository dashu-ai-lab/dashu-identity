package identity

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var testRevocationPrincipal = RevocationPrincipal{Environment: "test", Caller: "test-service", Actor: "admin-a"}

type revocationStoreStub struct {
	submitted []RevocationInput
	fail      error
}

func (s *revocationStoreStub) SubmitRevocation(_ context.Context, in RevocationInput) (RevocationResult, error) {
	if s.fail != nil {
		return RevocationResult{}, s.fail
	}
	s.submitted = append(s.submitted, in)
	return RevocationResult{RevocationID: "rv_test", TargetKind: in.TargetKind, TargetID: in.TargetID, RevokedAt: "2026-12-22T00:00:00Z"}, nil
}

func TestRevocationHandler(t *testing.T) {
	store := &revocationStoreStub{}
	authorize := func(r *http.Request, scope RevocationScope) (RevocationPrincipal, error) {
		if scope.TenantID != "tenant-a" {
			return RevocationPrincipal{}, ErrNotFound
		}
		return testRevocationPrincipal, nil
	}
	h, err := NewRevocationHandler(store, authorize)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Options{Operations: map[string]http.Handler{SubmitIdentityRevocationOp: h}, Internal: func(*http.Request, string) bool { return true }})
	call := func(body string, state *tlsStateCompat) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, Internal+"/revocations", strings.NewReader(body))
		r.TLS = state.value
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "revoke-key-00001")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	good := `{"target_kind":"employee","target_id":"emp-1","tenant_id":"tenant-a","reason":"employee_disabled","evidence_ref":"evt-1"}`
	if got := call(good, &tlsStateCompat{accountTLS()}); got != 200 {
		t.Fatalf("valid revocation = %d", got)
	}
	if len(store.submitted) != 1 || store.submitted[0].Actor != "admin-a" || store.submitted[0].Reason != "employee_disabled" {
		t.Fatalf("unexpected input: %+v", store.submitted)
	}
	// invalid kind
	if got := call(strings.Replace(good, "employee", "bogus", 1), &tlsStateCompat{accountTLS()}); got != 400 {
		t.Fatalf("invalid kind = %d", got)
	}
	// invalid reason
	if got := call(strings.Replace(good, "employee_disabled", "bogus", 1), &tlsStateCompat{accountTLS()}); got != 400 {
		t.Fatalf("invalid reason = %d", got)
	}
	// wrong tenant
	if got := call(strings.Replace(good, "tenant-a", "tenant-b", 1), &tlsStateCompat{accountTLS()}); got != 404 {
		t.Fatalf("wrong tenant = %d", got)
	}
	// no TLS
	if got := call(good, &tlsStateCompat{}); got != 403 {
		t.Fatalf("no TLS = %d", got)
	}
	// backend dependency failure
	store.fail = ErrPolicyUnavailable
	if got := call(good, &tlsStateCompat{accountTLS()}); got != 503 {
		t.Fatalf("dependency failure = %d", got)
	}
}

func TestRevocationStoreConflictReturns409002(t *testing.T) {
	store := &revocationStoreStub{fail: ErrRequestMismatch}
	h, err := NewRevocationHandler(store, func(*http.Request, RevocationScope) (RevocationPrincipal, error) {
		return testRevocationPrincipal, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"target_kind":"employee","target_id":"emp-1",` +
		`"tenant_id":"tenant-a","reason":"employee_disabled","evidence_ref":"evt-1"}`
	r := coreRequest(http.MethodPost, Internal+"/revocations", body,
		"application/json", "revoke-key-00001", accountTLS())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":409002`) {
		t.Fatalf("同键异参回执 = %d %s", w.Code, w.Body.String())
	}
}

func TestRevocationReauthorizesBeforeStore(t *testing.T) {
	const body = `{"target_kind":"employee","target_id":"emp-1",` +
		`"tenant_id":"tenant-a","reason":"employee_disabled","evidence_ref":"evt-1"}`
	want := RevocationScope{
		TargetKind: "employee", TargetID: "emp-1", TenantID: "tenant-a",
		Reason: "employee_disabled", EvidenceRef: "evt-1",
	}
	for _, tt := range []struct {
		name   string
		denial error
		status int
	}{
		{"目标不可见", ErrNotFound, 404},
		{"证据不授权", ErrPolicyForbidden, 403},
		{"权威不可用", ErrPolicyUnavailable, 503},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := &revocationStoreStub{}
			calls := 0
			h, err := NewRevocationHandler(store, func(r *http.Request, scope RevocationScope) (RevocationPrincipal, error) {
				if scope != want || r.TLS == nil {
					t.Fatal("授权器没有收到完整目标和实际 TLS 上下文")
				}
				calls++
				if calls > 1 {
					return RevocationPrincipal{}, tt.denial
				}
				return testRevocationPrincipal, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, status := range []int{200, tt.status} {
				r := coreRequest(http.MethodPost, Internal+"/revocations", body,
					"application/json", "revoke-key-00001", accountTLS())
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != status {
					t.Fatalf("状态码 = %d，期望 %d", w.Code, status)
				}
			}
			if calls != 2 || len(store.submitted) != 1 {
				t.Fatal("同键重放未重新授权，或拒绝后仍访问了仓储")
			}
		})
	}
}

type tlsStateCompat struct{ value *tls.ConnectionState }

func TestRevocationFailsClosed(t *testing.T) {
	auth := func(*http.Request, RevocationScope) (RevocationPrincipal, error) { return testRevocationPrincipal, nil }
	if _, err := NewRevocationHandler(nil, auth); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
	if _, err := NewRevocationHandler(&revocationStoreStub{}, nil); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
}
