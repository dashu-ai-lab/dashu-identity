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

type bindingStoreStub struct {
	created []CreateBindingInput
	deleted []DeleteBindingInput
	fail    error
}

func (s *bindingStoreStub) CreateBinding(_ context.Context, in CreateBindingInput) (BindingResult, error) {
	if s.fail != nil {
		return BindingResult{}, s.fail
	}
	s.created = append(s.created, in)
	return BindingResult{BindingID: "bnd_test", Status: "registered"}, nil
}
func (s *bindingStoreStub) DeleteBinding(_ context.Context, in DeleteBindingInput) (BindingResult, error) {
	if s.fail != nil {
		return BindingResult{}, s.fail
	}
	s.deleted = append(s.deleted, in)
	return BindingResult{BindingID: in.BindingID, Status: "unlinked"}, nil
}

func TestBindingManagementHandlers(t *testing.T) {
	store := &bindingStoreStub{}
	authorize := func(r *http.Request, scope BindingScope) (BindingAuthority, error) {
		if scope.Create != nil {
			if scope.Create.TenantID != "tenant-a" {
				return BindingAuthority{}, ErrNotFound
			}
			if scope.Create.EvidenceRef != "roster-1" || scope.Create.ProviderSubjectID != "sub-a" {
				return BindingAuthority{}, ErrPolicyForbidden
			}
		} else if scope.Delete == nil || scope.Delete.BindingID != "bnd_test" {
			return BindingAuthority{}, ErrNotFound
		}
		return testBindingAuthority, nil
	}
	handlers, err := NewBindingManagementHandlers(store, authorize)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Options{Operations: handlers, Internal: func(*http.Request, string) bool { return true }})
	call := func(method, path, body string, state *tls.ConnectionState) int {
		t.Helper()
		r := httptest.NewRequest(method, Internal+path, strings.NewReader(body))
		r.TLS = state
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "binding-key-00001")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	createBody := `{"tenant_id":"tenant-a","employee_id":"emp-1","environment_ref":"env-a","provider":"wecom","provider_tenant_id":"corp-a","provider_app_id":"app-a","provider_subject_id":"sub-a","evidence_ref":"roster-1","reason":"onboard"}`
	if got := call(http.MethodPost, "/bindings", createBody, accountTLS()); got != 200 {
		t.Fatalf("create = %d", got)
	}
	if len(store.created) != 1 || store.created[0].Actor != "admin-a" || store.created[0].EvidenceRef != "roster-1" {
		t.Fatalf("unexpected create input: %+v", store.created)
	}
	// missing evidence -> invalid parameter
	bad := strings.Replace(createBody, `"evidence_ref":"roster-1",`, "", 1)
	if got := call(http.MethodPost, "/bindings", bad, accountTLS()); got != 400 {
		t.Fatalf("missing evidence = %d", got)
	}
	// unlink
	if got := call(http.MethodDelete, "/bindings/bnd_test", `{"tenant_id":"tenant-a","reason":"offboard"}`, accountTLS()); got != 200 {
		t.Fatalf("unlink = %d", got)
	}
	if len(store.deleted) != 1 || store.deleted[0].BindingID != "bnd_test" {
		t.Fatalf("unexpected delete input: %+v", store.deleted)
	}
	for _, tc := range []struct{ before, after string }{{"roster-1", "roster-2"}, {"env-a", "env-b"}} {
		t.Run(tc.before, func(t *testing.T) {
			body := strings.Replace(createBody, tc.before, tc.after, 1)
			if got := call(http.MethodPost, "/bindings", body, accountTLS()); got != 403 || len(store.created) != 1 {
				t.Fatalf("未验证范围访问仓储: HTTP %d, writes=%d", got, len(store.created))
			}
		})
	}
	// 跨租户不披露绑定。
	if got := call(http.MethodPost, "/bindings", strings.Replace(createBody, "tenant-a", "tenant-b", 1), accountTLS()); got != 404 {
		t.Fatalf("wrong tenant = %d", got)
	}
}

var testBindingAuthority = BindingAuthority{Environment: "env-a", Connection: "conn-a", Actor: "admin-a"}

func TestBindingManagementFailsClosed(t *testing.T) {
	auth := func(*http.Request, BindingScope) (BindingAuthority, error) { return testBindingAuthority, nil }
	if _, err := NewBindingManagementHandlers(nil, auth); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
	if _, err := NewBindingManagementHandlers(&bindingStoreStub{}, nil); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
}
