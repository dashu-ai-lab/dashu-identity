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

// These negative cases exercise the request-shape and error-mapping branches of
// the administrative and native-exchange handlers. They use stub backends and
// therefore prove protocol behavior only, not persistence or cross-service facts.

func coreTestHandler(ops map[string]http.Handler, internal func(*http.Request, string) bool) http.Handler {
	return NewHandler(Options{Operations: ops, Internal: internal})
}

func coreRequest(method, path, body, contentType, key string, state *tls.ConnectionState) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = state
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	return r
}

func TestAccountManagementNegativeBranches(t *testing.T) {
	var deny, badActor bool
	store := &accountStoreStub{}
	authorize := func(*http.Request, string, string) (string, error) {
		if deny {
			return "", ErrPolicyForbidden
		}
		if badActor {
			return "bad actor", nil
		}
		return "admin-a", nil
	}
	handlers, err := NewAccountManagementHandlers(store, authorize)
	if err != nil {
		t.Fatal(err)
	}
	h := coreTestHandler(handlers, func(*http.Request, string) bool { return true })
	const key = "account-key-00001"
	const jsonCT = "application/json"
	const createPath = Internal + "/accounts"
	const createBody = `{"tenant_id":"tenant-a","employee_id":"emp-1","account_id":"acc-1","login":"alice","reason":"onboard","password":"a-very-long-password-123"}`
	call := func(method, path, body, ct, k string) int {
		r := coreRequest(method, path, body, ct, k, accountTLS())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// missing / invalid idempotency key
	if got := call(http.MethodPost, createPath, createBody, jsonCT, ""); got != 400 {
		t.Fatalf("missing key = %d", got)
	}
	if got := call(http.MethodPost, createPath, createBody, jsonCT, "short"); got != 400 {
		t.Fatalf("invalid key = %d", got)
	}
	// wrong content type
	if got := call(http.MethodPost, createPath, createBody, "text/plain", key); got != 400 {
		t.Fatalf("wrong content type = %d", got)
	}
	// malformed JSON / unknown field / trailing data
	for _, body := range []string{"{", `{"unknown":1}`, createBody + createBody} {
		if got := call(http.MethodPost, createPath, body, jsonCT, key); got != 400 {
			t.Fatalf("malformed body %q = %d", body, got)
		}
	}
	// authorizer denied and malformed actor
	deny = true
	if got := call(http.MethodPost, createPath, createBody, jsonCT, key); got != 403 {
		t.Fatalf("denied = %d", got)
	}
	deny = false
	badActor = true
	if got := call(http.MethodPost, createPath, createBody, jsonCT, key); got != 503 {
		t.Fatalf("bad actor = %d", got)
	}
	badActor = false
	// invalid parameters for update / reset / action
	if got := call(http.MethodPatch, Internal+"/accounts/acc-1", `{"tenant_id":"tenant-a","reason":"r","login":" "}`, jsonCT, key); got != 400 {
		t.Fatalf("bad update login = %d", got)
	}
	if got := call(http.MethodPost, Internal+"/accounts/acc-1/password-resets", `{"tenant_id":"tenant-a","generation":0,"reason":"r","password":"short"}`, jsonCT, key); got != 400 {
		t.Fatalf("bad reset = %d", got)
	}
	if got := call(http.MethodPost, Internal+"/accounts/acc-1/unlock", `{"tenant_id":"tenant-a","generation":0,"reason":"r"}`, jsonCT, key); got != 400 {
		t.Fatalf("bad unlock = %d", got)
	}
	if got := call(http.MethodPost, Internal+"/accounts/acc-1/disable", `{`, jsonCT, key); got != 400 {
		t.Fatalf("bad disable body = %d", got)
	}
	// backend errors mapped to status
	for _, tc := range []struct {
		fail error
		want int
	}{{ErrNotFound, 404}, {ErrIdentityDenied, 403}, {ErrState, 409}, {ErrInvalidLogin, 400}, {errors.New("db down"), 503}} {
		store.fail = tc.fail
		if got := call(http.MethodPost, createPath, createBody, jsonCT, key); got != tc.want {
			t.Fatalf("backend %v = %d, want %d", tc.fail, got, tc.want)
		}
	}
	// direct error writer / decoder helpers
	if (accountHTTPError{400, 400001}).Error() == "" {
		t.Fatal("empty error string")
	}
	var out struct {
		A string `json:"a"`
	}
	r := coreRequest(http.MethodPost, createPath, `{"a":"x"}`, jsonCT, "", nil)
	if code := decodeAccountBody(r, &out); code != 0 || out.A != "x" {
		t.Fatalf("decode valid = %d %+v", code, out)
	}
}

func TestBindingManagementNegativeBranches(t *testing.T) {
	store := &bindingStoreStub{}
	authorize := func(*http.Request, BindingScope) (BindingAuthority, error) {
		return testBindingAuthority, nil
	}
	handlers, err := NewBindingManagementHandlers(store, authorize)
	if err != nil {
		t.Fatal(err)
	}
	h := coreTestHandler(handlers, func(*http.Request, string) bool { return true })
	const key = "binding-key-00001"
	const jsonCT = "application/json"
	const body = `{"tenant_id":"tenant-a","employee_id":"emp-1","environment_ref":"env-a","provider":"wecom","provider_tenant_id":"corp-a","provider_app_id":"app-a","provider_subject_id":"sub-a","evidence_ref":"roster-1","reason":"onboard"}`
	call := func(method, path, b, ct, k string, state *tls.ConnectionState) int {
		r := coreRequest(method, path, b, ct, k, state)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// guard: no TLS, missing key
	if got := call(http.MethodPost, Internal+"/bindings", body, jsonCT, key, nil); got != 403 {
		t.Fatalf("no TLS = %d", got)
	}
	if got := call(http.MethodPost, Internal+"/bindings", body, jsonCT, "", accountTLS()); got != 400 {
		t.Fatalf("missing key = %d", got)
	}
	// wrong method on both routes -> 405
	if got := call(http.MethodGet, Internal+"/bindings", body, jsonCT, key, accountTLS()); got != 405 {
		t.Fatalf("create wrong method = %d", got)
	}
	if got := call(http.MethodPost, Internal+"/bindings/b1", body, jsonCT, key, accountTLS()); got != 405 {
		t.Fatalf("delete wrong method = %d", got)
	}
	// malformed / unknown fields / invalid parameters
	for _, b := range []string{"{", `{"tenant_id":"tenant-a","unknown":1}`,
		strings.Replace(body, `"provider":"wecom"`, `"provider":"bogus"`, 1),
		strings.Replace(body, `"reason":"onboard"`, `"reason":"  "`, 1),
		strings.Replace(body, `"tenant_id":"tenant-a"`, `"tenant_id":"bad!"`, 1)} {
		if got := call(http.MethodPost, Internal+"/bindings", b, jsonCT, key, accountTLS()); got != 400 {
			t.Fatalf("invalid create %q = %d", b, got)
		}
	}
	// delete invalid body / params
	if got := call(http.MethodDelete, Internal+"/bindings/b1", `{`, jsonCT, key, accountTLS()); got != 400 {
		t.Fatalf("bad delete body = %d", got)
	}
	if got := call(http.MethodDelete, Internal+"/bindings/b1", `{"tenant_id":"tenant-a","reason":"  "}`, jsonCT, key, accountTLS()); got != 400 {
		t.Fatalf("bad delete reason = %d", got)
	}
	// authorizer errors on create and delete
	denyAuth := func(*http.Request, BindingScope) (BindingAuthority, error) {
		return BindingAuthority{}, ErrPolicyForbidden
	}
	denied, err := NewBindingManagementHandlers(store, denyAuth)
	if err != nil {
		t.Fatal(err)
	}
	dh := coreTestHandler(denied, func(*http.Request, string) bool { return true })
	for _, tc := range []struct{ method, path, b string }{
		{http.MethodPost, Internal + "/bindings", body},
		{http.MethodDelete, Internal + "/bindings/b1", `{"tenant_id":"tenant-a","reason":"offboard"}`},
	} {
		r := coreRequest(tc.method, tc.path, tc.b, jsonCT, key, accountTLS())
		w := httptest.NewRecorder()
		dh.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s denied = %d", tc.method, w.Code)
		}
	}
	// backend errors
	store.fail = ErrState
	if got := call(http.MethodPost, Internal+"/bindings", body, jsonCT, key, accountTLS()); got != 409 {
		t.Fatalf("create conflict = %d", got)
	}
	if got := call(http.MethodDelete, Internal+"/bindings/b1", `{"tenant_id":"tenant-a","reason":"offboard"}`, jsonCT, key, accountTLS()); got != 409 {
		t.Fatalf("delete conflict = %d", got)
	}
	for _, v := range []string{"wecom", "dingtalk", "feishu", "wechat", "other"} {
		_ = validProvider(v)
	}
}

func TestNativeGatewayNegativeBranches(t *testing.T) {
	const origin = "https://identity.example.invalid"
	const endpoint = origin + "/api/v1/identity/gateway-token-exchanges"
	const token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	backend := &nativeGatewayStub{}
	h, err := NewNativeGatewayExchangeHandler(backend, origin)
	if err != nil {
		t.Fatal(err)
	}
	handler := coreTestHandler(map[string]http.Handler{ExchangeNativeGatewayTokenOp: h}, nil)
	const key = "native-key-00001"
	const jsonCT = "application/json"
	const body = `{"delegation_ref":"dlg_01","audience":"gw-model-demo"}`
	call := func(method, b, ct, k, auth, proof string) int {
		r := coreRequest(method, "/api/v1/identity/gateway-token-exchanges", b, ct, k, nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if proof != "" {
			r.Header.Set("DPoP", proof)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	goodProof := boundProof(t, endpoint, token)
	// format, content type, headers
	if got := call(http.MethodGet, body, jsonCT, key, "Bearer "+token, goodProof); got != 405 {
		t.Fatalf("wrong method = %d", got)
	}
	if got := call(http.MethodPost, body, "text/plain", key, "Bearer "+token, goodProof); got != 400 {
		t.Fatalf("wrong content type = %d", got)
	}
	if got := call(http.MethodPost, body, jsonCT, "", "Bearer "+token, goodProof); got != 400 {
		t.Fatalf("missing key = %d", got)
	}
	if got := call(http.MethodPost, body, jsonCT, key, "", goodProof); got != 400 {
		t.Fatalf("missing auth = %d", got)
	}
	if got := call(http.MethodPost, body, jsonCT, key, "Bearer bad", goodProof); got != 401 {
		t.Fatalf("invalid token = %d", got)
	}
	if got := call(http.MethodPost, body, jsonCT, key, "Bearer "+token, ""); got != 400 {
		t.Fatalf("missing proof = %d", got)
	}
	// body params and malformed JSON
	for _, b := range []string{`{}`, `{"delegation_ref":"bad!","audience":"gw"}`, "{"} {
		if got := call(http.MethodPost, b, jsonCT, key, "Bearer "+token, goodProof); got != 400 {
			t.Fatalf("bad body %q = %d", b, got)
		}
	}
	// writeGatewayError mappings
	for _, tc := range []struct {
		fail error
		want int
	}{{ErrCredentialInvalid, 401}, {ErrCredentialExpired, 401}, {ErrPolicyForbidden, 403}, {ErrState, 409}, {errors.New("down"), 503}} {
		backend.fail = tc.fail
		if got := call(http.MethodPost, body, jsonCT, key, "Bearer "+token, boundProof(t, endpoint, token)); got != tc.want {
			t.Fatalf("backend %v = %d, want %d", tc.fail, got, tc.want)
		}
	}
	// invalid backend result -> 500
	backend.fail = nil
	badBackend := &gatewayBadResultStub{}
	badHandler, err := NewNativeGatewayExchangeHandler(badBackend, origin)
	if err != nil {
		t.Fatal(err)
	}
	bad := coreTestHandler(map[string]http.Handler{ExchangeNativeGatewayTokenOp: badHandler}, nil)
	r := coreRequest(http.MethodPost, "/api/v1/identity/gateway-token-exchanges", body, jsonCT, key, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("DPoP", boundProof(t, endpoint, token))
	w := httptest.NewRecorder()
	bad.ServeHTTP(w, r)
	if w.Code != 500 {
		t.Fatalf("invalid backend result = %d, want 500", w.Code)
	}
}

type gatewayBadResultStub struct{}

func (gatewayBadResultStub) ExchangeNativeGatewayToken(context.Context, NativeGatewayInput) (GatewayToken, error) {
	return GatewayToken{AccessToken: "", TokenType: "Bearer", Audience: "wrong"}, nil
}

func TestRevocationNegativeBranches(t *testing.T) {
	store := &revocationStoreStub{}
	authorize := func(*http.Request, RevocationScope) (RevocationPrincipal, error) { return testRevocationPrincipal, nil }
	h, err := NewRevocationHandler(store, authorize)
	if err != nil {
		t.Fatal(err)
	}
	handler := coreTestHandler(map[string]http.Handler{SubmitIdentityRevocationOp: h}, func(*http.Request, string) bool { return true })
	const key = "revoke-key-00001"
	const jsonCT = "application/json"
	const body = `{"target_kind":"employee","target_id":"emp-1","tenant_id":"tenant-a","reason":"employee_disabled","evidence_ref":"evt-1"}`
	call := func(method, b, ct, k string, state *tls.ConnectionState) int {
		r := coreRequest(method, Internal+"/revocations", b, ct, k, state)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if got := call(http.MethodGet, body, jsonCT, key, accountTLS()); got != 405 {
		t.Fatalf("wrong method = %d", got)
	}
	if got := call(http.MethodPost, body, jsonCT, key, nil); got != 403 {
		t.Fatalf("no TLS = %d", got)
	}
	if got := call(http.MethodPost, body, jsonCT, "", accountTLS()); got != 400 {
		t.Fatalf("missing key = %d", got)
	}
	if got := call(http.MethodPost, "{", jsonCT, key, accountTLS()); got != 400 {
		t.Fatalf("bad JSON = %d", got)
	}
	if got := call(http.MethodPost, `{"target_kind":"employee","target_id":"bad!","tenant_id":"tenant-a","reason":"employee_disabled","evidence_ref":"evt-1"}`, jsonCT, key, accountTLS()); got != 400 {
		t.Fatalf("bad target = %d", got)
	}
	denyAuth := func(*http.Request, RevocationScope) (RevocationPrincipal, error) {
		return RevocationPrincipal{}, ErrPolicyForbidden
	}
	dh, err := NewRevocationHandler(store, denyAuth)
	if err != nil {
		t.Fatal(err)
	}
	denied := coreTestHandler(map[string]http.Handler{SubmitIdentityRevocationOp: dh}, func(*http.Request, string) bool { return true })
	r := coreRequest(http.MethodPost, Internal+"/revocations", body, jsonCT, key, accountTLS())
	w := httptest.NewRecorder()
	denied.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("denied authorizer = %d", w.Code)
	}
	badActor, _ := NewRevocationHandler(store, func(*http.Request, RevocationScope) (RevocationPrincipal, error) {
		return RevocationPrincipal{Environment: "test", Caller: "test-service", Actor: "bad actor"}, nil
	})
	bh := coreTestHandler(map[string]http.Handler{SubmitIdentityRevocationOp: badActor}, func(*http.Request, string) bool { return true })
	r = coreRequest(http.MethodPost, Internal+"/revocations", body, jsonCT, key, accountTLS())
	w = httptest.NewRecorder()
	bh.ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatalf("bad actor = %d", w.Code)
	}
	store.fail = ErrNotFound
	if got := call(http.MethodPost, body, jsonCT, key, accountTLS()); got != 404 {
		t.Fatalf("not found = %d", got)
	}
	store.fail = ErrState
	if got := call(http.MethodPost, body, jsonCT, key, accountTLS()); got != 409 {
		t.Fatalf("conflict = %d", got)
	}
}
