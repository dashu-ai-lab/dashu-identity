package identity

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const validChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
const validVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func request(h http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestBindingSyncRequiresMatchingReceipt(t *testing.T) {
	const receipt = `{"code":0,"message":"success","data":{"source_revision":7,"active":false,"verified_until":"2026-12-20T13:00:00Z"}}`
	const path = Internal + "/connections/corp/employee-bindings/person:1"
	const payload = `{"employee_id":"employee","source_revision":7,"active":false,"verified_until":"2026-12-20T13:00:00Z"}`
	until := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	in := BindingSnapshot{SubjectID: "person:1", EmployeeID: "employee", Revision: 7, VerifiedUntil: until}
	for _, tc := range []struct {
		name, first string
		status      int
	}{
		{"response-truncated", receipt[:len(receipt)-5], 200},
		{"wrong-revision", strings.Replace(receipt, `"source_revision":7`, `"source_revision":8`, 1), 200},
		{"wrong-active", strings.Replace(receipt, `"active":false`, `"active":true`, 1), 200},
		{"wrong-deadline", strings.Replace(receipt, "13:00:00Z", "13:01:00Z", 1), 200},
		{"duplicate-key", strings.Replace(receipt, `"active":false`, `"active":null,"active":false`, 1), 200},
		{"bad-code", strings.Replace(receipt, `"code":0`, `"code":503002`, 1), 200},
		{"too-large", receipt + strings.Repeat(" ", 4096), 200},
		{"conflict", receipt, 409},
		{"redirect", receipt, 307},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := make(chan string, 4)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut || r.URL.Path != path {
					t.Error("unexpected request or followed redirect")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil || string(raw) != payload {
					t.Error("wrong directory snapshot bytes")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-ID", "sync-req")
				if len(calls) == 0 {
					w.Header().Set("Location", "/must-not-follow")
					calls <- string(raw)
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.first)
					return
				}
				calls <- string(raw)
				_, _ = io.WriteString(w, receipt)
			}))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			cert := srv.TLS.Certificates[0]
			if _, err := NewBindingSyncClient(srv.URL+"/wrong", "corp", roots, cert); err == nil {
				t.Fatal("accepted origin with a path")
			}
			client, err := NewBindingSyncClient(srv.URL, "corp", roots, cert)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			bad := in
			bad.SubjectID = ".."
			if _, err := client.SyncBinding(t.Context(), bad); !errors.Is(err, ErrInvalidLogin) || len(calls) != 0 {
				t.Fatal("invalid subject reached the network")
			}
			got, err := client.SyncBinding(t.Context(), in)
			var unknown *BindingSyncUnconfirmed
			if got != (BindingReceipt{}) || !errors.As(err, &unknown) || unknown.Status != tc.status || unknown.RequestID != "sync-req" || len(calls) != 1 {
				t.Fatalf("unexpected commit acknowledgement: %#v %v calls=%d", got, err, len(calls))
			}
			if tc.status != 200 {
				return
			}
			got, err = client.SyncBinding(t.Context(), in)
			if err != nil || got.SourceRevision != in.Revision || got.Active != in.Active || !got.VerifiedUntil.Equal(until) || len(calls) != 2 {
				t.Fatalf("same snapshot did not recover original confirmation: %#v %v", got, err)
			}
			if <-calls != <-calls {
				t.Fatal("retry changed snapshot bytes")
			}
		})
	}
}

type bindingReplayTestSource struct {
	items      []BindingReplayItem
	checkpoint int
	confirm    func(*bindingReplayTestSource) error
}

func (s *bindingReplayTestSource) NextBindingReplay(context.Context) (BindingReplayItem, bool, error) {
	if s.checkpoint >= len(s.items) {
		return BindingReplayItem{}, false, nil
	}
	return s.items[s.checkpoint], true, nil
}

func (s *bindingReplayTestSource) ConfirmBindingReplay(_ context.Context, ref string) error {
	if s.checkpoint >= len(s.items) || s.items[s.checkpoint].AckRef != ref {
		return ErrState
	}
	if s.confirm != nil {
		return s.confirm(s)
	}
	s.checkpoint++
	return nil
}

type bindingReplayTestSink func(context.Context, BindingSnapshot) (BindingReceipt, error)

func (f bindingReplayTestSink) SyncBinding(ctx context.Context, snapshot BindingSnapshot) (BindingReceipt, error) {
	return f(ctx, snapshot)
}

func TestReplayBindingBatchRecovery(t *testing.T) {
	lost := errors.New("simulated response loss")
	until := time.Date(2026, 12, 20, 13, 16, 0, 0, time.UTC)
	first := BindingSnapshot{SubjectID: "subject", EmployeeID: "worker", Revision: 8, Active: false, VerifiedUntil: until}
	second := first
	second.Revision++
	second.Active = true
	items := []BindingReplayItem{{AckRef: "a", Snapshot: first}, {AckRef: "b", Snapshot: second}}
	for _, tc := range []struct {
		name      string
		start     int
		firstErr  error
		firstSend bool
		advance   bool
		wrong     bool
		cancel    bool
	}{
		{name: "identity_committed_response_lost", start: 0, firstErr: lost, firstSend: true},
		{name: "source_confirmation_failed_before_commit", start: 0, firstErr: lost},
		{name: "source_confirmation_lost_after_commit", start: 1, firstErr: lost, advance: true},
		{name: "conflict_does_not_skip_head", start: 0, firstErr: ErrState, firstSend: true},
		{name: "mismatched_ack_does_not_checkpoint", start: 0, wrong: true},
		{name: "cancellation_after_send_does_not_checkpoint", start: 0, firstErr: context.Canceled, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &bindingReplayTestSource{items: items}
			if !tc.firstSend && !tc.wrong && !tc.cancel {
				source.confirm = func(s *bindingReplayTestSource) error {
					if tc.advance {
						s.checkpoint++
					}
					return lost
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sent []BindingSnapshot
			sink := bindingReplayTestSink(func(_ context.Context, s BindingSnapshot) (BindingReceipt, error) {
				sent = append(sent, s)
				if len(sent) == 1 {
					if tc.cancel {
						cancel()
					}
					if tc.firstSend {
						return BindingReceipt{}, tc.firstErr
					}
					if tc.wrong {
						s.Active = !s.Active
					}
				}
				return BindingReceipt{SourceRevision: s.Revision, Active: s.Active, VerifiedUntil: s.VerifiedUntil}, nil
			})
			got, err := ReplayBindingBatch(ctx, source, sink, 2)
			var unconfirmed *BindingSyncUnconfirmed
			if got != 0 || source.checkpoint != tc.start || len(sent) != 1 || (tc.wrong && !errors.As(err, &unconfirmed)) || (!tc.wrong && !errors.Is(err, tc.firstErr)) {
				t.Fatalf("unsafe checkpoint progress: count=%d checkpoint=%d sends=%d err=%v", got, source.checkpoint, len(sent), err)
			}
			source.confirm = nil
			if got, err = ReplayBindingBatch(t.Context(), source, sink, 1); got != 1 || err != nil || len(sent) != 2 || sent[1] != items[tc.start].Snapshot || source.checkpoint != tc.start+1 {
				t.Fatalf("did not resume at authoritative head: count=%d checkpoint=%d sends=%d err=%v", got, source.checkpoint, len(sent), err)
			}
		})
	}
}

func TestReplayBindingBatchRejectsBadProgress(t *testing.T) {
	s := BindingSnapshot{SubjectID: "subject", EmployeeID: "worker", Revision: 1, VerifiedUntil: time.Now().Truncate(time.Microsecond)}
	source := &bindingReplayTestSource{items: []BindingReplayItem{{AckRef: "repeated", Snapshot: s}, {AckRef: "repeated", Snapshot: s}}}
	calls := 0
	sink := bindingReplayTestSink(func(_ context.Context, s BindingSnapshot) (BindingReceipt, error) {
		calls++
		return BindingReceipt{SourceRevision: s.Revision, Active: s.Active, VerifiedUntil: s.VerifiedUntil}, nil
	})
	if n, err := ReplayBindingBatch(t.Context(), source, sink, 51); n != 0 || !errors.Is(err, ErrBindingReplayInvalid) || calls != 0 {
		t.Fatalf("invalid batch processed: n=%d calls=%d err=%v", n, calls, err)
	}
	if n, err := ReplayBindingBatch(t.Context(), source, sink, 2); n != 1 || !errors.Is(err, ErrBindingReplayInvalid) || calls != 1 {
		t.Fatalf("repeated token processed: n=%d calls=%d err=%v", n, calls, err)
	}
	if n, err := ReplayBindingBatch(t.Context(), &bindingReplayTestSource{}, sink, 2); n != 0 || err != nil || calls != 1 {
		t.Fatalf("empty feed sent a snapshot: n=%d calls=%d err=%v", n, calls, err)
	}
}

func TestConfiguredLoginProviderPresentation(t *testing.T) {
	h := NewHandler(Options{LoginProviders: []LoginProvider{{TenantID: "tenant_a", ConnectionID: "corp", Provider: "wecom", DisplayName: "企业微信"}}})
	for _, tc := range []struct {
		query  string
		status int
		want   string
	}{
		{"", 200, `"connection_id":"corp"`},
		{"?tenant_hint=tenant_a", 200, `"connection_id":"corp"`},
		{"?tenant_hint=tenant_b", 200, `"items":[]`},
		{"?tenant_hint=tenant_a&tenant_hint=tenant_b", 400, `"code":400003`},
	} {
		res := request(h, "GET", Public+"/login-providers"+tc.query, "", nil)
		if res.Code != tc.status || !strings.Contains(res.Body.String(), tc.want) || strings.Contains(res.Body.String(), "tenant_a") {
			t.Fatalf("query %q: status=%d, body=%s", tc.query, res.Code, res.Body.String())
		}
	}
}

func TestDefaultRouting(t *testing.T) {
	h := NewHandler(Options{})
	cases := []struct {
		method, path string
		status       int
		allow        string
		code         int
	}{
		{"GET", Public + "/login-providers", 200, "", 0},
		{"GET", Public + "/login-providers?tenant_hint=t&tenant_hint=x", 400, "", 400003},
		{"GET", Public + "/login-providers?tenant_hint=a%3Ab", 200, "", 0},
		{"POST", Public + "/login-providers", 405, "GET", -1},
		{"POST", Public + "/password-sessions", 503, "", 503002},
		{"GET", Internal + "/auth-policies/tenant_a", 503, "", 503002},
		{"POST", Internal + "/accounts", 503, "", 503002},
		{"HEAD", Public + "/sessions/s1", 405, "GET, DELETE", -1},
		{"GET", Public + "/sessions/s1/", 404, "", 404001},
		{"GET", Public + "/sessions/%2Es1", 404, "", 404001},
		{"GET", Public + "/sessions/..", 404, "", 404001},
		{"GET", Public + "/callbacks/company", 404, "", -1},
		{"POST", Public + "/provider-events/company", 404, "", -1},
		{"GET", Public + "/login-transactions/r1/authorization", 503, "", -1},
		{"POST", Public + "/session-exchanges", 503, "", 503002},
		{"POST", Internal + "/gateway-token-verifications", 503, "", 503002},
	}
	var prior string
	for _, c := range cases {
		w := request(h, c.method, c.path, "", map[string]string{"X-Request-ID": "untrusted", "X-Service-Identity": "gateway"})
		id := w.Header().Get("X-Request-ID")
		if w.Code != c.status || w.Header().Get("Allow") != c.allow || id == "" || id == "untrusted" || id == prior || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d %v", c.method, c.path, w.Code, w.Header())
		}
		prior = id
		if c.code == -1 {
			if w.Body.Len() != 0 {
				t.Fatal("expected no body")
			}
			continue
		}
		var result envelope
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Code != c.code || (c.code != 0 && result.Data != nil) {
			t.Fatal(w.Body.String())
		}
	}
}

func TestInternalAccessAndCallbackMethod(t *testing.T) {
	seen := false
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { seen = true; w.WriteHeader(204) })
	h := NewHandler(Options{Operations: map[string]http.Handler{
		GatewayVerificationOperation: ok, "completeProviderLoginPost": ok,
	}, Internal: func(*http.Request, string) bool { return true }, VendorAllowed: func(connection, operation string) bool {
		return connection == "demo" && operation == "completeProviderLoginPost"
	}})
	if w := request(h, "POST", Public+"/callbacks/unconfigured", "", nil); w.Code != 404 || seen {
		t.Fatal("callback unexpectedly enabled for an unconfigured connection")
	}
	if w := request(h, "POST", Internal+"/gateway-token-verifications", "", nil); w.Code != 503 || seen {
		t.Fatal("generic internal operation unexpectedly enabled gateway verification")
	}
	if w := request(h, "GET", Public+"/callbacks/demo", "", nil); w.Code != 405 || w.Header().Get("Allow") != "POST" || seen {
		t.Fatal("unregistered callback method")
	}
}

type fixture struct {
	creates       int
	url, redirect string
	err           error
}

func (f *fixture) Create(_ *http.Request, _ CreateInput, _ string) (LoginTransaction, error) {
	f.creates++
	return LoginTransaction{"lt1", f.url, time.Unix(2000000000, 0)}, f.err
}
func (f *fixture) Authorization(_ *http.Request, id, ticket string) (string, error) {
	if id != "lt1" || len(ticket) != 43 {
		return "", ErrNotFound
	}
	return f.redirect, f.err
}

func TestLoginInitiation(t *testing.T) {
	ticket := NewLoginSecret()
	authPath := Public + "/login-transactions/lt1/authorization?launch_ticket=" + ticket
	back := &fixture{url: "https://identity.example.invalid" + authPath, redirect: "https://provider.example.invalid/authorize"}
	ops, err := LoginOperations(back, "https://identity.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Options{Operations: ops})
	path := Public + "/login-transactions"
	headers := map[string]string{"Content-Type": "application/json", "Idempotency-Key": "login_test_key_0001"}
	input := `{"connection_id":"corp","code_challenge":"` + validChallenge + `","redirect_uri":"http://127.0.0.1:49152/identity/callback","client_state":"state_demo"}`
	for _, body := range []string{strings.Replace(input, "127.0.0.1", "example.invalid", 1), strings.Replace(input, `"connection_id":"corp"`, `"connection_id":"corp","connection_id":"corp"`, 1), strings.Replace(input, `"connection_id":"corp",`, "", 1), strings.Replace(input, `"corp"`, `null`, 1), input + ` {}`, `{"connection_id":"` + strings.Repeat("x", 70<<10) + `"}`} {
		w := request(h, "POST", path, body, headers)
		if w.Code != 400 || back.creates != 0 {
			t.Fatalf("invalid input reached persistence: %s", w.Body.String())
		}
	}
	w := request(h, "POST", path, input, headers)
	if w.Code != 201 || w.Header().Get("Location") != back.url || back.creates != 1 {
		t.Fatal(w.Body.String())
	}
	w = request(h, "GET", authPath, "", nil)
	if w.Code != 302 || w.Header().Get("Location") != back.redirect || w.Body.Len() != 0 || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("invalid browser response")
	}
	w = request(h, "GET", authPath+"&launch_ticket="+ticket, "", nil)
	if w.Code != 404 || w.Header().Get("Location") != "" {
		t.Fatal("unexpected repeated ticket")
	}
	back.url = "https://unapproved.example.invalid" + authPath
	w = request(h, "POST", path, input, headers)
	if w.Code != 500 || w.Header().Get("Location") != "" {
		t.Fatal("unapproved origin")
	}
	back.err = ErrRequestMismatch
	w = request(h, "POST", path, input, headers)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "409002") {
		t.Fatal(w.Body.String())
	}
}

func TestNativeLoginConstraints(t *testing.T) {
	if !VerifyPKCE(validChallenge, validVerifier) || VerifyPKCE(validChallenge, validVerifier+"A") || VerifyPKCE(validChallenge+"=", validVerifier) {
		t.Fatal("PKCE verification")
	}
	for _, u := range []string{"http://localhost:4000/identity/callback", "http://127.0.0.1:80/identity/callback", "http://127.0.0.1:4000/identity/callback?", "http://127.0.0.1:4000/identity/callback#", "http://127.0.0.1:04000/identity/callback", "http://127.0.0.1:4000/identity/%63allback", "http://[::1]:4000/identity/callback", "https://127.0.0.1:4000/identity/callback"} {
		if ValidateLoopback(u) == nil {
			t.Fatal(u)
		}
	}
	if ValidateLoopback("http://127.0.0.1:4000/identity/callback") != nil {
		t.Fatal("valid loopback rejected")
	}
	if !(SubjectKey{"wecom", "tenant", "app", "subject"}).Valid() || (SubjectKey{"wecom", "tenant", "", "subject"}).Valid() {
		t.Fatal("subject key scope")
	}
}
