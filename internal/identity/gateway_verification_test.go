package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func gatewayTestPeer(cert tls.Certificate, audience string) GatewayVerifierPeer {
	pin := sha256.Sum256(cert.Certificate[0])
	return GatewayVerifierPeer{Fingerprint: hex.EncodeToString(pin[:]), Audience: audience}
}

func TestGatewayVerificationPeer(t *testing.T) {
	model, roots := workerReadTestCert(t)
	mcp, _ := workerReadTestCert(t)
	control, _ := workerReadTestCert(t)
	for _, cert := range []tls.Certificate{mcp, control} {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(leaf)
	}
	stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Bound-Audience", GatewayVerifierAudience(r.Context()))
		w.WriteHeader(http.StatusNoContent)
	})
	gateway, err := NewGatewayVerificationEndpoint(gatewayTestPeer(model, "model"), gatewayTestPeer(mcp, "mcp"), stub)
	if err != nil {
		t.Fatal(err)
	}
	controlPeer, err := ServicePeer(gatewayTestPeer(control, "control").Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(NewHandler(Options{
		GatewayVerification: gateway, Internal: controlPeer,
		Operations: map[string]http.Handler{PlatformVerificationOperation: stub},
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	for _, tc := range []struct {
		name, path, audience string
		cert                 *tls.Certificate
		status               int
	}{
		{"model-peer", "/gateway-token-verifications", "model", &model, 204},
		{"mcp-peer", "/gateway-token-verifications", "mcp", &mcp, 204},
		{"control-denied-at-gateway", "/gateway-token-verifications", "", &control, 403},
		{"header-without-peer", "/gateway-token-verifications", "", nil, 403},
		{"gateway-denied-at-control", "/platform-session-verifications", "", &model, 403},
		{"control-at-own-route", "/platform-session-verifications", "", &control, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := requestGatewayPeer(t, s, tc.path, tc.cert)
			if res.StatusCode != tc.status || res.Header.Get("X-Test-Bound-Audience") != tc.audience {
				t.Fatalf("status=%d audience=%q", res.StatusCode, res.Header.Get("X-Test-Bound-Audience"))
			}
			id := res.Header.Get("X-Request-ID")
			if id == "" || (id == "test-trace-id") != (tc.audience != "") || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("unexpected correlation or cache behavior")
			}
		})
	}
}

func requestGatewayPeer(t *testing.T, s *httptest.Server, path string, cert *tls.Certificate) *http.Response {
	t.Helper()
	transport := s.Client().Transport.(*http.Transport).Clone()
	t.Cleanup(transport.CloseIdleConnections)
	if cert != nil {
		transport.TLSClientConfig.Certificates = []tls.Certificate{*cert}
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL+Internal+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Service-Identity", "gateway")
	req.Header.Set("X-Forwarded-Client-Cert", "claimed")
	req.Header.Set("X-Gateway-Audience", "header-audience")
	req.Header.Set("X-Request-ID", "test-trace-id")
	res, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res
}

type gatewayHolderStub struct {
	h     WorkerHolder
	err   error
	calls int
}

func (s *gatewayHolderStub) ResolveGatewayWorker(_ context.Context, _, _ string) (WorkerHolder, error) {
	s.calls++
	return s.h, s.err
}

type gatewayTokenStub struct {
	fact          WorkerGatewayTokenFact
	err, finalErr error
	calls         int
}

func (s *gatewayTokenStub) CheckWorkerGatewayToken(_ context.Context, _ WorkerHolder, _ CurrentWorkerTask, _ WorkerGatewayInput, token string) (WorkerGatewayTokenFact, error) {
	s.calls++
	if token != "fixture-token" {
		return WorkerGatewayTokenFact{}, WorkerRuntimeFault(401001)
	}
	if s.calls == 2 && s.finalErr != nil {
		return WorkerGatewayTokenFact{}, s.finalErr
	}
	return s.fact, s.err
}

type gatewayPolicyStub struct {
	decision WorkerGatewayDecision
	err      error
	calls    int
	before   func()
}

func (s *gatewayPolicyStub) CheckWorkerGatewayPolicy(_ context.Context, _ WorkerHolder, _ CurrentWorkerTask, _ WorkerGatewayInput, _ WorkerGatewayTokenFact) (WorkerGatewayDecision, error) {
	s.calls++
	if s.before != nil {
		s.before()
	}
	return s.decision, s.err
}

func TestWorkerGatewayVerificationChain(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		status, code, reads, policies int
	}{
		{"success", 200, 0, 2, 1},
		{"untrusted-peer", 403, 403001, 0, 0},
		{"audience-mismatch", 403, 403001, 0, 0},
		{"missing-bearer", 401, 401001, 0, 0},
		{"duplicate-bearer", 401, 401001, 0, 0},
		{"bad-bearer", 401, 401001, 1, 0},
		{"token-in-body", 400, 400001, 0, 0},
		{"duplicate-field", 400, 400001, 0, 0},
		{"missing-proof", 400, 400001, 0, 0},
		{"oversize", 400, 400001, 0, 0},
		{"query", 400, 400001, 0, 0},
		{"actual-holder-mismatch", 403, 403001, 0, 0},
		{"holder-unavailable", 503, 503002, 0, 0},
		{"stale-claim", 409, 409001, 0, 0},
		{"stale-config", 409, 409001, 0, 0},
		{"expired-lease", 409, 409001, 0, 0},
		{"unallowed-resource", 403, 403001, 0, 0},
		{"missing-employee", 409, 409001, 0, 0},
		{"token-withdrawn", 403, 403001, 1, 0},
		{"policy-denied", 403, 403001, 1, 1},
		{"policy-offline", 503, 503002, 1, 1},
		{"policy-revision-changed", 403, 403001, 1, 1},
		{"claim-changed-during-policy", 409, 409001, 1, 1},
		{"holder-withdrawn-during-policy", 403, 403001, 1, 1},
		{"holder-rebound-during-policy", 403, 403001, 1, 1},
		{"holder-offline-after-policy", 503, 503002, 1, 1},
		{"withdrawn-during-policy", 403, 403001, 2, 1},
		{"identity-offline-after-policy", 503, 503002, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			h := WorkerHolder{"tenant", "test", "lane", "worker", "proof"}
			ref := WorkerRef{"config", "v1", "sha256:" + strings.Repeat("a", 64)}
			claim := WorkerClaim{"task", "attempt", "claim", 2}
			fence := WorkerFence{claim, ref}
			project := "project"
			holders := &gatewayHolderStub{h: h}
			tasks := &chainTasks{t: CurrentWorkerTask{Tenant: h.Tenant, Environment: h.Environment, Lane: h.Lane, Instance: h.Instance, Mode: "BACKGROUND", Bootstrap: "bootstrap", Fence: fence, Employee: "employee", Project: &project, Expires: now.Add(time.Minute), Model: ref, MCPResources: []string{"tools"}}}
			tokens := &gatewayTokenStub{fact: WorkerGatewayTokenFact{"delegation", "revision", now.Add(30 * time.Second)}}
			policy := &gatewayPolicyStub{decision: WorkerGatewayDecision{"decision", "revision"}}
			in := WorkerGatewayInput{"credential", fence, "models", WorkerTarget{Kind: runtimeModel, Config: ref}, h.Proof}
			audience, auth, path := "models", "Bearer fixture-token", "/"
			switch tc.name {
			case "untrusted-peer":
				audience = ""
			case "audience-mismatch":
				in.Audience = "mcp"
			case "missing-bearer":
				auth = ""
			case "bad-bearer":
				auth = "Bearer wrong-token"
			case "query":
				path = "/?credential_id=credential"
			case "actual-holder-mismatch":
				holders.h.Proof = "other"
			case "holder-unavailable":
				holders.err = errors.New("internal dependency failure")
			case "stale-claim":
				tasks.t.Fence.Epoch++
			case "stale-config":
				tasks.t.Fence.Config.Version = "v2"
			case "expired-lease":
				tasks.t.Expires = now.Add(-time.Second)
			case "unallowed-resource":
				in.Target = WorkerTarget{Kind: runtimeMCP, Config: ref, Resources: []string{"outsider"}}
			case "missing-employee":
				tasks.t.Employee = ""
			case "token-withdrawn":
				tokens.err = WorkerRuntimeFault(403001)
			case "policy-denied":
				policy.err = WorkerRuntimeFault(403001)
			case "policy-offline":
				policy.err = errors.New("internal dependency failure")
			case "policy-revision-changed":
				policy.decision.Policy = "new-revision"
			case "claim-changed-during-policy":
				policy.before = func() { tasks.t.Fence.Epoch++ }
			case "holder-withdrawn-during-policy":
				policy.before = func() { holders.err = WorkerRuntimeFault(403001) }
			case "holder-rebound-during-policy":
				policy.before = func() { holders.h.Instance = "replacement" }
			case "holder-offline-after-policy":
				policy.before = func() { holders.err = errors.New("internal dependency failure") }
			case "withdrawn-during-policy":
				tokens.finalErr = WorkerRuntimeFault(403001)
			case "identity-offline-after-policy":
				tokens.finalErr = errors.New("internal dependency failure")
			}
			raw, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			body := string(raw)
			switch tc.name {
			case "token-in-body":
				body = strings.TrimSuffix(body, "}") + `,"access_token":"fixture-token"}`
			case "duplicate-field":
				body = strings.TrimSuffix(body, "}") + `,"credential_id":"credential"}`
			case "missing-proof":
				body = strings.Replace(body, `,"holder_proof_ref":"proof"`, "", 1)
			case "oversize":
				body += strings.Repeat(" ", 17<<10)
			}
			r := httptest.NewRequest("POST", path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			if auth != "" {
				r.Header.Set("Authorization", auth)
			}
			if tc.name == "duplicate-bearer" {
				r.Header.Add("Authorization", auth)
			}
			r.Header.Set("X-Gateway-Audience", "forged")
			r = r.WithContext(context.WithValue(r.Context(), gatewayAudienceKey{}, audience))
			handler, err := NewWorkerGatewayVerification(holders, tasks, tokens, policy)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var response struct {
				Code int
				Data json.RawMessage
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.status || response.Code != tc.code || tokens.calls != tc.reads || policy.calls != tc.policies || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d code=%d token checks=%d policy checks=%d", w.Code, response.Code, tokens.calls, policy.calls)
			}
			if tc.status == 200 {
				var result workerGatewayResult
				if err := json.Unmarshal(response.Data, &result); err != nil || result.Credential != in.Credential || result.Fence != fence || result.Subject != h.Instance || result.Employee != "employee" || result.Project == nil || *result.Project != project || result.Authorization != "decision" || !result.Checked.Equal(result.ValidUntil) || result.Checked.Before(now) || tasks.calls != 2 || holders.calls != 2 {
					t.Fatal("wrong verification receipt")
				}
			} else if string(response.Data) != "null" {
				t.Fatal("failure returned authorization data")
			}
			if strings.Contains(w.Body.String(), "fixture-token") || strings.Contains(w.Body.String(), "internal dependency failure") {
				t.Fatal("sensitive data leaked")
			}
		})
	}
	if h, err := NewWorkerGatewayVerification(nil, nil, nil, nil); h != nil || err == nil {
		t.Fatal("incomplete chain enabled")
	}
}

func TestGatewayVerificationRejectsIncompleteConfiguration(t *testing.T) {
	model := GatewayVerifierPeer{strings.Repeat("a", 64), "model"}
	mcp := GatewayVerifierPeer{strings.Repeat("b", 64), "mcp"}
	stub := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, tc := range []struct {
		name string
		peer GatewayVerifierPeer
		next http.Handler
	}{
		{"missing-authority", mcp, nil},
		{"shared-pin", GatewayVerifierPeer{strings.ToUpper(model.Fingerprint), mcp.Audience}, stub},
		{"shared-audience", GatewayVerifierPeer{mcp.Fingerprint, model.Audience}, stub},
		{"invalid-pin", GatewayVerifierPeer{"bad", mcp.Audience}, stub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := NewGatewayVerificationEndpoint(model, tc.peer, tc.next); got != nil || err == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}
