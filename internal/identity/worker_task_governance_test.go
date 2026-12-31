package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

type workerReadCredentialsFunc func(context.Context, WorkerReadAudience, WorkerHolder, WorkerClaim) (string, error)

func (f workerReadCredentialsFunc) WorkerReadBearer(ctx context.Context, a WorkerReadAudience, h WorkerHolder, c WorkerClaim) (string, error) {
	return f(ctx, a, h, c)
}

func workerReadTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	v := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, v, v, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func TestGovernanceGatewayPolicyReadback(t *testing.T) {
	for _, tc := range []struct {
		name string
		code WorkerRuntimeFault
	}{{"success", 0}, {"revision-changed", 403001}, {"scope-changed", 503002}, {"denied", 403001}, {"down", 503002}, {"wrong-request-id", 503002}, {"redirect", 503002}, {"duplicate-echo", 503002}} {
		t.Run(tc.name, func(t *testing.T) {
			h := WorkerHolder{"tenant", "env", "lane", "worker", "proof"}
			cfg := WorkerRef{"config", "v1", "sha256:" + strings.Repeat("a", 64)}
			fence := WorkerFence{WorkerClaim{"task", "attempt", "claim", 2}, cfg}
			expires := time.Now().Add(time.Minute)
			task := CurrentWorkerTask{Tenant: h.Tenant, Environment: h.Environment, Lane: h.Lane, Instance: h.Instance, Mode: "BACKGROUND", Bootstrap: "bootstrap", Fence: fence, Employee: "employee", Expires: expires, Model: cfg, MCPResources: []string{"mcp"}}
			in := WorkerGatewayInput{Credential: "credential", Fence: fence, Audience: "tools", Target: WorkerTarget{Kind: runtimeMCP, Config: cfg, Resources: []string{"mcp"}}, Proof: h.Proof}
			fact := WorkerGatewayTokenFact{Delegation: "delegation", Policy: "revision-a", Expires: expires}
			cert, pool := workerReadTestCert(t)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.VerifiedChains) == 0 || r.TLS.Version != tls.VersionTLS13 || r.Method != "POST" || r.URL.Path != "/internal/v1/worker-runtime-authorizations" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Task-Delegation") != "" {
					t.Error("unexpected service transport")
				}
				var q map[string]any
				if e := json.NewDecoder(r.Body).Decode(&q); e != nil || q["employee_id"] != task.Employee || q["holder_proof_ref"] != h.Proof || q["expected_policy_revision"] != fact.Policy || q["credential_id"] != in.Credential || q["project_ref"] != nil {
					t.Error("incorrect attestation", q, e)
				}
				rid := r.Header.Get("X-Request-ID")
				if rid != "gateway-request-001" || r.Header.Get("traceparent") != "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01" {
					t.Error("correlation not forwarded")
				}
				if tc.name == "wrong-request-id" {
					rid = "wrong"
				}
				w.Header().Set("X-Request-ID", rid)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				status, code, policy := 200, 0, "revision-a"
				if tc.name == "revision-changed" {
					policy = "revision-b"
				}
				if tc.name == "scope-changed" {
					q["employee_id"] = "other"
				}
				if tc.name == "denied" {
					status, code = 403, 403001
				}
				if tc.name == "down" {
					status, code = 503, 503002
				}
				if tc.name == "redirect" {
					status, code = 307, 307000
					w.Header().Set("Location", "/unexpected")
				}
				var data any = map[string]any{"request": q, "authorization_ref": "decision-a", "policy_revision": policy}
				message := "success"
				if code != 0 {
					data = nil
					message = "failure"
				}
				if tc.name == "duplicate-echo" {
					raw, _ := json.Marshal(q)
					data = map[string]any{"request": json.RawMessage(`{"employee_id":"other",` + string(raw[1:])), "authorization_ref": "decision-a", "policy_revision": policy}
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "data": data})
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
			srv.StartTLS()
			defer srv.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			adapter, e := NewGovernanceGatewayPolicy(srv.URL, ca, cert)
			if e != nil {
				t.Fatal(e)
			}
			ctx := context.WithValue(context.Background(), gatewayCorrelationKey{}, gatewayCorrelation{requestID: "gateway-request-001", traceparent: "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"})
			got, e := adapter.CheckWorkerGatewayPolicy(ctx, h, task, in, fact)
			if tc.code == 0 {
				if e != nil || got != (WorkerGatewayDecision{"decision-a", "revision-a"}) {
					t.Fatal(got, e)
				}
			} else if e != tc.code {
				t.Fatalf("got %v want %v", e, tc.code)
			}
		})
	}
}

func TestGovernanceWorkerExecutionPolicy(t *testing.T) {
	h := WorkerHolder{"tenant", "env", "lane", "worker", "proof"}
	cfg := WorkerRef{"config", "v1", "sha256:" + strings.Repeat("a", 64)}
	task := CurrentWorkerTask{Tenant: h.Tenant, Environment: h.Environment, Lane: h.Lane,
		Instance: h.Instance, Mode: "BACKGROUND", Bootstrap: "bootstrap", Employee: "employee",
		Fence:   WorkerFence{WorkerClaim{"task", "attempt", "claim", 2}, cfg},
		Expires: time.Now().Add(time.Minute), Model: cfg, MCPResources: []string{}}
	target := WorkerTarget{Kind: runtimeModel, Config: cfg}
	for _, tc := range []struct {
		name, phase, credential, delegation, revision, returned string
		code                                                    WorkerRuntimeFault
	}{
		{"issue", "ISSUE", "", "", "", "revision-b", 0},
		{"exchange", "EXCHANGE", "", "delegation", "revision-a", "revision-a", 0},
		{"renew", "RENEW", "credential", "delegation", "revision-a", "revision-a", 0},
		{"stale-exchange", "EXCHANGE", "", "delegation", "revision-a", "revision-b", 403001},
		{"stale-renew", "RENEW", "credential", "delegation", "revision-a", "revision-b", 403001},
		{"changed-echo", "ISSUE", "", "", "", "revision-a", 503002},
		{"denied", "ISSUE", "", "", "", "revision-a", 403001},
		{"down", "ISSUE", "", "", "", "revision-a", 503002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, pool := workerReadTestCert(t)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q map[string]any
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil ||
					q["phase"] != tc.phase || q["credential_id"] != tc.credential ||
					q["delegation_ref"] != tc.delegation || q["expected_policy_revision"] != tc.revision ||
					q["audience"] != "models" || q["employee_id"] != task.Employee ||
					q["holder_proof_ref"] != h.Proof || r.Header.Get("Authorization") != "" ||
					r.URL.Path != "/internal/v1/worker-runtime-authorizations" || len(r.TLS.VerifiedChains) == 0 {
					t.Error("incorrect stage attestation", q, err)
				}
				w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				if tc.name == "changed-echo" {
					q["phase"] = "RENEW"
				}
				var data any = map[string]any{"request": q, "authorization_ref": "decision-a", "policy_revision": tc.returned}
				code, message := 0, "success"
				if tc.name == "denied" || tc.name == "down" {
					code, message, data = int(tc.code), "failure", nil
					w.WriteHeader(code / 1000)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "data": data})
			}))
			server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
			server.StartTLS()
			defer server.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			adapter, err := NewGovernanceWorkerExecutionPolicy(server.URL, ca, cert, "models")
			if err != nil {
				t.Fatal(err)
			}
			check := WorkerPolicyCheck{Target: target, Mode: tc.phase, PriorCredential: tc.credential,
				Delegation: tc.delegation, ExpectedRevision: tc.revision}
			got, err := adapter.AuthorizeWorkerTarget(context.Background(), h, task, check)
			if tc.code == 0 {
				if err != nil || got != (WorkerPolicyDecision{AuthorizationRef: "decision-a", Revision: tc.returned}) {
					t.Fatal(got, err)
				}
			} else if err != tc.code || got != (WorkerPolicyDecision{}) {
				t.Fatal(got, err, tc.code)
			}
		})
	}
	// Invalid stages must be rejected before a network call (client has no transport).
	adapter := &GovernanceWorkerExecutionPolicy{client: &GovernanceGatewayPolicy{}, audience: "models"}
	for _, bad := range []WorkerPolicyCheck{
		{Target: target, Mode: "ISSUE", Delegation: "fake"},
		{Target: target, Mode: "ISSUE", ExpectedRevision: "fake"},
		{Target: target, Mode: "EXCHANGE", Delegation: "bootstrap", ExpectedRevision: "revision-a"},
		{Target: target, Mode: "RENEW", Delegation: "delegation", ExpectedRevision: "revision-a"},
		{Target: target, Mode: "EXCHANGE", Delegation: "delegation", ExpectedRevision: "revision-a", PriorCredential: "fake"},
	} {
		if got, err := adapter.AuthorizeWorkerTarget(context.Background(), h, task, bad); err != WorkerRuntimeFault(403001) || got != (WorkerPolicyDecision{}) {
			t.Fatal(got, err)
		}
	}
}

func TestGovernanceWorkerTasksReadback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  WorkerRuntimeFault
		calls int
	}{
		{"live-claim-expired-preview", 0, 2}, {"null-plan", 503002, 2}, {"unknown-plan-version", 503002, 2}, {"wrong-instance", 409001, 1}, {"wrong-epoch", 409001, 1}, {"local-binding", 409001, 1}, {"expired-claim", 409001, 1}, {"changed-config", 409001, 2}, {"no-model-fence", 503002, 2}, {"malformed-resource", 503002, 2}, {"upstream-revoked", 403001, 2}, {"upstream-unauthenticated", 503002, 1}, {"redirect", 503002, 1}, {"wrong-request-id", 503002, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := WorkerHolder{"tenant", "env", "lane", "worker", "proof"}
			claim := WorkerClaim{"task", "attempt", "claim", 2}
			cfg := WorkerRef{"config", "v1", "sha256:" + strings.Repeat("a", 64)}
			model := WorkerRef{"model", "v1", cfg.Digest}
			mcp := WorkerRef{"selected", "v1", cfg.Digest}
			dep := WorkerRef{"dependency-only", "v1", cfg.Digest}
			project := "project"
			b := governanceWorkerBinding{claim, cfg, h.Tenant, h.Environment, h.Lane, h.Instance, "BACKGROUND", "bootstrap", "employee", &project, time.Now().Add(time.Minute)}
			if tc.name == "wrong-instance" {
				b.Instance = "other"
			}
			if tc.name == "wrong-epoch" {
				b.Epoch++
			}
			if tc.name == "local-binding" {
				b.Mode = "LOCAL"
			}
			if tc.name == "expired-claim" {
				b.Expires = time.Now().Add(-time.Second)
			}
			raw := func(v any) json.RawMessage {
				b, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			fences := []json.RawMessage{}
			for _, r := range []WorkerRef{model, mcp, dep} {
				fences = append(fences, raw(map[string]any{"resource_ref": r, "binding_id": r.ID, "generation": 1}))
			}
			resources := []json.RawMessage{raw(map[string]any{"kind": "MCP", "resource_ref": mcp, "tool_keys": []string{"review"}})}
			v := governanceWorkerConfig{cfg, cfg, model, "logical-model", resources, []json.RawMessage{raw(dep)}, fences, "HARNESS", "BACKGROUND", &project, h.Environment, h.Lane, "generation", time.Now().Add(-time.Hour)}
			if tc.name == "changed-config" {
				v.Ref.Version = "another"
			}
			if tc.name == "no-model-fence" {
				v.Fences = fences[1:]
			}
			if tc.name == "malformed-resource" {
				v.Resources = []json.RawMessage{raw(map[string]any{"kind": "MCP", "resource_ref": mcp, "tool_keys": []string{"review", "review"}})}
			}
			cert, pool := workerReadTestCert(t)
			seen := make(chan string, 4)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.VerifiedChains) == 0 || r.TLS.Version != tls.VersionTLS13 || r.Method != "GET" {
					t.Error("expected verified TLS 1.3 workload read")
				}
				code, status := 0, 200
				var payload any
				query := r.URL.Query()
				switch r.URL.Path {
				case "/internal/v1/tasks/task/attempts/attempt/execution-binding":
					seen <- r.Header.Get("Authorization")
					if query.Encode() != (url.Values{"claim_id": {"claim"}, "epoch": {"2"}}).Encode() {
						t.Error("binding coordinates mismatch")
					}
					payload = b
					if tc.name == "upstream-unauthenticated" {
						code, status, payload = 401001, 401, nil
					}
					if tc.name == "redirect" {
						code, status, payload = 307000, 307, nil
						w.Header().Set("Location", "/unexpected")
					}
				case "/internal/v1/runtime-configs/config/versions/v1":
					seen <- r.Header.Get("Authorization")
					if query.Encode() != (url.Values{"phase": {"EXECUTE"}, "digest": {cfg.Digest}, "task_id": {"task"}, "attempt_id": {"attempt"}, "claim_id": {"claim"}, "epoch": {"2"}}).Encode() {
						t.Error("execution config coordinates mismatch")
					}
					payload = v
					if tc.name == "null-plan" || tc.name == "unknown-plan-version" {
						b := raw(v)
						plan := `null`
						if tc.name == "unknown-plan-version" {
							plan = `{"schema_version":2,"runtime_profile_ref":{},"platform_prompt_ref":{},` +
								`"enterprise_template_ref":null,"template_vars":{},"builtin_tool_keys":[],"artifact_fences":[]}`
						}
						payload = json.RawMessage(string(b[:len(b)-1]) + `,"harness_plan":` + plan + `}`)
					}
					if tc.name == "upstream-revoked" {
						code, status, payload = 403001, 403, nil
					}
				default:
					t.Error("unexpected path")
					w.WriteHeader(500)
					return
				}
				rid := r.Header.Get("X-Request-ID")
				if !runtimeIDs(rid) {
					t.Error("missing request id")
				}
				if tc.name == "wrong-request-id" {
					rid = "wrong-id"
				}
				w.Header().Set("X-Request-ID", rid)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				message := "success"
				if code != 0 {
					message = "upstream detail"
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "data": payload})
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
			srv.StartTLS()
			defer srv.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			source := workerReadCredentialsFunc(func(_ context.Context, a WorkerReadAudience, holder WorkerHolder, c WorkerClaim) (string, error) {
				if holder != h || c != claim {
					t.Fatal("credentials requested outside verified scope")
				}
				return string(a) + "-fixture", nil
			})
			a, e := NewGovernanceWorkerTasks(srv.URL, ca, cert, source)
			if e != nil {
				t.Fatal(e)
			}
			result, e := a.ResolveWorkerTask(context.Background(), h, claim)
			var fault WorkerRuntimeFault
			if tc.code != 0 {
				if !errors.As(e, &fault) || fault != tc.code {
					t.Fatalf("expected %d: %v", tc.code, e)
				}
			} else if e != nil || result.Fence.Config != cfg || result.Model != model || !slices.Equal(result.MCPResources, []string{mcp.ID}) || result.Bootstrap != b.Bootstrap || result.Employee != b.Employee || !govProject(result.Project, b.Project) {
				t.Fatalf("wrong task projection: %v", e)
			}
			if len(seen) != tc.calls {
				t.Fatalf("received %d requests, want %d", len(seen), tc.calls)
			}
			for _, x := range []string{"taskRecovery", "runtimeRead"}[:tc.calls] {
				if got := <-seen; got != "Bearer "+x+"-fixture" {
					t.Fatal("wrong readback audience")
				}
			}
		})
	}
}
