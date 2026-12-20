package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type workerAuthorityFixture struct {
	holder                            WorkerHolder
	task                              CurrentWorkerTask
	delegation                        WorkerDelegationReceipt
	credential                        WorkerCredentialReceipt
	authError, readError, actionError error
	calls                             []string
	keys                              []string
	prior                             *string
}

func (f *workerAuthorityFixture) AuthenticateWorkerRuntime(_ *http.Request, op string) (WorkerHolder, error) {
	f.calls = append(f.calls, "auth:"+op)
	return f.holder, f.authError
}
func (f *workerAuthorityFixture) CurrentWorkerTask(_ context.Context, h WorkerHolder, c WorkerClaim) (CurrentWorkerTask, error) {
	f.calls = append(f.calls, "read")
	if h != f.holder || c != f.task.Fence.WorkerClaim {
		return CurrentWorkerTask{}, errors.New("scope mismatch")
	}
	return f.task, f.readError
}
func (f *workerAuthorityFixture) IssueWorkerDelegation(_ context.Context, _ WorkerHolder, _ CurrentWorkerTask, _ WorkerTarget, key string) (WorkerDelegationReceipt, error) {
	f.calls = append(f.calls, "issue")
	f.keys = append(f.keys, key)
	return f.delegation, f.actionError
}
func (f *workerAuthorityFixture) RedeemWorkerDelegation(_ context.Context, _ WorkerHolder, _ CurrentWorkerTask, x WorkerExchangeInput, key string) (WorkerCredentialReceipt, WorkerDelegationReceipt, error) {
	f.calls = append(f.calls, "redeem:"+x.Mode)
	f.keys = append(f.keys, key)
	f.prior = x.Prior
	return f.credential, f.delegation, f.actionError
}

func runtimeFixture() *workerAuthorityFixture {
	now := time.Now().UTC()
	config := WorkerRef{"config", "v1", "sha256:" + strings.Repeat("a", 64)}
	model := WorkerRef{"model", "v1", "sha256:" + strings.Repeat("b", 64)}
	claim := WorkerClaim{"task", "attempt", "claim", 2}
	target := WorkerTarget{runtimeModel, config, nil}
	fence := WorkerFence{claim, config}
	h := WorkerHolder{"tenant", "env", "lane", "worker", "proof"}
	task := CurrentWorkerTask{Tenant: h.Tenant, Environment: h.Environment, Lane: h.Lane, Instance: h.Instance, Mode: "BACKGROUND", Bootstrap: "bootstrap", Fence: fence, Expires: now.Add(4 * time.Minute), Model: model, MCPResources: []string{"tool"}}
	d := WorkerDelegationReceipt{"delegation", "WORKER", "model-audience", h.Environment, WorkerContext{"TASK", claim}, target, []WorkerRef{model}, now.Add(3 * time.Minute), "policy1"}
	c := WorkerCredentialReceipt{"credential", "fixture-bearer-token", "Bearer", d.Audience, target, now.Add(time.Minute), fence}
	return &workerAuthorityFixture{holder: h, task: task, delegation: d, credential: c}
}

func runtimeRequest(t *testing.T, handler http.Handler, path, body string, ids ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "worker-command-0001")
	for _, id := range ids {
		r.Header.Add("X-Request-ID", id)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}
func runtimeJSON(t *testing.T, v any) string {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}

func TestWorkerRuntimeHTTP(t *testing.T) {
	const issue = Internal + "/runtime-delegations"
	const exchange = Internal + "/gateway-token-exchanges"
	for _, tc := range []struct {
		name, path string
		code       int
		calls      string
		change     func(*workerAuthorityFixture, *WorkerContext, *WorkerTarget, *WorkerExchangeInput)
		body       func(string) string
	}{
		{name: "issue", path: issue, calls: "read,issue"},
		{name: "exchange", path: exchange, calls: "read,redeem:EXCHANGE"},
		{name: "renew", path: exchange, calls: "read,redeem:RENEW", change: func(_ *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, x *WorkerExchangeInput) {
			prior := "previous"
			x.Prior = &prior
			x.Mode = "RENEW"
		}},
		{name: "no-holder-proof", path: issue, code: 401001, change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.holder.Proof = ""
		}},
		{name: "unauthorized-holder", path: issue, code: 403001, change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.authError = WorkerRuntimeFault(403001)
		}},
		{name: "local-not-worker", path: issue, code: 409001, calls: "read", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.task.Mode = "LOCAL"
		}},
		{name: "other-instance", path: exchange, code: 409001, calls: "read", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.task.Instance = "other"
		}},
		{name: "lease-expired", path: issue, code: 409001, calls: "read", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.task.Expires = time.Now().Add(-time.Minute)
		}},
		{name: "authorization-source-unavailable", path: exchange, code: 503002, calls: "read", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.readError = errors.New("sensitive/internal endpoint")
		}},
		{name: "unselected-mcp", path: issue, code: 403001, calls: "read", change: func(_ *workerAuthorityFixture, _ *WorkerContext, v *WorkerTarget, _ *WorkerExchangeInput) {
			v.Kind = runtimeMCP
			v.Resources = []string{"other"}
		}},
		{name: "bootstrap-not-an-authority-delegation", path: exchange, code: 409001, calls: "read", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, x *WorkerExchangeInput) {
			x.Delegation = f.task.Bootstrap
		}},
		{name: "old-configuration", path: exchange, code: 409001, calls: "read", change: func(_ *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, x *WorkerExchangeInput) {
			x.Fence.Config.Version = "old-version"
		}},
		{name: "revoked", path: exchange, code: 403001, calls: "read,redeem:EXCHANGE", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.actionError = WorkerRuntimeFault(403001)
		}},
		{name: "same-key-different-body", path: issue, code: 409002, calls: "read,issue", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.actionError = ErrRequestMismatch
		}},
		{name: "unknown", path: exchange, code: 504001, calls: "read,redeem:EXCHANGE", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.actionError = context.DeadlineExceeded
		}},
		{name: "wrong-audience-receipt", path: exchange, code: 500001, calls: "read,redeem:EXCHANGE", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.credential.Audience = "mcp-audience"
		}},
		{name: "wrong-epoch-receipt", path: exchange, code: 500001, calls: "read,redeem:EXCHANGE", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.credential.Fence.Epoch++
		}},
		{name: "expiry-beyond-delegation", path: exchange, code: 500001, calls: "read,redeem:EXCHANGE", change: func(f *workerAuthorityFixture, _ *WorkerContext, _ *WorkerTarget, _ *WorkerExchangeInput) {
			f.credential.Expires = f.delegation.Expires.Add(time.Second)
		}},
		{name: "duplicate-nested-key", path: exchange, code: 400001, body: func(s string) string { return strings.Replace(s, `"epoch":2`, `"epoch":1,"epoch":2`, 1) }},
		{name: "missing-explicit-null", path: exchange, code: 400001, body: func(s string) string { return strings.Replace(s, `,"prior_credential_id":null`, "", 1) }},
		{name: "model-resources-must-be-absent", path: issue, code: 400001, body: func(s string) string { return strings.TrimSuffix(s, "}}") + `,"resource_ids":null}}` }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := runtimeFixture()
			scope, target := f.delegation.Context, f.delegation.Target
			x := WorkerExchangeInput{f.task.Fence, f.delegation.Ref, "EXCHANGE", nil}
			if tc.change != nil {
				tc.change(f, &scope, &target, &x)
			}
			op := WorkerIssueOperation
			var payload any = map[string]any{"execution_subject": "WORKER", "context": scope, "target": target}
			if tc.path == exchange {
				op = WorkerExchangeOperation
				payload = x
			}
			ops, e := WorkerRuntimeOperations(f, 5*time.Minute)
			if e != nil {
				t.Fatal(e)
			}
			h := NewHandler(Options{Operations: ops, Internal: func(_ *http.Request, s string) bool { return s == op }})
			raw := runtimeJSON(t, payload)
			if tc.body != nil {
				raw = tc.body(raw)
			}
			w := runtimeRequest(t, h, tc.path, raw, "request-fixture")
			want := 200
			if tc.code != 0 {
				want = tc.code / 1000
			}
			var result struct {
				Code int
				Data json.RawMessage
			}
			e = json.Unmarshal(w.Body.Bytes(), &result)
			if e != nil || w.Code != want || result.Code != tc.code || w.Header().Get("X-Request-ID") != "request-fixture" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected response: status=%d code=%d err=%v", w.Code, result.Code, e)
			}
			if len(f.calls) == 0 || f.calls[0] != "auth:"+op || strings.Join(f.calls[1:], ",") != tc.calls {
				t.Fatalf("unexpected authorization sequence %v", f.calls)
			}
			for _, key := range f.keys {
				if key != "worker-command-0001" {
					t.Fatal("original request key lost")
				}
			}
			if tc.name == "renew" && (f.prior == nil || *f.prior != "previous") {
				t.Fatal("prior credential not forwarded")
			}
			if tc.code != 0 && (string(result.Data) != "null" || strings.Contains(w.Body.String(), f.credential.Token) || strings.Contains(w.Body.String(), "sensitive/internal")) {
				t.Fatal("failure disclosed private response data")
			}
		})
	}
}

func TestWorkerRuntimeDefaultClosedAndRequestID(t *testing.T) {
	if _, e := WorkerRuntimeOperations(nil, time.Minute); e == nil {
		t.Fatal("nil authority accepted")
	}
	h := NewHandler(Options{Internal: func(_ *http.Request, _ string) bool { return true }})
	endpoint := Internal + "/runtime-delegations"
	w := runtimeRequest(t, h, endpoint, `{}`, "request-fixture")
	if w.Code != 503 || w.Header().Get("X-Request-ID") != "request-fixture" {
		t.Fatal("unwired route must fail closed without losing request ID")
	}
	w = runtimeRequest(t, h, endpoint, `{}`, "id-one", "id-two")
	if id := w.Header().Get("X-Request-ID"); w.Code != 503 || !identifier.MatchString(id) || id == "id-one" || id == "id-two" {
		t.Fatal("duplicate request ID must not be trusted")
	}
}
