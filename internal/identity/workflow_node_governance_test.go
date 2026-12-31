package identity

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type workflowNodeCredentialFunc func(context.Context, WorkflowNodeScope, WorkflowNodeBinding) (string, error)

func (f workflowNodeCredentialFunc) WorkflowNodeBearer(ctx context.Context, scope WorkflowNodeScope,
	binding WorkflowNodeBinding) (string, error) {
	return f(ctx, scope, binding)
}

func workflowNodeTestInput(phase WorkflowNodePhase) (WorkflowNodeScope, WorkflowNodeRequest) {
	scope := WorkflowNodeScope{Tenant: "tenant", Environment: "test", Holder: "holder", Audience: "gateway",
		Employee: "employee"}
	in := WorkflowNodeRequest{WorkflowNodeBinding: WorkflowNodeBinding{
		Phase: phase, Authorization: "node-authorization", Task: "task", Attempt: "attempt",
		Run: "10000000-0000-4000-8000-000000000001", Node: "10000000-0000-4000-8000-000000000002",
		Version: "10000000-0000-4000-8000-000000000003", Epoch: "9007199254740993",
		Invocation: "invocation", Resource: "resource-version", Action: "tools.call", Tool: "search",
	}}
	if phase != WorkflowNodeIssue {
		in.Delegation = "original-delegation"
	}
	if phase == WorkflowNodeVerify {
		in.Credential = "current-credential"
	}
	return scope, in
}

func TestWorkflowNodeGovernanceTLS(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase WorkflowNodePhase
		want  error
	}{
		{"issue", WorkflowNodeIssue, nil}, {"issue-authority-employee", WorkflowNodeIssue, nil},
		{"exchange", WorkflowNodeExchange, nil},
		{"verify", WorkflowNodeVerify, nil}, {"pending", WorkflowNodeIssue, ErrWorkflowNodePending},
		{"denied", WorkflowNodeVerify, ErrWorkflowNodeDenied},
		{"redirect", WorkflowNodeVerify, ErrWorkflowNodeUnavailable},
		{"wrong-holder", WorkflowNodeIssue, ErrWorkflowNodeUnavailable},
		{"no-cache-header", WorkflowNodeIssue, ErrWorkflowNodeUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			scope, in := workflowNodeTestInput(tc.phase)
			authorityScope := scope
			if tc.name == "issue-authority-employee" {
				scope.Employee = ""
			}
			var requests atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				checkWorkflowNodeRequest(t, r, in)
				writeWorkflowNodeFixture(w, authorityScope, in.WorkflowNodeBinding, now, tc.name)
			})
			client := workflowNodeTestClient(t, h, scope, in.WorkflowNodeBinding)
			client.now = func() time.Time { return now }
			got, err := client.AuthorizeWorkflowNode(context.Background(), scope, in)
			if !errors.Is(err, tc.want) || requests.Load() != 1 {
				t.Fatalf("err=%v want=%v; requests=%d", err, tc.want, requests.Load())
			}
			if err == nil && (!got.matches(scope, in.WorkflowNodeBinding, now) ||
				got.Policy != "node-policy" || got.Employee != authorityScope.Employee) {
				t.Fatal("incorrect evidence")
			}
			if err != nil && got != (WorkflowNodeEvidence{}) {
				t.Fatal("failure returned partial evidence")
			}
		})
	}
}

func workflowNodeTestClient(t *testing.T, h http.Handler, scope WorkflowNodeScope,
	binding WorkflowNodeBinding) *GovernanceWorkflowNodes {
	t.Helper()
	cert, pool := workerReadTestCert(t)
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	creds := workflowNodeCredentialFunc(func(_ context.Context, got WorkflowNodeScope, b WorkflowNodeBinding) (
		string, error) {
		if got != scope || b != binding {
			t.Fatal("阶段凭据请求未绑定原作用域及节点坐标")
		}
		return "identity-" + string(b.Phase), nil
	})
	client, err := NewGovernanceWorkflowNodes(server.URL, ca, cert, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.client.CloseIdleConnections)
	return client
}

func checkWorkflowNodeRequest(t *testing.T, r *http.Request, in WorkflowNodeRequest) {
	t.Helper()
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 ||
		r.Method != http.MethodPost || r.URL.Path != workflowNodeGovernancePath || r.URL.RawQuery != "" {
		t.Error("unexpected node transport")
	}
	if r.Header.Get("Authorization") != "Bearer identity-"+string(in.Phase) ||
		r.Header.Get("X-Request-ID") == "" || r.Header.Get("X-Task-Delegation") != "" ||
		r.Header.Get("Idempotency-Key") != "" {
		t.Error("unexpected stage credentials or write headers")
	}
	raw, err := io.ReadAll(r.Body)
	keys := []string{"phase", "authorization_ref", "task_id", "attempt_id", "run_id", "node_execution_id",
		"execution_epoch", "version_id", "invocation_id", "resource_version_ref", "action", "tool_ref"}
	if in.Phase != WorkflowNodeIssue {
		keys = append(keys, "delegation_ref")
	}
	if in.Phase == WorkflowNodeVerify {
		keys = append(keys, "credential_id")
	}
	var wire WorkflowNodeRequest
	if err != nil || !workerFields(raw, &wire, keys...) || wire != in {
		t.Error("unexpected authority request body")
	}
}

func writeWorkflowNodeFixture(w http.ResponseWriter, scope WorkflowNodeScope, b WorkflowNodeBinding,
	now time.Time, variant string) {
	w.Header().Set("Content-Type", "application/json")
	if variant != "no-cache-header" {
		w.Header().Set("Cache-Control", "no-store")
	}
	e := WorkflowNodeEvidence{WorkflowNodeBinding: b, Employee: scope.Employee, Environment: scope.Environment,
		Holder: scope.Holder, Audience: scope.Audience, Policy: "node-policy", CheckedAt: now}
	status, code, message := 200, 0, "success"
	var data any = &e
	switch variant {
	case "pending":
		status, code, message, data = 409, 409001, "run not bound", nil
	case "denied":
		status, code, message, data = 403, 403001, "forbidden", nil
	case "redirect":
		status, code, message, data = 307, 307000, "redirect", nil
		w.Header().Set("Location", "/must-not-follow")
	case "wrong-holder":
		e.Holder = "other-holder"
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "data": data})
}

func TestWorkflowNodeEvidenceStrict(t *testing.T) {
	scope, in := workflowNodeTestInput(WorkflowNodeVerify)
	now := time.Now().UTC()
	e := WorkflowNodeEvidence{WorkflowNodeBinding: in.WorkflowNodeBinding, Employee: scope.Employee,
		Environment: scope.Environment, Holder: scope.Holder, Audience: scope.Audience,
		Policy: "policy", CheckedAt: now}
	for _, tc := range []struct {
		name string
		edit func(string) string
	}{
		{"duplicate", func(s string) string { return `{"audience":"gateway",` + s[1:] }},
		{"unknown-field", func(s string) string { return `{"credential_id":"secret",` + s[1:] }},
		{"case-alias", replaceWorkflowWire(`"employee_id"`, `"Employee_ID"`)},
		{"missing-tool", replaceWorkflowWire(`"tool_ref":"search",`, "")},
		{"epoch-as-number", replaceWorkflowWire(`"9007199254740993"`, `9007199254740993`)},
		{"wrong-epoch", replaceWorkflowWire(`9007199254740993`, `9007199254740992`)},
		{"wrong-audience", replaceWorkflowWire(`"gateway"`, `"other"`)},
		{"wrong-employee", replaceWorkflowWire(`"employee"`, `"other"`)},
		{"wrong-environment", replaceWorkflowWire(`"test"`, `"other"`)},
		{"wrong-phase", replaceWorkflowWire(`"VERIFY"`, `"EXCHANGE"`)},
		{"old", changeWorkflowCheckedAt(now, -time.Minute)},
		{"future", changeWorkflowCheckedAt(now, time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			body := `{"code":0,"message":"success","data":` + tc.edit(string(raw)) + `}`
			res := &http.Response{StatusCode: 200,
				Header: http.Header{
					"Content-Type": {"application/json"}, "Cache-Control": {"no-store"},
				},
				Body: io.NopCloser(strings.NewReader(body))}
			got, err := readWorkflowNodeEvidence(context.Background(), res, scope, in.WorkflowNodeBinding,
				func() time.Time { return now })
			if !errors.Is(err, ErrWorkflowNodeUnavailable) || got != (WorkflowNodeEvidence{}) {
				t.Fatalf("malformed evidence accepted: %v", err)
			}
		})
	}
}

func TestWorkflowNodeFailureMapping(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status, code int
		data         string
		want         error
	}{
		{"matching-pending", 409, 409001, `null`, ErrWorkflowNodePending},
		{"hidden", 404, 404001, `null`, ErrWorkflowNodeDenied},
		{"other-conflict", 409, 409002, `null`, ErrWorkflowNodeUnavailable},
		{"proxy-wrong-status", 503, 409001, `null`, ErrWorkflowNodeUnavailable},
		{"failure-with-data", 409, 409001, `{}`, ErrWorkflowNodeUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := workflowNodeFailure(tc.status, tc.code, json.RawMessage(tc.data))
			if !errors.Is(got, tc.want) {
				t.Fatalf("err=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestWorkflowNodeTransportConfig(t *testing.T) {
	cert, _ := workerReadTestCert(t)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	credential := func(context.Context, WorkflowNodeScope, WorkflowNodeBinding) (string, error) {
		return "identity", nil
	}
	creds := workflowNodeCredentialFunc(credential)
	for _, tc := range []struct {
		name, origin string
		ca           []byte
		cert         tls.Certificate
		creds        WorkflowNodeCredentialSource
	}{
		{"http", "http://governance.test", ca, cert, creds},
		{"has-path", "https://governance.test/path", ca, cert, creds},
		{"userinfo", "https://user@governance.test", ca, cert, creds},
		{"query", "https://governance.test?", ca, cert, creds},
		{"no-trust-roots", "https://governance.test", nil, cert, creds},
		{"no-client-cert", "https://governance.test", ca, tls.Certificate{}, creds},
		{"no-credentials", "https://governance.test", ca, cert, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewGovernanceWorkflowNodes(tc.origin, tc.ca, tc.cert, tc.creds)
			if !errors.Is(err, ErrWorkflowNodeInput) || client != nil {
				t.Fatal("accepted invalid authority client configuration")
			}
		})
	}
}

func changeWorkflowCheckedAt(now time.Time, delta time.Duration) func(string) string {
	return replaceWorkflowWire(now.Format(time.RFC3339Nano), now.Add(delta).Format(time.RFC3339Nano))
}

func replaceWorkflowWire(from, to string) func(string) string {
	return func(raw string) string { return strings.Replace(raw, from, to, 1) }
}

func TestWorkflowNodeRequestRejectsWrongPhaseFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*WorkflowNodeScope, *WorkflowNodeRequest)
	}{
		{"issue-with-exchange-fields", func(_ *WorkflowNodeScope, r *WorkflowNodeRequest) {
			r.Phase = WorkflowNodeIssue
		}},
		{"missing-credential", func(_ *WorkflowNodeScope, r *WorkflowNodeRequest) { r.Credential = "" }},
		{"missing-delegation", func(_ *WorkflowNodeScope, r *WorkflowNodeRequest) { r.Delegation = "" }},
		{"missing-tool", func(_ *WorkflowNodeScope, r *WorkflowNodeRequest) { r.Tool = "" }},
		{"noncanonical-epoch", func(_ *WorkflowNodeScope, r *WorkflowNodeRequest) { r.Epoch = "01" }},
		{"worker-phase", func(_ *WorkflowNodeScope, r *WorkflowNodeRequest) { r.Phase = "RENEW" }},
		{"missing-employee", func(s *WorkflowNodeScope, _ *WorkflowNodeRequest) { s.Employee = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope, in := workflowNodeTestInput(WorkflowNodeVerify)
			tc.change(&scope, &in)
			client := &GovernanceWorkflowNodes{}
			_, err := client.AuthorizeWorkflowNode(context.Background(), scope, in)
			if !errors.Is(err, ErrWorkflowNodeInput) {
				t.Fatalf("unexpected local validation error: %v", err)
			}
		})
	}
}
