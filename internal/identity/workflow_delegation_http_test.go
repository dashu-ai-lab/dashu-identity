package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type workflowIssueFixture struct{ writes atomic.Int32 }

func (*workflowIssueFixture) AuthenticateWorkflowIssue(_ context.Context, token, pin string) (
	WorkflowNodeScope, error) {
	if token != "engine-issue" || len(pin) != 64 {
		return WorkflowNodeScope{}, ErrWorkflowNodeDenied
	}
	scope, _ := workflowNodeTestInput(WorkflowNodeIssue)
	return scope, nil
}

func (*workflowIssueFixture) AuthorizeWorkflowNode(_ context.Context, s WorkflowNodeScope,
	in WorkflowNodeRequest) (WorkflowNodeEvidence, error) {
	if in.Authorization == "pending" {
		return WorkflowNodeEvidence{}, ErrWorkflowNodePending
	}
	return WorkflowNodeEvidence{WorkflowNodeBinding: in.WorkflowNodeBinding, Employee: s.Employee,
		Environment: s.Environment, Holder: s.Holder, Audience: s.Audience,
		Policy: "policy", CheckedAt: time.Now()}, nil
}

func (f *workflowIssueFixture) PersistWorkflowDelegation(_ context.Context, tenant, key string,
	e WorkflowNodeEvidence) (WorkflowDelegation, error) {
	f.writes.Add(1)
	if key != "workflow-issue-key-1" {
		return WorkflowDelegation{}, ErrWorkflowNodeInput
	}
	return WorkflowDelegation{Ref: "delegation", Tenant: tenant, Environment: e.Environment, Holder: e.Holder,
		Employee: e.Employee, Audience: e.Audience, Policy: e.Policy, Binding: e.WorkflowNodeBinding,
		ExpiresAt: time.Now().Add(time.Minute)}, nil
}

const workflowIssueBody = `{"execution_subject":"WORKFLOW","binding":{` +
	`"task_id":"task","attempt_id":"attempt","run_id":"10000000-0000-4000-8000-000000000001",` +
	`"node_execution_id":"10000000-0000-4000-8000-000000000002","execution_epoch":"9007199254740993",` +
	`"version_id":"10000000-0000-4000-8000-000000000003","invocation_id":"invoke"},` +
	`"target":{"kind":"MCP","resource_version_ref":"resource","action":"tools.call","tool_ref":"read"},` +
	`"authorization_ref":"node-authorization"}`

func TestWorkflowIssueHTTP(t *testing.T) {
	f := &workflowIssueFixture{}
	srv, engine := workflowIssueHTTPServer(t, f)
	const key = "workflow-issue-key-1"
	for _, tc := range []struct {
		name, token, key, body string
		client                 *http.Client
		status, code           int
	}{
		{"accepted", "engine-issue", key, workflowIssueBody, engine, 200, 0},
		{"no-key", "engine-issue", "", workflowIssueBody, engine, 400, 400002},
		{"wrong-token", "worker-issue", key, workflowIssueBody, engine, 403, 403001},
		{"no-client-peer", "engine-issue", key, workflowIssueBody, srv.Client(), 403, 403001},
		{"pending", "engine-issue", key, strings.Replace(workflowIssueBody, "node-authorization", "pending", 1),
			engine, 409, 409001},
		{"worker-body", "engine-issue", key, strings.Replace(workflowIssueBody, `"WORKFLOW"`, `"WORKER"`, 1),
			engine, 400, 400001},
		{"model-target", "engine-issue", key, strings.Replace(workflowIssueBody, `"MCP"`, `"MODEL_GATEWAY"`, 1),
			engine, 400, 400001},
		{"duplicate-field", "engine-issue", key, `{"authorization_ref":"other",` + workflowIssueBody[1:],
			engine, 400, 400001},
		{"claim-field", "engine-issue", key, strings.Replace(workflowIssueBody, `"binding":{`,
			`"binding":{"claim_id":"worker",`, 1), engine, 400, 400001},
		{"legacy-worker", "worker-issue", key, `{"execution_subject":"WORKER"}`, srv.Client(), 200, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWorkflowIssueHTTP(t, tc.client, srv.URL, tc.token, tc.key, tc.body, tc.status, tc.code)
		})
	}
	if f.writes.Load() != 1 {
		t.Fatalf("unexpected issue mutations: %d", f.writes.Load())
	}
}

func workflowIssueHTTPServer(t *testing.T, f *workflowIssueFixture) (*httptest.Server, *http.Client) {
	t.Helper()
	cert, pool := workerReadTestCert(t)
	pin := sha256.Sum256(cert.Certificate[0])
	svc, err := NewWorkflowDelegationIssuer(f, f)
	if err != nil {
		t.Fatal(err)
	}
	issue, err := NewWorkflowIssueEndpoint(hex.EncodeToString(pin[:]), f, svc)
	if err != nil {
		t.Fatal(err)
	}
	worker := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, 0, "success", "legacy-worker-route")
	})
	x := newWorkflowExchangeFixture(t, hex.EncodeToString(pin[:]), f)
	opts := Options{WorkflowIssue: issue, WorkflowExchange: x,
		Operations: map[string]http.Handler{WorkerIssueOperation: worker, WorkerExchangeOperation: worker},
		Internal: func(r *http.Request, op string) bool {
			token := r.Header.Get("Authorization")
			return (op == WorkerIssueOperation && token == "Bearer worker-issue") ||
				(op == WorkerExchangeOperation && token == "Bearer worker-exchange")
		}}
	srv := httptest.NewUnstartedServer(NewHandler(opts))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	engine := coordinationTLSClient(srv, cert)
	t.Cleanup(engine.CloseIdleConnections)
	return srv, engine
}

func checkWorkflowIssueHTTP(t *testing.T, client *http.Client, base, token, key, body string, status, code int) {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, base+workflowIssuePath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var reply struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(res.Body).Decode(&reply); err != nil || res.StatusCode != status ||
		reply.Code != code || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d code=%d err=%v", res.StatusCode, reply.Code, err)
	}
	if status != 200 && string(reply.Data) != "null" {
		t.Fatal("error returned positive evidence")
	}
	if status == 200 && token == "engine-issue" {
		var d workflowIssueReceipt
		if json.Unmarshal(reply.Data, &d) != nil || d.Ref != "delegation" || d.Subject != "WORKFLOW" ||
			d.Binding.Epoch != "9007199254740993" || strings.Contains(string(reply.Data), "access_token") {
			t.Fatal("unexpected workflow delegation receipt")
		}
	}
}
