package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

type workflowExchangeFixture struct{ original WorkflowDelegation }

func (f *workflowExchangeFixture) ReadWorkflowDelegation(_ context.Context, s WorkflowNodeScope,
	ref string) (WorkflowDelegation, error) {
	d := f.original
	if ref != d.Ref || s.Tenant != d.Tenant || s.Holder != d.Holder {
		return WorkflowDelegation{}, ErrWorkflowNodeDenied
	}
	return d, nil
}

func (f *workflowExchangeFixture) AuthenticateWorkflowExchange(_ context.Context, token, pin string) (
	WorkflowNodeScope, error) {
	if token != "engine-exchange" || len(pin) != 64 {
		return WorkflowNodeScope{}, ErrWorkflowNodeDenied
	}
	d := f.original
	return WorkflowNodeScope{Tenant: d.Tenant, Environment: d.Environment, Holder: d.Holder,
		Audience: d.Audience}, nil
}

func (f *workflowExchangeFixture) RedeemWorkflowCredential(_ context.Context, d WorkflowDelegation,
	e WorkflowNodeEvidence, key string) (WorkflowCredentialReceipt, error) {
	if d != f.original || e.Phase != WorkflowNodeExchange || key != "workflow-exchange-key-1" {
		return WorkflowCredentialReceipt{}, ErrWorkflowNodeDenied
	}
	return WorkflowCredentialReceipt{WorkflowCredentialFact: WorkflowCredentialFact{
		ID: "credential", Delegation: d.Ref, ExpiresAt: d.ExpiresAt,
	}, Token: "synthetic.test-token"}, nil
}

func newWorkflowExchangeFixture(t *testing.T, pin string, authority WorkflowNodeAuthority) *WorkflowExchangeEndpoint {
	t.Helper()
	body, err := decodeWorkflowIssueFixture()
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := workflowNodeTestInput(WorkflowNodeIssue)
	f := &workflowExchangeFixture{original: WorkflowDelegation{
		Ref: "original", Tenant: scope.Tenant, Environment: scope.Environment, Holder: scope.Holder,
		Audience: scope.Audience, Employee: scope.Employee, Policy: "policy",
		Binding: body.request().WorkflowNodeBinding, ExpiresAt: time.Now().Add(time.Minute),
	}}
	a, err := NewWorkflowExchangeAdmission(f, authority)
	if err != nil {
		t.Fatal(err)
	}
	x, err := NewWorkflowCredentialExchange(a, f)
	if err != nil {
		t.Fatal(err)
	}
	out, err := NewWorkflowExchangeEndpoint(pin, f, x)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func decodeWorkflowIssueFixture() (workflowIssueWire, error) {
	var in workflowIssueWire
	err := json.Unmarshal([]byte(workflowIssueBody), &in)
	return in, err
}

func TestWorkflowExchangeHTTP(t *testing.T) {
	srv, engine := workflowIssueHTTPServer(t, &workflowIssueFixture{})
	body := strings.Replace(workflowIssueBody, `"authorization_ref":"node-authorization"`,
		`"delegation_ref":"original","mode":"EXCHANGE"`, 1)
	for _, tc := range []struct {
		name, token, body string
		client            *http.Client
		status, code      int
	}{
		{"success", "engine-exchange", body, engine, 200, 0},
		{"issued-for-wrong-action", "engine-issue", body, engine, 403, 403001},
		{"no-engine-peer", "engine-exchange", body, srv.Client(), 403, 403001},
		{"renew-not-enabled", "engine-exchange", strings.Replace(body, `"EXCHANGE"`, `"RENEW"`, 1),
			engine, 400, 400001},
		{"self-reported-authorization", "engine-exchange", `{"authorization_ref":"external",` + body[1:],
			engine, 400, 400001},
		{"worker-fallback", "worker-exchange", `{"execution_subject":"WORKER"}`, srv.Client(), 200, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWorkflowExchangeHTTP(t, tc.client, srv.URL, tc.token, tc.body, tc.status, tc.code)
		})
	}
}

func checkWorkflowExchangeHTTP(t *testing.T, c *http.Client, base, token, body string, status, code int) {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, base+workflowExchangePath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "workflow-exchange-key-1")
	res, err := c.Do(r)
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
		t.Fatal("错误响应不得返回凭据")
	}
	if status == 200 && token == "engine-exchange" {
		var out workflowExchangeReceipt
		if json.Unmarshal(reply.Data, &out) != nil || out.ID != "credential" || out.Token == "" ||
			out.Type != "Bearer" || out.Target.Kind != "MCP" || out.Binding.Epoch != "9007199254740993" {
			t.Fatal("兑换回执错绑")
		}
	}
}
