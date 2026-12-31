package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type chainHolder struct {
	h   WorkerHolder
	err error
}

func (v chainHolder) AuthenticateWorker(context.Context, *http.Request, string) (WorkerHolder, error) {
	return v.h, v.err
}

type chainTasks struct {
	t     CurrentWorkerTask
	err   error
	calls int
}

func (v *chainTasks) ResolveWorkerTask(_ context.Context, _ WorkerHolder, _ WorkerClaim) (CurrentWorkerTask, error) {
	v.calls++
	return v.t, v.err
}

type chainPolicy struct {
	err      error
	calls    int
	check    WorkerPolicyCheck
	decision WorkerPolicyDecision
}

func (v *chainPolicy) AuthorizeWorkerTarget(
	_ context.Context, _ WorkerHolder, _ CurrentWorkerTask, check WorkerPolicyCheck,
) (WorkerPolicyDecision, error) {
	v.calls++
	v.check = check
	return v.decision, v.err
}

type chainDelegation struct {
	d        WorkerDelegationReceipt
	err      error
	calls    int
	decision WorkerPolicyDecision
}

func (v *chainDelegation) IssueWorkerDelegation(
	_ context.Context, _ WorkerHolder, _ CurrentWorkerTask, _ WorkerTarget, decision WorkerPolicyDecision, _ string,
) (WorkerDelegationReceipt, error) {
	v.calls++
	v.decision = decision
	return v.d, v.err
}

type chainCredentials struct {
	c       WorkerCredentialReceipt
	d       WorkerDelegationReceipt
	err     error
	calls   int
	reads   int
	before  func(WorkerDelegationReceipt)
	changed func(WorkerDelegationReceipt) WorkerDelegationReceipt
}

func (v *chainCredentials) ResolveWorkerDelegation(context.Context, WorkerHolder, CurrentWorkerTask, WorkerExchangeInput) (WorkerDelegationReceipt, error) {
	v.reads++
	return v.d, v.err
}

func (v *chainCredentials) RedeemWorkerDelegation(_ context.Context, _ WorkerHolder, _ CurrentWorkerTask, _ WorkerExchangeInput, expected WorkerDelegationReceipt, _ string) (WorkerCredentialReceipt, WorkerDelegationReceipt, error) {
	v.calls++
	if v.before != nil {
		v.before(expected)
	}
	d := v.d
	if v.changed != nil {
		d = v.changed(d)
	}
	return v.c, d, v.err
}

func TestWorkerAuthorityChainRequiresAllLiveDependencies(t *testing.T) {
	if err := (WorkerAuthorityChain{}).Validate(); err == nil {
		t.Fatal("incomplete authority chain accepted")
	}
	f := httptest.NewRequest("POST", "/", nil)
	if _, err := (WorkerAuthorityChain{}).AuthenticateWorkerRuntime(f, WorkerIssueOperation); err == nil {
		t.Fatal("incomplete holder chain accepted")
	}
}

func TestDedicatedWorkerRuntimeHandlerFailsClosed(t *testing.T) {
	chain, tasks, policy, delegations, credentials, _ := chainFixture()
	incomplete := chain
	incomplete.Policy = nil
	if h, err := NewWorkerRuntimeHandler(incomplete, time.Minute); h != nil || !errors.Is(err, WorkerRuntimeFault(503002)) {
		t.Fatal("worker listener accepted missing policy")
	}
	if h, err := NewWorkerRuntimeHandler(chain, 0); h != nil || err == nil {
		t.Fatal("worker listener accepted missing TTL")
	}
	h, err := NewWorkerRuntimeHandler(chain, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"POST", Internal + "/runtime-delegations", http.StatusForbidden},
		{"POST", Internal + "/gateway-token-exchanges", http.StatusForbidden},
		{"GET", Internal + "/gateway-token-exchanges", http.StatusMethodNotAllowed},
		{"POST", Internal + "/gateway-token-verifications", http.StatusNotFound},
		{"POST", Internal + "/worker-runtime-verifications", http.StatusNotFound},
		{"POST", Internal + "/task-login-origins", http.StatusNotFound},
		{"GET", Public + "/login-providers", http.StatusNotFound},
	} {
		r := httptest.NewRequest(tc.method, "https://identity.invalid"+tc.path, nil)
		r.Header.Set("X-Forwarded-Client-Cert", "forwarded-peer")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: status=%d, want %d and no-store", tc.method, tc.path, w.Code, tc.status)
		}
	}
	if tasks.calls != 0 || policy.calls != 0 || delegations.calls != 0 || credentials.reads != 0 || credentials.calls != 0 {
		t.Fatal("unverified or unrelated requests reached runtime authorities")
	}
}

func TestDedicatedWorkerRuntimeHandlerMTLS(t *testing.T) {
	chain, tasks, _, delegation, _, target := chainFixture()
	cert, roots := workerReadTestCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	holder := chain.Holder.(chainHolder).h
	holder.Proof = workerPeerThumbprint(leaf)
	chain.Holder, err = NewMTLSWorkerHolderVerifier(testWorkerBearerAuthority(func(_ context.Context, token, audience string) (WorkerBearerFact, error) {
		if token != "fixture-"+audience {
			return WorkerBearerFact{}, WorkerRuntimeFault(401001)
		}
		now := time.Now()
		return WorkerBearerFact{Holder: holder, Subject: "WORKER", Audience: audience, Active: true, NotBefore: now.Add(-time.Minute), Expires: now.Add(time.Minute)}, nil
	}), "delegate", "exchange")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewWorkerRuntimeHandler(chain, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client := coordinationTLSClient(server, cert)
	defer client.CloseIdleConnections()

	issue := map[string]any{"execution_subject": "WORKER", "context": delegation.d.Context, "target": target}
	exchange := WorkerExchangeInput{Fence: tasks.t.Fence, Delegation: delegation.d.Ref, Mode: "EXCHANGE"}
	prior := "prior-credential"
	renew := WorkerExchangeInput{Fence: exchange.Fence, Delegation: exchange.Delegation, Mode: "RENEW", Prior: &prior}
	for _, tc := range []struct {
		path, bearer, key string
		body              any
		code              int
	}{
		{"/runtime-delegations", "fixture-delegate", "worker-issue-0001", issue, 0},
		{"/gateway-token-exchanges", "fixture-delegate", "worker-exchange-0001", exchange, 401001},
		{"/gateway-token-exchanges", "fixture-exchange", "worker-exchange-0001", exchange, 0},
		{"/gateway-token-exchanges", "fixture-exchange", "worker-renewal-0001", renew, 0},
	} {
		req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+Internal+tc.path, strings.NewReader(runtimeJSON(t, tc.body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tc.bearer)
		req.Header.Set("Idempotency-Key", tc.key)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out envelope
		err = json.NewDecoder(res.Body).Decode(&out)
		res.Body.Close()
		if err != nil || out.Code != tc.code || (out.Data == nil) != (tc.code != 0) {
			t.Fatalf("%s: status=%d code=%d, want code %d; decode: %v", tc.key, res.StatusCode, out.Code, tc.code, err)
		}
	}
}

func chainFixture() (WorkerAuthorityChain, *chainTasks, *chainPolicy, *chainDelegation, *chainCredentials, WorkerTarget) {
	now := time.Now().UTC()
	cfg := WorkerRef{"config", "v1", "sha256:" + strings.Repeat("a", 64)}
	model := WorkerRef{"model", "v1", "sha256:" + strings.Repeat("b", 64)}
	claim := WorkerClaim{"task", "attempt", "claim", 2}
	fence := WorkerFence{claim, cfg}
	h := WorkerHolder{"tenant", "env", "lane", "worker", "proof"}
	task := CurrentWorkerTask{Tenant: h.Tenant, Environment: h.Environment, Lane: h.Lane, Instance: h.Instance, Mode: "BACKGROUND", Bootstrap: "bootstrap", Fence: fence, Employee: "employee", Expires: now.Add(4 * time.Minute), Model: model, MCPResources: []string{"tool"}}
	target := WorkerTarget{runtimeModel, cfg, nil}
	d := WorkerDelegationReceipt{"delegation", "WORKER", "model-audience", h.Environment, WorkerContext{"TASK", claim}, target, []WorkerRef{model}, now.Add(3 * time.Minute), "policy"}
	c := WorkerCredentialReceipt{"credential", "token-value", "Bearer", d.Audience, target, now.Add(time.Minute), fence}
	tasks := &chainTasks{t: task}
	policy := &chainPolicy{decision: WorkerPolicyDecision{AuthorizationRef: "decision", Revision: d.Policy}}
	delegation := &chainDelegation{d: d}
	credentials := &chainCredentials{c: c, d: d}
	return WorkerAuthorityChain{Holder: chainHolder{h: h}, Tasks: tasks, Policy: policy, Delegations: delegation, Resolver: credentials, Credentials: credentials}, tasks, policy, delegation, credentials, target
}

func TestWorkerAuthorityChainLiveOrderAndReceiptChecks(t *testing.T) {
	a, tasks, policy, delegation, credentials, target := chainFixture()
	ctx := context.Background()
	h := a.Holder.(chainHolder).h
	c := tasks.t.Fence.WorkerClaim
	got, err := a.CurrentWorkerTask(ctx, h, c)
	if err != nil || got.Fence != tasks.t.Fence {
		t.Fatal(err)
	}
	if _, err := a.IssueWorkerDelegation(ctx, h, got, target, "worker-command-0001"); err != nil {
		t.Fatal(err)
	}
	if policy.calls != 1 || delegation.calls != 1 {
		t.Fatalf("issue order policy=%d issuer=%d", policy.calls, delegation.calls)
	}
	in := WorkerExchangeInput{tasks.t.Fence, delegation.d.Ref, "EXCHANGE", nil}
	credentials.before = func(expected WorkerDelegationReceipt) {
		if policy.calls != 2 || credentials.reads != 1 || !SameWorkerDelegation(expected, delegation.d) {
			t.Fatal("credential issuer ran before exact delegation lookup and authorization")
		}
	}
	if _, _, err := a.RedeemWorkerDelegation(ctx, h, got, in, "worker-command-0002"); err != nil {
		t.Fatal(err)
	}
	if credentials.calls != 1 || policy.calls != 2 {
		t.Fatalf("redeem order credentials=%d policy=%d", credentials.calls, policy.calls)
	}
}

func TestWorkerAuthorityChainFailsClosedBeforeIssuer(t *testing.T) {
	a, tasks, policy, delegation, _, target := chainFixture()
	ctx := context.Background()
	h := a.Holder.(chainHolder).h
	got := tasks.t
	delegation.d.Ref = got.Bootstrap
	if _, err := a.IssueWorkerDelegation(ctx, h, got, target, "bad"); err == nil {
		t.Fatal("invalid command accepted")
	}
	if delegation.calls != 0 {
		t.Fatal("issuer called before command validation")
	}
	policy.err = WorkerRuntimeFault(403001)
	if _, err := a.IssueWorkerDelegation(ctx, h, got, target, "worker-command-0001"); err == nil {
		t.Fatal("revoked target accepted")
	}
	if delegation.calls != 0 {
		t.Fatal("issuer called after policy denial")
	}
	if _, _, err := a.RedeemWorkerDelegation(ctx, h, got, WorkerExchangeInput{got.Fence, got.Bootstrap, "EXCHANGE", nil}, "worker-command-0002"); err == nil {
		t.Fatal("bootstrap redemption accepted")
	}
}

func TestWorkerAuthorityChainRejectsIssuerMismatch(t *testing.T) {
	a, tasks, _, _, credentials, _ := chainFixture()
	ctx := context.Background()
	h := a.Holder.(chainHolder).h
	got := tasks.t
	credentials.d.Audience = "mcp-audience"
	if _, _, err := a.RedeemWorkerDelegation(ctx, h, got, WorkerExchangeInput{got.Fence, "delegation", "EXCHANGE", nil}, targetKey()); err == nil {
		t.Fatal("wrong audience credential accepted")
	}
	credentials.d = WorkerDelegationReceipt{}
	if _, _, err := a.RedeemWorkerDelegation(ctx, h, got, WorkerExchangeInput{got.Fence, "delegation", "EXCHANGE", nil}, "worker-command-0002"); err == nil {
		t.Fatal("malformed delegation accepted")
	}
}
func targetKey() string { return "worker-command-0002" }

func TestWorkerAuthorityChainAuthorizesBeforeCredentialMutation(t *testing.T) {
	for _, mode := range []string{"EXCHANGE", "RENEW"} {
		t.Run(mode, func(t *testing.T) {
			a, tasks, policy, _, credentials, _ := chainFixture()
			h := a.Holder.(chainHolder).h
			in := WorkerExchangeInput{Fence: tasks.t.Fence, Delegation: credentials.d.Ref, Mode: mode}
			if mode == "RENEW" {
				prior := "prior-credential"
				in.Prior = &prior
			}
			policy.err = WorkerRuntimeFault(403001)
			c, _, err := a.RedeemWorkerDelegation(t.Context(), h, tasks.t, in, targetKey())
			if !errors.Is(err, policy.err) || c.Token != "" || credentials.reads != 1 || credentials.calls != 0 {
				t.Fatalf("denied request reached issuer: reads=%d writes=%d err=%v", credentials.reads, credentials.calls, err)
			}
			policy.err = nil
			credentials.d.Target.Config.Version = "other-version"
			if _, _, err := a.RedeemWorkerDelegation(t.Context(), h, tasks.t, in, targetKey()); err == nil || credentials.calls != 0 || policy.calls != 1 {
				t.Fatal("out-of-fence delegation reached issuer or policy")
			}
		})
	}
}

func TestWorkerPolicyRevisionPrecedesCredentialWrite(t *testing.T) {
	for _, tc := range []struct {
		name     string
		decision WorkerPolicyDecision
		want     error
		writes   int
	}{
		{"current", WorkerPolicyDecision{"decision", "policy"}, nil, 1},
		{"revised", WorkerPolicyDecision{"decision", "new-policy"}, WorkerRuntimeFault(403001), 0},
		{"no-reference", WorkerPolicyDecision{"", "policy"}, WorkerRuntimeFault(503002), 0},
		{"no-revision", WorkerPolicyDecision{"decision", ""}, WorkerRuntimeFault(503002), 0},
	} {
		for _, mode := range []string{"EXCHANGE", "RENEW"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				a, tasks, p, _, c, target := chainFixture()
				p.decision = tc.decision
				h := a.Holder.(chainHolder).h
				in := WorkerExchangeInput{Fence: tasks.t.Fence, Delegation: c.d.Ref, Mode: mode}
				prior := ""
				if mode == "RENEW" {
					prior = "prior-credential"
					in.Prior = &prior
				}
				got, _, err := a.RedeemWorkerDelegation(t.Context(), h, tasks.t, in, targetKey())
				tokenReturned := got.Token != ""
				if !errors.Is(err, tc.want) || c.calls != tc.writes || tokenReturned != (tc.writes == 1) {
					t.Fatalf("unexpected authorization result: %v, writes=%d", err, c.calls)
				}
				check := p.check
				if p.calls != 1 || check.Mode != mode || check.Delegation != in.Delegation ||
					check.ExpectedRevision != c.d.Policy || check.PriorCredential != prior ||
					!sameWorkerTarget(check.Target, target) {
					t.Fatal("policy did not receive the exact credential context")
				}
			})
		}
	}
}

func TestIssueWorkerBindsLivePolicyRevision(t *testing.T) {
	for _, tc := range []struct {
		name, decision, receipt string
		want                    error
		writes                  int
	}{
		{"bound", "revision-2", "revision-2", nil, 1},
		{"missing", "", "policy", WorkerRuntimeFault(503002), 0},
		{"mismatched-receipt", "revision-2", "policy", WorkerRuntimeFault(500001), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, tasks, p, d, _, target := chainFixture()
			p.decision.Revision, d.d.Policy = tc.decision, tc.receipt
			h := a.Holder.(chainHolder).h
			got, err := a.IssueWorkerDelegation(t.Context(), h, tasks.t, target, targetKey())
			if !errors.Is(err, tc.want) || d.calls != tc.writes || (got.Ref != "") != (tc.want == nil) {
				t.Fatalf("unexpected delegation result: %v, writes=%d", err, d.calls)
			}
			if d.calls != 0 && d.decision != p.decision {
				t.Fatal("issuer did not receive the authoritative decision")
			}
			if p.check.Mode != workerPolicyIssue ||
				p.check.ExpectedRevision != "" || p.check.Delegation != "" {
				t.Fatal("new issuance treated as an existing delegation")
			}
		})
	}
}

func TestWorkerAuthorityChainRejectsChangedAuthorizedDelegation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(WorkerDelegationReceipt) WorkerDelegationReceipt
	}{
		{"policy_revision", func(d WorkerDelegationReceipt) WorkerDelegationReceipt { d.Policy = "new-policy"; return d }},
		{"expiry", func(d WorkerDelegationReceipt) WorkerDelegationReceipt {
			d.Expires = d.Expires.Add(-time.Second)
			return d
		}},
		{"audience", func(d WorkerDelegationReceipt) WorkerDelegationReceipt { d.Audience = "other-audience"; return d }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, tasks, _, _, credentials, _ := chainFixture()
			credentials.changed = tc.change
			h := a.Holder.(chainHolder).h
			in := WorkerExchangeInput{Fence: tasks.t.Fence, Delegation: credentials.d.Ref, Mode: "EXCHANGE"}
			c, d, err := a.RedeemWorkerDelegation(t.Context(), h, tasks.t, in, targetKey())
			if err == nil || c.Token != "" || d.Ref != "" || credentials.calls != 1 {
				t.Fatal("changed delegation receipt exposed a credential")
			}
		})
	}
}

func TestWorkerAuthorityChainPropagatesDependencyFailures(t *testing.T) {
	a, tasks, _, delegation, credentials, target := chainFixture()
	ctx := context.Background()
	h := a.Holder.(chainHolder).h
	tasks.err = errors.New("task authority unavailable")
	if _, err := a.CurrentWorkerTask(ctx, h, tasks.t.Fence.WorkerClaim); err == nil {
		t.Fatal("task dependency error hidden")
	}
	tasks.err = nil
	delegation.err = errors.New("delegation dependency unavailable")
	if _, err := a.IssueWorkerDelegation(ctx, h, tasks.t, target, "worker-command-0001"); err == nil {
		_ = credentials
		t.Fatal("delegation dependency error hidden")
	}
}
