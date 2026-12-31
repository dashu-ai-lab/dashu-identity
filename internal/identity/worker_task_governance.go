package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"time"
)

type WorkerReadAudience string

const (
	WorkerTaskRecovery WorkerReadAudience = "taskRecovery"
	WorkerRuntimeRead  WorkerReadAudience = "runtimeRead"
)

// The deployment credential authority must bind each read credential to the
// verified holder and exact claim. No inbound bearer or caller headers are forwarded.
type WorkerReadCredentialSource interface {
	WorkerReadBearer(context.Context, WorkerReadAudience, WorkerHolder, WorkerClaim) (string, error)
}

type GovernanceWorkerTasks struct {
	origin      string
	http        *http.Client
	credentials WorkerReadCredentialSource
}

func NewGovernanceWorkerTasks(origin string, ca []byte, cert tls.Certificate, credentials WorkerReadCredentialSource) (*GovernanceWorkerTasks, error) {
	if credentials == nil {
		return nil, WorkerRuntimeFault(500002)
	}
	client, e := governanceWorkerClient(origin, ca, cert)
	if e != nil {
		return nil, e
	}
	return &GovernanceWorkerTasks{origin, client, credentials}, nil
}

func governanceWorkerClient(origin string, ca []byte, cert tls.Certificate) (*http.Client, error) {
	u, e := url.Parse(origin)
	roots := x509.NewCertPool()
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host || len(cert.Certificate) == 0 || cert.PrivateKey == nil || !roots.AppendCertsFromPEM(ca) {
		return nil, WorkerRuntimeFault(500002)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 4 * time.Second}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// Relay the authenticated synchronous gateway correlation. This is propagation,
// not a claim of span recording; tracing instrumentation can create child spans.
func governanceCorrelation(req *http.Request, fallback string) string {
	c, _ := req.Context().Value(gatewayCorrelationKey{}).(gatewayCorrelation)
	if c.requestID != "" {
		fallback = c.requestID
	}
	if c.traceparent != "" {
		req.Header.Set("traceparent", c.traceparent)
		if c.tracestate != "" {
			req.Header.Set("tracestate", c.tracestate)
		}
	}
	req.Header.Set("X-Request-ID", fallback)
	return fallback
}

func (a *GovernanceWorkerTasks) get(ctx context.Context, audience WorkerReadAudience, h WorkerHolder, c WorkerClaim, path string, q url.Values) (json.RawMessage, error) {
	token, e := a.credentials.WorkerReadBearer(ctx, audience, h, c)
	if e != nil || len(token) > 8192 || !runtimeBearer.MatchString(token) {
		return nil, WorkerRuntimeFault(503002)
	}
	var requestID [16]byte
	if _, e = rand.Read(requestID[:]); e != nil {
		return nil, WorkerRuntimeFault(503002)
	}
	rid := hex.EncodeToString(requestID[:])
	req, e := http.NewRequestWithContext(ctx, "GET", a.origin+path+"?"+q.Encode(), nil)
	if e != nil {
		return nil, WorkerRuntimeFault(503002)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	rid = governanceCorrelation(req, rid)
	req.Header.Set("Accept", "application/json")
	return governanceWorkerResponse(a.http, req, rid)
}

func governanceWorkerResponse(client *http.Client, req *http.Request, rid string) (json.RawMessage, error) {
	res, e := client.Do(req)
	if e != nil {
		if errors.Is(e, context.DeadlineExceeded) {
			return nil, WorkerRuntimeFault(504001)
		}
		return nil, WorkerRuntimeFault(503002)
	}
	defer res.Body.Close()
	ids, cache := res.Header.Values("X-Request-ID"), res.Header.Values("Cache-Control")
	media, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(ids) != 1 || ids[0] != rid || len(cache) != 1 || cache[0] != "no-store" {
		return nil, WorkerRuntimeFault(503002)
	}
	body, e := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if e != nil || len(body) > 1<<20 {
		return nil, WorkerRuntimeFault(503002)
	}
	var envelope struct {
		Code    *int            `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if !workerFields(body, &envelope, "code", "message", "data") || envelope.Code == nil || envelope.Message == "" {
		return nil, WorkerRuntimeFault(503002)
	}
	if res.StatusCode == 200 && *envelope.Code == 0 && envelope.Message == "success" && string(envelope.Data) != "null" {
		return envelope.Data, nil
	}
	if res.StatusCode != 200 && *envelope.Code/1000 == res.StatusCode && string(envelope.Data) == "null" {
		switch *envelope.Code {
		case 403001, 404001, 409001, 504001:
			return nil, WorkerRuntimeFault(*envelope.Code)
		}
	}
	return nil, WorkerRuntimeFault(503002)
}

type governanceWorkerBinding struct {
	WorkerClaim
	Config      WorkerRef `json:"effective_runtime_config_ref"`
	Tenant      string    `json:"tenant_ref"`
	Environment string    `json:"environment_ref"`
	Lane        string    `json:"lane_key"`
	Instance    string    `json:"worker_ref"`
	Mode        string    `json:"execution_mode"`
	Bootstrap   string    `json:"delegation_ref"`
	Employee    string    `json:"employee_id"`
	Project     *string   `json:"project_ref"`
	Expires     time.Time `json:"expires_at"`
}
type governanceWorkerConfig struct {
	Ref            WorkerRef         `json:"effective_runtime_config_ref"`
	Base           WorkerRef         `json:"base_runtime_config_ref"`
	Model          WorkerRef         `json:"model_resource_ref"`
	LogicalModel   string            `json:"logical_model_id"`
	Resources      []json.RawMessage `json:"runtime_resources"`
	Dependencies   []json.RawMessage `json:"dependency_refs"`
	Fences         []json.RawMessage `json:"binding_fences"`
	Engine         string            `json:"engine"`
	Mode           string            `json:"execution_mode"`
	Project        *string           `json:"project_ref"`
	Environment    string            `json:"environment_ref"`
	Lane           string            `json:"lane_key"`
	Generation     string            `json:"binding_generation_ref"`
	PreviewExpires time.Time         `json:"preview_expires_at"`
}

func govRef(raw []byte, r *WorkerRef) bool {
	return workerFields(raw, r, "id", "version_id", "digest") && r.valid()
}
func govPathID(v string) bool { return runtimeIDs(v) && v != "." && v != ".." }
func govProject(a, b *string) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && runtimeIDs(*a) && *a == *b)
}

func (a *GovernanceWorkerTasks) ResolveWorkerTask(ctx context.Context, h WorkerHolder, c WorkerClaim) (CurrentWorkerTask, error) {
	bad := WorkerRuntimeFault(503002)
	mismatch := WorkerRuntimeFault(409001)
	if !h.valid() || !c.valid() || !govPathID(c.Task) || !govPathID(c.Attempt) {
		return CurrentWorkerTask{}, mismatch
	}
	epoch := strconv.FormatInt(c.Epoch, 10)
	braw, e := a.get(ctx, WorkerTaskRecovery, h, c, "/internal/v1/tasks/"+c.Task+"/attempts/"+c.Attempt+"/execution-binding", url.Values{"claim_id": {c.Claim}, "epoch": {epoch}})
	if e != nil {
		return CurrentWorkerTask{}, e
	}
	var b governanceWorkerBinding
	if !workerFields(braw, &b, "task_id", "attempt_id", "claim_id", "epoch", "effective_runtime_config_ref", "tenant_ref", "environment_ref", "lane_key", "worker_ref", "execution_mode", "delegation_ref", "employee_id", "project_ref", "expires_at") || !workerNested(braw, "effective_runtime_config_ref", "id", "version_id", "digest") {
		return CurrentWorkerTask{}, bad
	}
	if b.WorkerClaim != c || b.Mode != "BACKGROUND" || b.Tenant != h.Tenant || b.Environment != h.Environment || b.Lane != h.Lane || b.Instance != h.Instance || !runtimeIDs(b.Bootstrap, b.Employee) || !govProject(b.Project, b.Project) || !b.Config.valid() || !govPathID(b.Config.ID) || !govPathID(b.Config.Version) || !b.Expires.After(time.Now()) {
		return CurrentWorkerTask{}, mismatch
	}
	deadline, stop := context.WithDeadline(ctx, b.Expires)
	defer stop()
	raw, e := a.get(deadline, WorkerRuntimeRead, h, c, "/internal/v1/runtime-configs/"+b.Config.ID+"/versions/"+b.Config.Version, url.Values{"phase": {"EXECUTE"}, "digest": {b.Config.Digest}, "task_id": {c.Task}, "attempt_id": {c.Attempt}, "claim_id": {c.Claim}, "epoch": {epoch}})
	if e != nil {
		return CurrentWorkerTask{}, e
	}
	var v governanceWorkerConfig
	keys := []string{"effective_runtime_config_ref", "base_runtime_config_ref", "model_resource_ref", "logical_model_id", "runtime_resources", "dependency_refs", "binding_fences", "engine", "execution_mode", "project_ref", "environment_ref", "lane_key", "binding_generation_ref", "preview_expires_at"}
	// Governance includes the locked plan for v2 configurations. Identity
	// only consumes the authorization projection; the Worker validates the full plan.
	var configFields map[string]json.RawMessage
	if json.Unmarshal(raw, &configFields) != nil {
		return CurrentWorkerTask{}, bad
	}
	if plan, present := configFields["harness_plan"]; present {
		var version struct {
			Schema int `json:"schema_version"`
		}
		if !workerFields(plan, &version, "schema_version", "runtime_profile_ref", "platform_prompt_ref",
			"enterprise_template_ref", "template_vars", "builtin_tool_keys", "artifact_fences") || version.Schema != 1 {
			return CurrentWorkerTask{}, bad
		}
		keys = append(keys, "harness_plan")
	}
	if !workerFields(raw, &v, keys...) {
		return CurrentWorkerTask{}, bad
	}
	for _, k := range keys[:3] {
		if !workerNested(raw, k, "id", "version_id", "digest") {
			return CurrentWorkerTask{}, bad
		}
	}
	if v.Ref != b.Config || !v.Base.valid() || !v.Model.valid() || !runtimeIDs(v.LogicalModel, v.Generation) || v.Engine != "HARNESS" || v.Mode != b.Mode || v.Environment != b.Environment || v.Lane != b.Lane || !govProject(v.Project, b.Project) || v.PreviewExpires.IsZero() {
		return CurrentWorkerTask{}, mismatch
	}
	mcp, ok := v.resourceScope()
	if !ok {
		return CurrentWorkerTask{}, bad
	}
	if deadline.Err() != nil || !b.Expires.After(time.Now()) {
		return CurrentWorkerTask{}, mismatch
	}
	return CurrentWorkerTask{Tenant: b.Tenant, Environment: b.Environment, Lane: b.Lane, Instance: b.Instance, Mode: b.Mode, Bootstrap: b.Bootstrap, Fence: WorkerFence{c, b.Config}, Employee: b.Employee, Project: b.Project, Expires: b.Expires, Model: v.Model, MCPResources: mcp}, nil
}

func (v governanceWorkerConfig) resourceScope() ([]string, bool) {
	if v.Resources == nil || v.Dependencies == nil || len(v.Resources) > 100 || len(v.Dependencies) > 100 || len(v.Fences) > 201 {
		return nil, false
	}
	refs := map[string]WorkerRef{v.Model.ID: v.Model}
	add := func(r WorkerRef) bool {
		if old, ok := refs[r.ID]; ok && old != r {
			return false
		}
		refs[r.ID] = r
		return true
	}
	mcp := []string{}
	selected := map[string]bool{}
	for _, raw := range v.Resources {
		var s struct {
			Kind  string    `json:"kind"`
			Ref   WorkerRef `json:"resource_ref"`
			Tools []string  `json:"tool_keys"`
		}
		if !workerFields(raw, &s, "kind", "resource_ref", "tool_keys") || !workerNested(raw, "resource_ref", "id", "version_id", "digest") || !s.Ref.valid() || !add(s.Ref) || selected[s.Ref.ID] || s.Tools == nil || len(s.Tools) > 100 {
			return nil, false
		}
		selected[s.Ref.ID] = true
		switch s.Kind {
		case "MCP":
			if len(s.Tools) == 0 {
				return nil, false
			}
			seen := map[string]bool{}
			for _, tool := range s.Tools {
				if !runtimeIDs(tool) || seen[tool] {
					return nil, false
				}
				seen[tool] = true
			}
			mcp = append(mcp, s.Ref.ID)
		case "SKILL", "PLUGIN":
			if len(s.Tools) != 0 {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	for _, raw := range v.Dependencies {
		var ref WorkerRef
		if !govRef(raw, &ref) || !add(ref) {
			return nil, false
		}
	}
	for _, raw := range v.Fences {
		var f struct {
			Ref        WorkerRef `json:"resource_ref"`
			Binding    string    `json:"binding_id"`
			Generation int64     `json:"generation"`
		}
		if !workerFields(raw, &f, "resource_ref", "binding_id", "generation") || !workerNested(raw, "resource_ref", "id", "version_id", "digest") || !f.Ref.valid() || refs[f.Ref.ID] != f.Ref || !runtimeIDs(f.Binding) || f.Generation < 1 || f.Generation > maxRuntimeEpoch {
			return nil, false
		}
		delete(refs, f.Ref.ID)
	}
	return mcp, len(refs) == 0
}

// GovernanceGatewayPolicy uses a dedicated identity service certificate. It
// forwards verified facts only, never the original gateway or Worker bearer.
type GovernanceGatewayPolicy struct {
	origin string
	http   *http.Client
}

func NewGovernanceGatewayPolicy(origin string, ca []byte, cert tls.Certificate) (*GovernanceGatewayPolicy, error) {
	client, e := governanceWorkerClient(origin, ca, cert)
	if e != nil {
		return nil, e
	}
	return &GovernanceGatewayPolicy{origin, client}, nil
}
func (a *GovernanceGatewayPolicy) CheckWorkerGatewayPolicy(ctx context.Context, h WorkerHolder, t CurrentWorkerTask, in WorkerGatewayInput, f WorkerGatewayTokenFact) (WorkerGatewayDecision, error) {
	bad := WorkerRuntimeFault(503002)
	if a == nil || a.http == nil {
		return WorkerGatewayDecision{}, bad
	}
	if !h.valid() || !t.matches(h, in.Fence.WorkerClaim) || t.Fence != in.Fence || !t.allows(in.Target) || !runtimeIDs(t.Employee, in.Audience, in.Credential, f.Delegation, f.Policy) || !govProject(t.Project, t.Project) || in.Proof != h.Proof || f.Delegation == t.Bootstrap || !f.Expires.After(time.Now()) || f.Expires.After(t.Expires) {
		return WorkerGatewayDecision{}, WorkerRuntimeFault(403001)
	}
	return a.authorize(ctx, h, t, in.Target, in.Audience, "", in.Credential, f.Delegation, f.Policy, f.Expires)
}

// GovernanceWorkerExecutionPolicy reuses the pinned Identity-to-Governance channel.
// Audience comes from deployment, not the Worker request or a fabricated credential.
type GovernanceWorkerExecutionPolicy struct {
	client   *GovernanceGatewayPolicy
	audience string
}

func NewGovernanceWorkerExecutionPolicy(
	origin string, ca []byte, cert tls.Certificate, audience string,
) (*GovernanceWorkerExecutionPolicy, error) {
	if !runtimeIDs(audience) {
		return nil, WorkerRuntimeFault(503002)
	}
	client, err := NewGovernanceGatewayPolicy(origin, ca, cert)
	if err != nil {
		return nil, err
	}
	return &GovernanceWorkerExecutionPolicy{client, audience}, nil
}

func (a *GovernanceWorkerExecutionPolicy) AuthorizeWorkerTarget(
	ctx context.Context, h WorkerHolder, t CurrentWorkerTask, check WorkerPolicyCheck,
) (WorkerPolicyDecision, error) {
	if a == nil || a.client == nil {
		return WorkerPolicyDecision{}, WorkerRuntimeFault(503002)
	}
	if !h.valid() || !t.matches(h, t.Fence.WorkerClaim) || !t.allows(check.Target) ||
		check.Target.Kind != runtimeModel || len(t.MCPResources) != 0 || !runtimeIDs(t.Employee) ||
		!govProject(t.Project, t.Project) || !validWorkerPolicyCheck(check, t.Bootstrap) {
		return WorkerPolicyDecision{}, WorkerRuntimeFault(403001)
	}
	d, err := a.client.authorize(ctx, h, t, check.Target, a.audience, check.Mode,
		check.PriorCredential, check.Delegation, check.ExpectedRevision, t.Expires)
	return WorkerPolicyDecision{AuthorizationRef: d.Authorization, Revision: d.Policy}, err
}

func validWorkerPolicyCheck(c WorkerPolicyCheck, bootstrap string) bool {
	if c.Mode == workerPolicyIssue {
		return c.Delegation == "" && c.ExpectedRevision == "" && c.PriorCredential == ""
	}
	if !runtimeIDs(c.Delegation, c.ExpectedRevision) || c.Delegation == bootstrap {
		return false
	}
	return (c.Mode == "EXCHANGE" && c.PriorCredential == "") ||
		(c.Mode == "RENEW" && runtimeIDs(c.PriorCredential))
}

func (a *GovernanceGatewayPolicy) authorize(
	ctx context.Context, h WorkerHolder, t CurrentWorkerTask, target WorkerTarget,
	audience, phase, credential, delegation, revision string, expires time.Time,
) (WorkerGatewayDecision, error) {
	input := map[string]any{
		"tenant_ref": h.Tenant, "environment_ref": h.Environment, "lane_key": h.Lane,
		"worker_ref": h.Instance, "holder_proof_ref": h.Proof, "employee_id": t.Employee, "project_ref": t.Project,
		"task_id": t.Fence.Task, "attempt_id": t.Fence.Attempt, "claim_id": t.Fence.Claim, "epoch": t.Fence.Epoch,
		"effective_runtime_config_ref": t.Fence.Config, "target_kind": target.Kind,
		"resource_ids": append([]string{}, target.Resources...), "audience": audience,
		"credential_id": credential, "delegation_ref": delegation, "expected_policy_revision": revision,
	}
	if phase != "" {
		input["phase"] = phase
	}
	return a.checkDecision(ctx, input, revision, expires)
}

func (a *GovernanceGatewayPolicy) checkDecision(
	ctx context.Context, input map[string]any, revision string, expires time.Time,
) (WorkerGatewayDecision, error) {
	bad := WorkerRuntimeFault(503002)
	body, e := json.Marshal(input)
	if e != nil {
		return WorkerGatewayDecision{}, bad
	}
	var requestID [16]byte
	if _, e = rand.Read(requestID[:]); e != nil {
		return WorkerGatewayDecision{}, bad
	}
	rid := hex.EncodeToString(requestID[:])
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, a.origin+"/internal/v1/worker-runtime-authorizations", bytes.NewReader(body))
	if e != nil {
		return WorkerGatewayDecision{}, bad
	}
	rid = governanceCorrelation(req, rid)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	data, e := governanceWorkerResponse(a.http, req, rid)
	if e != nil {
		return WorkerGatewayDecision{}, e
	}
	var result struct {
		Request       json.RawMessage `json:"request"`
		Authorization string          `json:"authorization_ref"`
		Policy        string          `json:"policy_revision"`
	}
	if !workerFields(data, &result, "request", "authorization_ref", "policy_revision") || !runtimeIDs(result.Authorization, result.Policy) {
		return WorkerGatewayDecision{}, bad
	}
	// Validate the complete echoed request, including nested config keys, null
	// project, resource order, credential and expected revision. No positive cache.
	keys := make([]string, 0, len(input))
	for k := range input {
		keys = append(keys, k)
	}
	if _, ok := workerObject(result.Request, keys...); !ok || !workerNested(result.Request, "effective_runtime_config_ref", "id", "version_id", "digest") {
		return WorkerGatewayDecision{}, bad
	}
	var want, got any
	d1, d2 := json.NewDecoder(bytes.NewReader(body)), json.NewDecoder(bytes.NewReader(result.Request))
	d1.UseNumber()
	d2.UseNumber()
	if d1.Decode(&want) != nil || d2.Decode(&got) != nil || !reflect.DeepEqual(want, got) {
		return WorkerGatewayDecision{}, bad
	}
	if revision != "" && result.Policy != revision {
		return WorkerGatewayDecision{}, WorkerRuntimeFault(403001)
	}
	if ctx.Err() != nil || !expires.After(time.Now()) {
		return WorkerGatewayDecision{}, WorkerRuntimeFault(409001)
	}
	return WorkerGatewayDecision{Authorization: result.Authorization, Policy: result.Policy}, nil
}

var _ WorkerGatewayPolicy = (*GovernanceGatewayPolicy)(nil)
var _ WorkerExecutionPolicy = (*GovernanceWorkerExecutionPolicy)(nil)
var _ WorkerTaskAuthority = (*GovernanceWorkerTasks)(nil)
