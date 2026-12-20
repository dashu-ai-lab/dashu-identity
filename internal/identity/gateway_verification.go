package identity

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

const GatewayVerificationOperation = "verifyGatewayToken"

// GatewayVerifierPeer binds a gateway certificate to a deployment audience.
// It does not identify the Worker whose call the gateway is checking.
type GatewayVerifierPeer struct {
	Fingerprint string
	Audience    string
}

type gatewayAudienceKey struct{}
type gatewayCorrelationKey struct{}
type gatewayCorrelation struct{ requestID, traceparent, tracestate string }

var gatewayTraceparent = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

func gatewayRequestCorrelation(r *http.Request) gatewayCorrelation {
	var c gatewayCorrelation
	if ids := r.Header.Values("X-Request-ID"); len(ids) == 1 && identifier.MatchString(ids[0]) {
		c.requestID = ids[0]
	}
	if v := r.Header.Values("traceparent"); len(v) == 1 && gatewayTraceparent.MatchString(v[0]) && v[0][3:35] != strings.Repeat("0", 32) && v[0][36:52] != strings.Repeat("0", 16) {
		c.traceparent = v[0]
		if state := r.Header.Values("tracestate"); len(state) == 1 && len(state[0]) <= 512 {
			c.tracestate = state[0]
		}
	}
	return c
}

// GatewayVerifierAudience returns the audience selected by verified TLS, not by a request header.
func GatewayVerifierAudience(ctx context.Context) string {
	audience, _ := ctx.Value(gatewayAudienceKey{}).(string)
	return audience
}

// GatewayVerificationEndpoint only authenticates the calling gateway. The supplied handler must
// verify the actual Worker, exact target, live task lease and policy as well as the bearer token.
// Never install an identity-facts-only handler on this route.
type GatewayVerificationEndpoint struct {
	model, mcp func(*http.Request, string) bool
	audiences  [2]string
	verify     http.Handler
}

func NewGatewayVerificationEndpoint(model, mcp GatewayVerifierPeer, verify http.Handler) (*GatewayVerificationEndpoint, error) {
	if verify == nil || !identifier.MatchString(model.Audience) || !identifier.MatchString(mcp.Audience) ||
		model.Audience == mcp.Audience || strings.EqualFold(model.Fingerprint, mcp.Fingerprint) {
		return nil, errors.New("invalid gateway verification configuration")
	}
	modelPeer, err := PinnedServicePeer(model.Fingerprint, GatewayVerificationOperation)
	if err != nil {
		return nil, err
	}
	mcpPeer, err := PinnedServicePeer(mcp.Fingerprint, GatewayVerificationOperation)
	if err != nil {
		return nil, err
	}
	return &GatewayVerificationEndpoint{modelPeer, mcpPeer, [2]string{model.Audience, mcp.Audience}, verify}, nil
}

func (e *GatewayVerificationEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if e == nil || e.verify == nil {
		writeJSON(w, 503, 503002, "gateway verification unavailable", nil)
		return
	}
	var audience string
	switch {
	case e.model(r, GatewayVerificationOperation):
		audience = e.audiences[0]
	case e.mcp(r, GatewayVerificationOperation):
		audience = e.audiences[1]
	default:
		writeJSON(w, 403, 403001, "access denied", nil)
		return
	}
	// Correlation is accepted only after the service peer is authenticated.
	c := gatewayRequestCorrelation(r)
	if c.requestID != "" {
		w.Header().Set("X-Request-ID", c.requestID)
	}
	ctx := context.WithValue(r.Context(), gatewayCorrelationKey{}, c)
	e.verify.ServeHTTP(w, r.WithContext(context.WithValue(ctx, gatewayAudienceKey{}, audience)))
}

// GatewayWorkerHolderAuthority resolves a gateway-attested proof reference to the
// current workload. Only the pinned gateway may attest a proof, and only after
// authenticating the original transport. A reference alone or a caller header
// is not evidence. The adapter must reject inactive/cross-audience bindings.
type GatewayWorkerHolderAuthority interface {
	ResolveGatewayWorker(context.Context, string, string) (WorkerHolder, error)
}

type WorkerGatewayInput struct {
	Credential string       `json:"credential_id"`
	Fence      WorkerFence  `json:"binding"`
	Audience   string       `json:"audience"`
	Target     WorkerTarget `json:"target"`
	Proof      string       `json:"holder_proof_ref"`
}

// WorkerGatewayTokenFact contains only verified identity facts, not a permit.
type WorkerGatewayTokenFact struct {
	Delegation, Policy string
	Expires            time.Time
}

// WorkerGatewayTokenAuthority must compare the complete token, exact subject,
// employee, target and current fence, including local expiry and revocation.
// It reads the identity primary on every invocation.
type WorkerGatewayTokenAuthority interface {
	CheckWorkerGatewayToken(context.Context, WorkerHolder, CurrentWorkerTask, WorkerGatewayInput, string) (WorkerGatewayTokenFact, error)
}

type WorkerGatewayDecision struct{ Authorization, Policy string }

// WorkerGatewayPolicy checks current authorization for this exact request and
// verified identity fact; it must return the governance decision reference and
// policy revision, never synthesize them from the credential or cached policy.
// This read-only decision is not quota reservation or permission to send.
type WorkerGatewayPolicy interface {
	CheckWorkerGatewayPolicy(context.Context, WorkerHolder, CurrentWorkerTask, WorkerGatewayInput, WorkerGatewayTokenFact) (WorkerGatewayDecision, error)
}

type workerGatewayResult struct {
	Credential    string       `json:"credential_id"`
	Fence         WorkerFence  `json:"binding"`
	Audience      string       `json:"audience"`
	Target        WorkerTarget `json:"target"`
	Subject       string       `json:"execution_subject_ref"`
	Tenant        string       `json:"tenant_ref"`
	Employee      string       `json:"employee_id"`
	Project       *string      `json:"project_ref"`
	Environment   string       `json:"environment_ref"`
	Lane          string       `json:"lane_key"`
	Authorization string       `json:"authorization_ref"`
	Checked       time.Time    `json:"checked_at"`
	ValidUntil    time.Time    `json:"valid_until"`
}

// NewWorkerGatewayVerification constructs the WORKER/TASK branch only. Other
// execution subjects remain disabled until their own complete checks exist.
func NewWorkerGatewayVerification(holders GatewayWorkerHolderAuthority, tasks WorkerTaskAuthority, tokens WorkerGatewayTokenAuthority, policy WorkerGatewayPolicy) (http.Handler, error) {
	if holders == nil || tasks == nil || tokens == nil || policy == nil {
		return nil, WorkerRuntimeFault(500002)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fail := func(code int) { workerRuntimeFailure(w, WorkerRuntimeFault(code)) }
		audience := GatewayVerifierAudience(r.Context())
		if !runtimeIDs(audience) {
			fail(403001)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.URL.ForceQuery || r.URL.RawQuery != "" {
			fail(400001)
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
			fail(401001)
			return
		}
		token := strings.TrimPrefix(auth[0], "Bearer ")
		if len(token) > 16384 || !runtimeBearer.MatchString(token) {
			fail(401001)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
		var in WorkerGatewayInput
		if err != nil || !workerFields(raw, &in, "credential_id", "binding", "audience", "target", "holder_proof_ref") ||
			!workerNested(raw, "binding", "task_id", "attempt_id", "claim_id", "epoch", "effective_runtime_config_ref") || !workerDeepRef(raw, "binding", "effective_runtime_config_ref") || !workerTargetFields(raw, in.Target.Kind) {
			fail(400001)
			return
		}
		if !runtimeIDs(in.Credential, in.Audience, in.Proof) || !in.Fence.valid() || !in.Target.valid() || in.Target.Config != in.Fence.Config {
			fail(400003)
			return
		}
		if in.Audience != audience {
			fail(403001)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		holder, err := holders.ResolveGatewayWorker(ctx, audience, in.Proof)
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		if !holder.valid() || holder.Proof != in.Proof {
			fail(403001)
			return
		}
		task, err := tasks.ResolveWorkerTask(ctx, holder, in.Fence.WorkerClaim)
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		if !task.matches(holder, in.Fence.WorkerClaim) || task.Fence != in.Fence || !runtimeIDs(task.Employee) || !govProject(task.Project, task.Project) {
			fail(409001)
			return
		}
		if !task.allows(in.Target) {
			fail(403001)
			return
		}
		ctx, stop := context.WithDeadline(ctx, task.Expires)
		defer stop()
		check := func() (WorkerGatewayTokenFact, error) {
			if err := ctx.Err(); err != nil {
				return WorkerGatewayTokenFact{}, err
			}
			return tokens.CheckWorkerGatewayToken(ctx, holder, task, in, token)
		}
		fact, err := check()
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		if !runtimeIDs(fact.Delegation, fact.Policy) || fact.Delegation == task.Bootstrap || !fact.Expires.After(time.Now()) || fact.Expires.After(task.Expires) {
			fail(401001)
			return
		}
		// Isolate the authorized snapshot from adapter-owned slices/pointers.
		policyInput := in
		policyInput.Target.Resources = slices.Clone(in.Target.Resources)
		policyTask := task
		policyTask.MCPResources = slices.Clone(task.MCPResources)
		if task.Project != nil {
			project := *task.Project
			policyTask.Project = &project
		}
		decision, err := policy.CheckWorkerGatewayPolicy(ctx, holder, policyTask, policyInput, fact)
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		if !runtimeIDs(decision.Authorization, decision.Policy) || decision.Policy != fact.Policy {
			fail(403001)
			return
		}
		// Check the current claim again after policy: a reassignment, config
		// replacement or employee change observed here cannot be authorized by
		// an earlier task snapshot. A lease extension alone is harmless.
		latest, err := tasks.ResolveWorkerTask(ctx, holder, in.Fence.WorkerClaim)
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		if !latest.matches(holder, in.Fence.WorkerClaim) || latest.Fence != task.Fence || latest.Employee != task.Employee || !govProject(latest.Project, task.Project) || latest.Bootstrap != task.Bootstrap || latest.Model != task.Model || !slices.Equal(latest.MCPResources, task.MCPResources) || fact.Expires.After(latest.Expires) {
			fail(409001)
			return
		}
		// Resolve the actual holder again, independently of the service bearer.
		// A certificate binding withdrawn during policy evaluation cannot survive
		// via an otherwise still valid issued gateway credential.
		latestHolder, err := holders.ResolveGatewayWorker(ctx, audience, in.Proof)
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		if latestHolder != holder {
			fail(403001)
			return
		}
		// Re-read identity facts after policy, so a withdrawal committed during
		// the policy lookup cannot turn into a positive response. Cross-service
		// checks are not a distributed lock; the gateway must recheck before send.
		current, err := check()
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		now := time.Now().UTC()
		if ctx.Err() != nil || !task.Expires.After(now) || !current.Expires.After(now) || current.Delegation != fact.Delegation || current.Policy != fact.Policy || !current.Expires.Equal(fact.Expires) {
			fail(409001)
			return
		}
		writeJSON(w, 200, 0, "success", workerGatewayResult{Credential: in.Credential, Fence: task.Fence, Audience: audience, Target: in.Target,
			Subject: holder.Instance, Tenant: holder.Tenant, Employee: task.Employee, Project: task.Project, Environment: holder.Environment,
			Lane: holder.Lane, Authorization: decision.Authorization, Checked: now, ValidUntil: now})
	}), nil
}
