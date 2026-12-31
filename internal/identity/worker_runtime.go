package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const (
	WorkerIssueOperation    = "issueRuntimeDelegation"
	WorkerExchangeOperation = "exchangeWorkloadGatewayToken"
	runtimeModel            = "MODEL_GATEWAY"
	runtimeMCP              = "MCP_GATEWAY"
	maxRuntimeEpoch         = 9007199254740991
)

// WorkerRuntimeFault is a registered contract code. Internal error details
// and dependency messages are never copied to the response.
type WorkerRuntimeFault int

func (f WorkerRuntimeFault) Error() string { return "worker runtime authority rejected request" }

var (
	runtimeDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	runtimeBearer = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
)

// WorkerHolder comes only from verified service credentials and channel proof.
// Proof is a stable binding reference, not bearer material nor a forwarded header.
type WorkerHolder struct{ Tenant, Environment, Lane, Instance, Proof string }

func (h WorkerHolder) valid() bool {
	return runtimeIDs(h.Tenant, h.Environment, h.Lane, h.Instance, h.Proof)
}

type WorkerRef struct {
	ID      string `json:"id"`
	Version string `json:"version_id"`
	Digest  string `json:"digest"`
}

func (r WorkerRef) valid() bool {
	return runtimeIDs(r.ID, r.Version) && runtimeDigest.MatchString(r.Digest)
}

type WorkerClaim struct {
	Task    string `json:"task_id"`
	Attempt string `json:"attempt_id"`
	Claim   string `json:"claim_id"`
	Epoch   int64  `json:"epoch"`
}

func (c WorkerClaim) valid() bool {
	return runtimeIDs(c.Task, c.Attempt, c.Claim) && c.Epoch >= 1 && c.Epoch <= maxRuntimeEpoch
}

type WorkerContext struct {
	Kind string `json:"kind"`
	WorkerClaim
}
type WorkerFence struct {
	WorkerClaim
	Config WorkerRef `json:"effective_runtime_config_ref"`
}

func (f WorkerFence) valid() bool { return f.WorkerClaim.valid() && f.Config.valid() }

type WorkerTarget struct {
	Kind      string    `json:"kind"`
	Config    WorkerRef `json:"runtime_config_ref"`
	Resources []string  `json:"resource_ids,omitempty"`
}

func (t WorkerTarget) valid() bool {
	if !t.Config.valid() {
		return false
	}
	switch t.Kind {
	case runtimeModel:
		return t.Resources == nil
	case runtimeMCP:
		if len(t.Resources) < 1 || len(t.Resources) > 100 {
			return false
		}
		seen := map[string]bool{}
		for _, r := range t.Resources {
			if !runtimeIDs(r) || seen[r] {
				return false
			}
			seen[r] = true
		}
		return true
	default:
		return false
	}
}
func sameWorkerTarget(a, b WorkerTarget) bool {
	return a.valid() && b.valid() && a.Config == b.Config && a.Kind == b.Kind && slices.Equal(a.Resources, b.Resources)
}

// CurrentWorkerTask is the combined live execution binding and EXECUTE config.
// It must be resolved by the authority for the exact holder and claim on every
// request (including original-key replay); preview expiry is not a lease.
type CurrentWorkerTask struct {
	Tenant, Environment, Lane, Instance, Mode, Bootstrap string
	Fence                                                WorkerFence
	Employee                                             string
	Project                                              *string
	Expires                                              time.Time
	Model                                                WorkerRef
	MCPResources                                         []string
}

func (t CurrentWorkerTask) matches(h WorkerHolder, c WorkerClaim) bool {
	return t.Mode == "BACKGROUND" && t.Tenant == h.Tenant && t.Environment == h.Environment && t.Lane == h.Lane && t.Instance == h.Instance && t.Fence.WorkerClaim == c && t.Fence.Config.valid() && runtimeIDs(t.Bootstrap) && t.Model.valid() && t.Expires.After(time.Now())
}
func (t CurrentWorkerTask) allows(target WorkerTarget) bool {
	if !target.valid() || target.Config != t.Fence.Config {
		return false
	}
	for _, r := range target.Resources {
		if !slices.Contains(t.MCPResources, r) {
			return false
		}
	}
	return true
}

type WorkerDelegationReceipt struct {
	Ref         string        `json:"delegation_ref"`
	Subject     string        `json:"execution_subject"`
	Audience    string        `json:"audience"`
	Environment string        `json:"environment_ref"`
	Context     WorkerContext `json:"context"`
	Target      WorkerTarget  `json:"target"`
	Models      []WorkerRef   `json:"model_refs"`
	Expires     time.Time     `json:"expires_at"`
	Policy      string        `json:"policy_revision"`
}

func (v WorkerDelegationReceipt) matches(task CurrentWorkerTask, target WorkerTarget) bool {
	models := len(v.Models) == 1 && v.Models[0] == task.Model
	if target.Kind == runtimeMCP {
		models = v.Models != nil && len(v.Models) == 0
	}
	return runtimeIDs(v.Ref, v.Audience, v.Policy) && v.Ref != task.Bootstrap && v.Subject == "WORKER" && v.Environment == task.Environment && v.Context == (WorkerContext{"TASK", task.Fence.WorkerClaim}) && sameWorkerTarget(v.Target, target) && models && v.Expires.After(time.Now()) && !v.Expires.After(task.Expires)
}

type WorkerExchangeInput struct {
	Fence      WorkerFence `json:"binding"`
	Delegation string      `json:"delegation_ref"`
	Mode       string      `json:"mode"`
	Prior      *string     `json:"prior_credential_id"`
}
type WorkerCredentialReceipt struct {
	ID       string       `json:"credential_id"`
	Token    string       `json:"access_token"`
	Type     string       `json:"token_type"`
	Audience string       `json:"audience"`
	Target   WorkerTarget `json:"target"`
	Expires  time.Time    `json:"expires_at"`
	Fence    WorkerFence  `json:"binding"`
}

func (WorkerCredentialReceipt) String() string     { return "[worker credential redacted]" }
func (v WorkerCredentialReceipt) GoString() string { return v.String() }

// WorkerRuntimeAuthority must bind authenticated holder proof, target audience,
// current permissions and original-key/idempotency to durable issuance. Redeem
// checks withdrawal and prior credential in the same authoritative decision;
// do not implement this interface using a database write alone or a cached policy.
// Redeem also returns the verified, active delegation behind the credential;
// the HTTP boundary checks the two receipts before disclosing any token.
type WorkerRuntimeAuthority interface {
	AuthenticateWorkerRuntime(*http.Request, string) (WorkerHolder, error)
	CurrentWorkerTask(context.Context, WorkerHolder, WorkerClaim) (CurrentWorkerTask, error)
	IssueWorkerDelegation(context.Context, WorkerHolder, CurrentWorkerTask, WorkerTarget, string) (WorkerDelegationReceipt, error)
	RedeemWorkerDelegation(context.Context, WorkerHolder, CurrentWorkerTask, WorkerExchangeInput, string) (WorkerCredentialReceipt, WorkerDelegationReceipt, error)
}

// NewWorkerRuntimeHandler composes the dedicated Worker issuance and exchange
// surface. The host must install it on a separate TLS 1.3 listener that verifies
// client certificates. It does not mount routes on the default Identity server.
func NewWorkerRuntimeHandler(chain WorkerAuthorityChain, maxTTL time.Duration) (http.Handler, error) {
	if err := chain.Validate(); err != nil {
		return nil, err
	}
	ops, err := WorkerRuntimeOperations(chain, maxTTL)
	if err != nil {
		return nil, err
	}
	h := NewHandler(Options{Operations: ops, Internal: func(r *http.Request, op string) bool {
		return ops[op] != nil && workerPeerCertificate(r.TLS, time.Now()) != nil
	}})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case Internal + "/runtime-delegations", Internal + "/gateway-token-exchanges":
			h.ServeHTTP(w, r)
		default:
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusNotFound, 404001, "not found", nil)
		}
	}), nil
}

// WorkerRuntimeOperations only builds opt-in WORKER/TASK adapters. It does not
// replace native or Dify adapters, wire production identity or mint credentials.
func WorkerRuntimeOperations(authority WorkerRuntimeAuthority, maxTTL time.Duration) (map[string]http.Handler, error) {
	if authority == nil || maxTTL <= 0 || maxTTL > 5*time.Minute {
		return nil, WorkerRuntimeFault(500002)
	}
	handler := func(op string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			h, e := authority.AuthenticateWorkerRuntime(r, op)
			if e != nil {
				workerRuntimeFailure(w, e)
				return
			}
			if !h.valid() {
				workerRuntimeFailure(w, WorkerRuntimeFault(401001))
				return
			}
			key, body, code := readWorkerRuntimeRequest(w, r)
			if code != 0 {
				workerRuntimeFailure(w, WorkerRuntimeFault(code))
				return
			}
			var claim WorkerClaim
			var target WorkerTarget
			var exchange WorkerExchangeInput
			switch op {
			case WorkerIssueOperation:
				var req struct {
					Subject string        `json:"execution_subject"`
					Context WorkerContext `json:"context"`
					Target  WorkerTarget  `json:"target"`
				}
				if !workerFields(body, &req, "execution_subject", "context", "target") || !workerNested(body, "context", "kind", "task_id", "attempt_id", "claim_id", "epoch") || !workerTargetFields(body, req.Target.Kind) {
					workerRuntimeFailure(w, WorkerRuntimeFault(400001))
					return
				}
				if req.Subject != "WORKER" || req.Context.Kind != "TASK" {
					workerRuntimeFailure(w, WorkerRuntimeFault(403001))
					return
				}
				claim, target = req.Context.WorkerClaim, req.Target
				if !target.valid() {
					workerRuntimeFailure(w, WorkerRuntimeFault(400003))
					return
				}
			case WorkerExchangeOperation:
				if !workerFields(body, &exchange, "binding", "delegation_ref", "mode", "prior_credential_id") || !workerNested(body, "binding", "task_id", "attempt_id", "claim_id", "epoch", "effective_runtime_config_ref") || !workerDeepRef(body, "binding", "effective_runtime_config_ref") {
					workerRuntimeFailure(w, WorkerRuntimeFault(400001))
					return
				}
				if !runtimeIDs(exchange.Delegation) || !exchange.Fence.Config.valid() || (exchange.Mode != "EXCHANGE" && exchange.Mode != "RENEW") || (exchange.Mode == "RENEW") != (exchange.Prior != nil) || (exchange.Prior != nil && !runtimeIDs(*exchange.Prior)) {
					workerRuntimeFailure(w, WorkerRuntimeFault(400003))
					return
				}
				claim = exchange.Fence.WorkerClaim
			}
			if !claim.valid() {
				workerRuntimeFailure(w, WorkerRuntimeFault(400003))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			current, e := authority.CurrentWorkerTask(ctx, h, claim)
			if e != nil {
				workerRuntimeFailure(w, e)
				return
			}
			if !current.matches(h, claim) {
				workerRuntimeFailure(w, WorkerRuntimeFault(409001))
				return
			}
			ctx, stop := context.WithDeadline(ctx, current.Expires)
			defer stop()
			if ctx.Err() != nil {
				workerRuntimeFailure(w, ctx.Err())
				return
			}
			if op == WorkerIssueOperation {
				if !current.allows(target) {
					workerRuntimeFailure(w, WorkerRuntimeFault(403001))
					return
				}
				v, e := authority.IssueWorkerDelegation(ctx, h, current, target, key)
				if e != nil {
					workerRuntimeFailure(w, e)
					return
				}
				if ctx.Err() != nil {
					workerRuntimeFailure(w, ctx.Err())
					return
				}
				if !v.matches(current, target) {
					workerRuntimeFailure(w, WorkerRuntimeFault(500001))
					return
				}
				writeJSON(w, 200, 0, "success", v)
				return
			}
			if exchange.Fence != current.Fence || exchange.Delegation == current.Bootstrap {
				workerRuntimeFailure(w, WorkerRuntimeFault(409001))
				return
			}
			c, d, e := authority.RedeemWorkerDelegation(ctx, h, current, exchange, key)
			if e != nil {
				workerRuntimeFailure(w, e)
				return
			}
			if ctx.Err() != nil {
				workerRuntimeFailure(w, ctx.Err())
				return
			}
			now := time.Now()
			if d.Ref != exchange.Delegation || !current.allows(d.Target) || !d.matches(current, d.Target) || !runtimeIDs(c.ID) || (exchange.Prior != nil && c.ID == *exchange.Prior) || c.Type != "Bearer" || len(c.Token) > 16384 || !runtimeBearer.MatchString(c.Token) || c.Fence != current.Fence || c.Audience != d.Audience || !sameWorkerTarget(c.Target, d.Target) || !c.Expires.After(now) || c.Expires.After(d.Expires) || c.Expires.After(now.Add(maxTTL)) {
				workerRuntimeFailure(w, WorkerRuntimeFault(500001))
				return
			}
			writeJSON(w, 200, 0, "success", c)
		})
	}
	return map[string]http.Handler{WorkerIssueOperation: handler(WorkerIssueOperation), WorkerExchangeOperation: handler(WorkerExchangeOperation)}, nil
}

func runtimeIDs(values ...string) bool {
	for _, v := range values {
		if !identifier.MatchString(v) {
			return false
		}
	}
	return true
}

func workerRuntimeFailure(w http.ResponseWriter, err error) {
	var fault WorkerRuntimeFault
	if !errors.As(err, &fault) {
		fault = 503002
		if errors.Is(err, context.DeadlineExceeded) {
			fault = 504001
		}
		if errors.Is(err, ErrRequestMismatch) {
			fault = 409002
		}
	}
	switch fault {
	case 400001, 400002, 400003, 401001, 401002, 403001, 404001, 409001, 409002, 429001, 500001, 500002, 503002, 503003, 503004, 504001:
	default:
		fault = 503002
	}
	writeJSON(w, int(fault)/1000, int(fault), fault.Error(), nil)
}

func readWorkerRuntimeRequest(w http.ResponseWriter, r *http.Request) (string, []byte, int) {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.ForceQuery || r.URL.RawQuery != "" || e != nil || media != "application/json" {
		return "", nil, 400001
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) == 0 || (len(keys) == 1 && keys[0] == "") {
		return "", nil, 400002
	}
	if len(keys) != 1 || !idemKey.MatchString(keys[0]) {
		return "", nil, 400003
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if e != nil {
		return "", nil, 400001
	}
	return keys[0], raw, 0
}

// Parse each object with exact field names and reject duplicates (including
// nested objects), case aliases, missing members, and trailing JSON values.
func workerObject(raw []byte, keys ...string) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if v, e := d.Token(); e != nil || v != json.Delim('{') {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		v, e := d.Token()
		k, ok := v.(string)
		if e != nil || !ok || !slices.Contains(keys, k) || out[k] != nil {
			return nil, false
		}
		var next json.RawMessage
		if d.Decode(&next) != nil {
			return nil, false
		}
		out[k] = next
	}
	if _, e := d.Token(); e != nil {
		return nil, false
	}
	if _, e := d.Token(); e != io.EOF || len(out) != len(keys) {
		return nil, false
	}
	return out, true
}
func workerFields(raw []byte, v any, fields ...string) bool {
	_, ok := workerObject(raw, fields...)
	return ok && json.Unmarshal(raw, v) == nil
}
func workerNested(raw []byte, field string, fields ...string) bool {
	var all map[string]json.RawMessage
	if json.Unmarshal(raw, &all) != nil {
		return false
	}
	_, ok := workerObject(all[field], fields...)
	return ok
}
func workerDeepRef(raw []byte, parent, child string) bool {
	var all map[string]json.RawMessage
	return json.Unmarshal(raw, &all) == nil && workerNested(all[parent], child, "id", "version_id", "digest")
}
func workerTargetFields(raw []byte, kind string) bool {
	fields := []string{"kind", "runtime_config_ref"}
	if kind == runtimeMCP {
		fields = append(fields, "resource_ids")
	}
	return workerNested(raw, "target", fields...) && workerDeepRef(raw, "target", "runtime_config_ref")
}
