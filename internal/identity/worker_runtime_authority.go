package identity

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"time"
)

// WorkerHolderVerifier is the only component allowed to turn a workload
// credential and channel proof into a holder. It must reject employee tokens,
// forwarded identity headers and an unproven worker instance.
type WorkerHolderVerifier interface {
	AuthenticateWorker(context.Context, *http.Request, string) (WorkerHolder, error)
}

// WorkerTaskAuthority performs a live lookup of the exact task/attempt/claim
// and current execution configuration. It must not use a cached task snapshot.
type WorkerTaskAuthority interface {
	ResolveWorkerTask(context.Context, WorkerHolder, WorkerClaim) (CurrentWorkerTask, error)
}

// WorkerPolicyCheck distinguishes a new delegation from exchange or renewal.
// For a new delegation no prior identity fact exists; do not fabricate one.
type WorkerPolicyCheck struct {
	Target           WorkerTarget
	Mode             string
	Delegation       string
	ExpectedRevision string
	PriorCredential  string
}

const workerPolicyIssue = "ISSUE"

// WorkerPolicyDecision carries live evidence from the policy authority. A
// revision copied from a delegation or guessed from a request is not evidence.
type WorkerPolicyDecision struct {
	AuthorizationRef string
	Revision         string
}

// WorkerExecutionPolicy checks current authorization, revocation and target
// narrowing. No cached or boolean permission can substitute for the decision.
type WorkerExecutionPolicy interface {
	AuthorizeWorkerTarget(
		context.Context, WorkerHolder, CurrentWorkerTask, WorkerPolicyCheck,
	) (WorkerPolicyDecision, error)
}

type WorkerDelegationIssuer interface {
	// Persist the revision from the decision with the immutable delegation.
	// Original-key replay must not replace an existing delegation or its revision.
	IssueWorkerDelegation(
		context.Context, WorkerHolder, CurrentWorkerTask, WorkerTarget, WorkerPolicyDecision, string,
	) (WorkerDelegationReceipt, error)
}

// WorkerDelegationResolver is read-only. It must not consume a renewal,
// issue a token, or write an issuance fact.
type WorkerDelegationResolver interface {
	ResolveWorkerDelegation(context.Context, WorkerHolder, CurrentWorkerTask, WorkerExchangeInput) (WorkerDelegationReceipt, error)
}

type WorkerCredentialIssuer interface {
	// Redeem must conditionally commit against the supplied authorized delegation,
	// rechecking holder, revocation, prior credential and original-key semantics
	// at the authoritative write boundary. A changed binding must be rejected.
	RedeemWorkerDelegation(context.Context, WorkerHolder, CurrentWorkerTask, WorkerExchangeInput, WorkerDelegationReceipt, string) (WorkerCredentialReceipt, WorkerDelegationReceipt, error)
}

// SameWorkerDelegation checks that reloading the delegation did not change the
// snapshot already authorized by policy.
func SameWorkerDelegation(a, b WorkerDelegationReceipt) bool {
	return a.Ref == b.Ref && a.Subject == b.Subject && a.Audience == b.Audience &&
		a.Environment == b.Environment && a.Context == b.Context && sameWorkerTarget(a.Target, b.Target) &&
		slices.Equal(a.Models, b.Models) && a.Expires.Equal(b.Expires) && a.Policy == b.Policy
}

// WorkerAuthorityChain is a composition root, not a policy implementation. It
// makes the required live dependencies explicit and fails closed when any one
// is absent. The production service must construct it only after all adapters
// and durable idempotency/revocation stores are installed.
var workerCommandKey = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

type WorkerAuthorityChain struct {
	Holder      WorkerHolderVerifier
	Tasks       WorkerTaskAuthority
	Policy      WorkerExecutionPolicy
	Delegations WorkerDelegationIssuer
	Resolver    WorkerDelegationResolver
	Credentials WorkerCredentialIssuer
}

func (a WorkerAuthorityChain) ready() bool {
	return a.Holder != nil && a.Tasks != nil && a.Policy != nil && a.Delegations != nil && a.Resolver != nil && a.Credentials != nil
}

func (a WorkerAuthorityChain) AuthenticateWorkerRuntime(r *http.Request, operation string) (WorkerHolder, error) {
	if !a.ready() || r == nil || (operation != WorkerIssueOperation && operation != WorkerExchangeOperation) {
		return WorkerHolder{}, WorkerRuntimeFault(503002)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	h, err := a.Holder.AuthenticateWorker(ctx, r, operation)
	if err != nil {
		return WorkerHolder{}, err
	}
	if !h.valid() {
		return WorkerHolder{}, WorkerRuntimeFault(401001)
	}
	return h, nil
}

func (a WorkerAuthorityChain) CurrentWorkerTask(ctx context.Context, h WorkerHolder, c WorkerClaim) (CurrentWorkerTask, error) {
	if !a.ready() || !h.valid() || !c.valid() {
		return CurrentWorkerTask{}, WorkerRuntimeFault(503002)
	}
	t, err := a.Tasks.ResolveWorkerTask(ctx, h, c)
	if err != nil {
		return CurrentWorkerTask{}, err
	}
	if !t.matches(h, c) {
		return CurrentWorkerTask{}, WorkerRuntimeFault(409001)
	}
	return t, nil
}

func (a WorkerAuthorityChain) authorizePolicy(
	ctx context.Context, h WorkerHolder, t CurrentWorkerTask, check WorkerPolicyCheck,
) (WorkerPolicyDecision, error) {
	// Give the adapter its own target and task resources. The issuer receives
	// the original snapshot, not data that a policy adapter may have reused.
	check.Target.Resources = slices.Clone(check.Target.Resources)
	t.MCPResources = slices.Clone(t.MCPResources)
	if t.Project != nil {
		project := *t.Project
		t.Project = &project
	}
	d, err := a.Policy.AuthorizeWorkerTarget(ctx, h, t, check)
	if err != nil {
		return WorkerPolicyDecision{}, err
	}
	if err = ctx.Err(); err != nil {
		return WorkerPolicyDecision{}, err
	}
	if !runtimeIDs(d.AuthorizationRef, d.Revision) {
		return WorkerPolicyDecision{}, WorkerRuntimeFault(503002)
	}
	if check.ExpectedRevision != "" && check.ExpectedRevision != d.Revision {
		return WorkerPolicyDecision{}, WorkerRuntimeFault(403001)
	}
	return d, nil
}

func (a WorkerAuthorityChain) IssueWorkerDelegation(
	ctx context.Context, h WorkerHolder, t CurrentWorkerTask, target WorkerTarget, key string,
) (WorkerDelegationReceipt, error) {
	if !a.ready() || !h.valid() || !t.Fence.valid() || !t.matches(h, t.Fence.WorkerClaim) ||
		!t.allows(target) || !workerCommandKey.MatchString(key) {
		return WorkerDelegationReceipt{}, WorkerRuntimeFault(409001)
	}
	ctx, cancel := context.WithDeadline(ctx, t.Expires)
	defer cancel()
	d, err := a.authorizePolicy(ctx, h, t, WorkerPolicyCheck{Target: target, Mode: workerPolicyIssue})
	if err != nil {
		return WorkerDelegationReceipt{}, err
	}
	// Keep the original target available for receipt verification.
	issuedTarget := target
	issuedTarget.Resources = slices.Clone(target.Resources)
	v, err := a.Delegations.IssueWorkerDelegation(ctx, h, t, issuedTarget, d, key)
	if err != nil {
		return WorkerDelegationReceipt{}, err
	}
	if !v.matches(t, target) || v.Policy != d.Revision {
		return WorkerDelegationReceipt{}, WorkerRuntimeFault(500001)
	}
	return v, nil
}

func (a WorkerAuthorityChain) RedeemWorkerDelegation(
	ctx context.Context, h WorkerHolder, t CurrentWorkerTask, in WorkerExchangeInput, key string,
) (WorkerCredentialReceipt, WorkerDelegationReceipt, error) {
	if !a.ready() || !h.valid() || !t.matches(h, t.Fence.WorkerClaim) || !in.Fence.valid() || in.Fence != t.Fence ||
		!runtimeIDs(in.Delegation) || !workerCommandKey.MatchString(key) {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, WorkerRuntimeFault(409001)
	}
	if in.Delegation == t.Bootstrap || (in.Mode != "EXCHANGE" && in.Mode != "RENEW") ||
		(in.Mode == "RENEW") != (in.Prior != nil) || (in.Prior != nil && !runtimeIDs(*in.Prior)) {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, WorkerRuntimeFault(409001)
	}
	ctx, cancel := context.WithDeadline(ctx, t.Expires)
	defer cancel()
	// Resolve the immutable target without minting or consuming credentials.
	authorized, err := a.Resolver.ResolveWorkerDelegation(ctx, h, t, in)
	if err != nil {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, err
	}
	if authorized.Ref != in.Delegation || !authorized.matches(t, authorized.Target) ||
		!t.allows(authorized.Target) {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, WorkerRuntimeFault(409001)
	}
	// Preserve the exact authorized snapshot even if an adapter reuses slices.
	authorized.Target.Resources = slices.Clone(authorized.Target.Resources)
	authorized.Models = slices.Clone(authorized.Models)
	check := WorkerPolicyCheck{
		Target: authorized.Target, Mode: in.Mode,
		Delegation: authorized.Ref, ExpectedRevision: authorized.Policy,
	}
	if in.Prior != nil {
		prior := *in.Prior
		check.PriorCredential, in.Prior = prior, &prior
	}
	// Exchange and renewal may not silently rebind an old delegation to a
	// new revision. The caller needs a freshly authorized delegation instead.
	if _, err := a.authorizePolicy(ctx, h, t, check); err != nil {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, err
	}
	if !authorized.matches(t, authorized.Target) {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, WorkerRuntimeFault(409001)
	}
	expected := authorized
	expected.Target.Resources = slices.Clone(authorized.Target.Resources)
	expected.Models = slices.Clone(authorized.Models)
	c, d, err := a.Credentials.RedeemWorkerDelegation(ctx, h, t, in, expected, key)
	if err != nil {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, err
	}
	if !SameWorkerDelegation(authorized, d) || !d.matches(t, d.Target) || !t.allows(d.Target) ||
		c.Fence != t.Fence || c.Audience != d.Audience || !sameWorkerTarget(c.Target, d.Target) ||
		!runtimeIDs(c.ID) || c.Type != "Bearer" || !runtimeBearer.MatchString(c.Token) ||
		!c.Expires.After(time.Now()) || c.Expires.After(d.Expires) {
		return WorkerCredentialReceipt{}, WorkerDelegationReceipt{}, WorkerRuntimeFault(500001)
	}
	return c, d, nil
}

func (a WorkerAuthorityChain) Validate() error {
	if !a.ready() {
		return WorkerRuntimeFault(503002)
	}
	return nil
}

var _ WorkerRuntimeAuthority = WorkerAuthorityChain{}
