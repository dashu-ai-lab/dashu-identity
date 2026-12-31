package pgstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkerCredentialIssuer issues opaque, short-lived Worker credentials. Use it
// behind WorkerAuthorityChain: it cannot replace holder, task or policy checks.
// All replicas must mount the same dedicated recovery key. A key change without
// retaining the old key closes old recovery, without minting a replacement.
type WorkerCredentialIssuer struct {
	resolver WorkerRuntimeResolver
	box      cipher.AEAD
	ttl      time.Duration
}

func NewWorkerCredentialIssuer(resolver WorkerRuntimeResolver, recoveryKey []byte, ttl time.Duration) (*WorkerCredentialIssuer, error) {
	bad := identity.WorkerRuntimeFault(500002)
	if resolver.Facts.DB == nil || resolver.ModelAudience == "" || resolver.MCPAudience == "" || resolver.ModelAudience == resolver.MCPAudience || len(recoveryKey) != 32 || ttl < time.Second || ttl > 5*time.Minute {
		return nil, bad
	}
	block, err := aes.NewCipher(recoveryKey)
	if err != nil {
		return nil, bad
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, bad
	}
	return &WorkerCredentialIssuer{resolver: resolver, box: box, ttl: ttl}, nil
}

func workerRecoveryAAD(f RuntimeDelegationFact, id string, expiry time.Time) []byte {
	// The database command digest gates recovery; the encryption binds the
	// credential to its stored scope without needing the client's raw key.
	return []byte(strings.Join([]string{"worker-credential-recovery/v1", f.Tenant, f.Environment, f.Ref, f.Subject, f.Holder, f.Audience, id, expiry.UTC().Format(time.RFC3339Nano)}, "\x00"))
}

func (s *WorkerCredentialIssuer) RedeemWorkerDelegation(ctx context.Context, h identity.WorkerHolder, t identity.CurrentWorkerTask, in identity.WorkerExchangeInput, authorized identity.WorkerDelegationReceipt, key string) (identity.WorkerCredentialReceipt, identity.WorkerDelegationReceipt, error) {
	fail := func(code int) (identity.WorkerCredentialReceipt, identity.WorkerDelegationReceipt, error) {
		return identity.WorkerCredentialReceipt{}, identity.WorkerDelegationReceipt{}, identity.WorkerRuntimeFault(code)
	}
	if s == nil || s.box == nil {
		return fail(503002)
	}
	if !runtimeCommandKey.MatchString(key) || (in.Mode != "EXCHANGE" && in.Mode != "RENEW") || (in.Mode == "RENEW") != (in.Prior != nil) || (in.Prior != nil && *in.Prior == "") {
		return fail(409001)
	}
	var f RuntimeDelegationFact
	current, err := s.resolver.resolve(ctx, h, t, in, &f)
	if err != nil {
		return identity.WorkerCredentialReceipt{}, identity.WorkerDelegationReceipt{}, err
	}
	if !identity.SameWorkerDelegation(current, authorized) {
		return fail(409001)
	}
	now := time.Now()
	expires := now.Add(s.ttl)
	for _, limit := range []time.Time{current.Expires, t.Expires} {
		if limit.Before(expires) {
			expires = limit
		}
	}
	expires = expires.UTC().Truncate(time.Microsecond)
	if !expires.After(now) {
		return fail(409001)
	}
	var random [50]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fail(503002)
	}
	id := "wcred_" + base64.RawURLEncoding.EncodeToString(random[:18])
	prefix := "wrt1." + id + "."
	var token []byte
	token = append(token, prefix...)
	token = base64.RawURLEncoding.AppendEncode(token, random[18:])
	clear(random[:])
	ciphertext := s.box.Seal(nil, nil, token, workerRecoveryAAD(f, id, expires))
	clear(token)
	committed, err := s.resolver.Facts.recordWorkerCredential(ctx, f, id, in.Prior, expires, key, ciphertext)
	switch {
	case errors.Is(err, errRuntimeCommandConflict):
		return fail(409002)
	case errors.Is(err, errRuntimeFactDenied):
		return fail(409001)
	case err != nil:
		return fail(503002)
	}
	if !committed.ExpiresAt.After(time.Now()) || committed.ExpiresAt.After(expires) {
		return fail(409001)
	}
	plain, err := s.box.Open(nil, nil, committed.recoveryCiphertext, workerRecoveryAAD(f, committed.ID, committed.ExpiresAt))
	if err != nil {
		return fail(503002)
	}
	defer clear(plain)
	return identity.WorkerCredentialReceipt{ID: committed.ID, Token: string(plain), Type: "Bearer", Audience: current.Audience,
		Target: current.Target, Expires: committed.ExpiresAt, Fence: t.Fence}, current, nil
}

// workerTokenID uses the public ID only to locate a row. It is never proof of possession.
func workerTokenID(token string) string {
	const prefix = "wrt1.wcred_"
	const idEnd = len(prefix) + 24 // 18 random bytes, unpadded base64url.
	if len(token) != idEnd+1+43 || !strings.HasPrefix(token, prefix) || token[idEnd] != '.' {
		return ""
	}
	enc := base64.RawURLEncoding.Strict()
	if _, err := enc.DecodeString(token[len(prefix):idEnd]); err != nil {
		return ""
	}
	if secret, err := enc.DecodeString(token[idEnd+1:]); err != nil || len(secret) != 32 {
		clear(secret)
		return ""
	} else {
		clear(secret)
	}
	return token[len("wrt1."):idEnd]
}

// VerifyWorkerToken checks an opaque token against the current identity facts.
// The binding must come from trusted holder, request-target and execution checks,
// never from unverified headers. This is not a gateway permit; live authorities
// remain required and positive results must not be cached for later requests.
func (s *WorkerCredentialIssuer) VerifyWorkerToken(ctx context.Context, b RuntimeBinding, token string) (bool, error) {
	unavailable := identity.WorkerRuntimeFault(503002)
	if s == nil || s.box == nil || s.resolver.Facts.DB == nil {
		return false, unavailable
	}
	id := workerTokenID(token)
	if id == "" || !validFactBinding(b) || !s.matchesGateway(b) {
		return false, nil
	}
	f, c, revoked, err := s.resolver.Facts.readWorkerToken(ctx, b, id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, unavailable
	}
	if revoked {
		return false, nil
	}
	// Reuse the sealed recovery blob without moving its key to the gateway or
	// adding another persisted token representation. The token is never logged.
	plain, err := s.box.Open(nil, nil, c.recoveryCiphertext, workerRecoveryAAD(f, c.ID, c.ExpiresAt))
	if err != nil {
		return false, unavailable
	}
	defer clear(plain)
	return c.ExpiresAt.After(time.Now()) && f.ExpiresAt.After(time.Now()) && subtle.ConstantTimeCompare(plain, []byte(token)) == 1, nil
}

func (s *WorkerCredentialIssuer) matchesGateway(b RuntimeBinding) bool {
	return (b.TargetKind == "MODEL_GATEWAY" && b.Audience == s.resolver.ModelAudience) ||
		(b.TargetKind == "MCP_GATEWAY" && b.Audience == s.resolver.MCPAudience)
}

// CheckWorkerGatewayToken is the read-only identity primary adapter for the
// gateway chain. It reconstructs scope from the verified holder/current task,
// not from a caller-provided revision or model. Only a genuine matching token
// can reveal revocation; neither a credential ID nor a proof ref is sufficient.
func (s *WorkerCredentialIssuer) CheckWorkerGatewayToken(ctx context.Context, h identity.WorkerHolder, t identity.CurrentWorkerTask, in identity.WorkerGatewayInput, token string) (identity.WorkerGatewayTokenFact, error) {
	fail := func(code int) (identity.WorkerGatewayTokenFact, error) {
		return identity.WorkerGatewayTokenFact{}, identity.WorkerRuntimeFault(code)
	}
	if s == nil || s.box == nil || s.resolver.Facts.DB == nil {
		return fail(503002)
	}
	id := workerTokenID(token)
	if id == "" || id != in.Credential {
		return fail(401001)
	}
	if h.Tenant == "" || h.Environment == "" || h.Lane == "" || h.Instance == "" || h.Proof == "" || h.Proof != in.Proof ||
		t.Tenant != h.Tenant || t.Environment != h.Environment || t.Lane != h.Lane || t.Instance != h.Instance || t.Employee == "" ||
		t.Mode != "BACKGROUND" || t.Fence != in.Fence || in.Target.Config != t.Fence.Config || !t.Expires.After(time.Now()) {
		return fail(409001)
	}
	b := RuntimeBinding{Tenant: h.Tenant, Environment: h.Environment, Holder: h.Proof, Audience: in.Audience, TargetKind: in.Target.Kind}
	if !s.matchesGateway(b) {
		return fail(403001)
	}
	var scope any
	switch in.Target.Kind {
	case "MODEL_GATEWAY":
		if in.Target.Resources != nil {
			return fail(403001)
		}
		scope = map[string]identity.WorkerRef{"model_ref": t.Model}
	case "MCP_GATEWAY":
		if len(in.Target.Resources) == 0 {
			return fail(403001)
		}
		for _, resource := range in.Target.Resources {
			if !slices.Contains(t.MCPResources, resource) {
				return fail(403001)
			}
		}
		scope = map[string][]string{"resource_ids": in.Target.Resources}
	default:
		return fail(403001)
	}
	var err error
	if b.Context, err = json.Marshal(identity.WorkerContext{Kind: "TASK", WorkerClaim: t.Fence.WorkerClaim}); err != nil {
		return fail(503002)
	}
	if b.Config, err = json.Marshal(t.Fence.Config); err != nil {
		return fail(503002)
	}
	if b.Target, err = json.Marshal(scope); err != nil {
		return fail(503002)
	}
	f, c, revoked, err := s.resolver.Facts.readWorkerTokenSnapshot(ctx, b, id, h.Lane)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(401001)
	}
	if err != nil {
		if ctx.Err() != nil {
			return identity.WorkerGatewayTokenFact{}, ctx.Err()
		}
		return fail(503002)
	}
	plain, err := s.box.Open(nil, nil, c.recoveryCiphertext, workerRecoveryAAD(f, c.ID, c.ExpiresAt))
	if err != nil {
		return fail(503002)
	}
	defer clear(plain)
	if subtle.ConstantTimeCompare(plain, []byte(token)) != 1 {
		return fail(401001)
	}
	if revoked {
		return fail(403001)
	}
	if f.Subject != h.Instance || f.Employee == nil || *f.Employee != t.Employee || f.Ref == t.Bootstrap || f.ExpiresAt.After(t.Expires) || c.ExpiresAt.After(f.ExpiresAt) {
		return fail(409001)
	}
	now := time.Now()
	if !f.ExpiresAt.After(now) || !c.ExpiresAt.After(now) {
		return fail(401001)
	}
	if ctx.Err() != nil {
		return identity.WorkerGatewayTokenFact{}, ctx.Err()
	}
	return identity.WorkerGatewayTokenFact{Delegation: f.Ref, Policy: f.PolicyRevision, Expires: c.ExpiresAt}, nil
}

var _ identity.WorkerCredentialIssuer = (*WorkerCredentialIssuer)(nil)
var _ identity.WorkerGatewayTokenAuthority = (*WorkerCredentialIssuer)(nil)
