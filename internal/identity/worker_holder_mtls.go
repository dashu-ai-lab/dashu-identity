package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// WorkerBearerFact is a live result from the workload identity authority, not
// a self-asserted claim or a locally decoded but unverified token. Proof is the
// base64url SHA-256 thumbprint of the exact client certificate (x5t#S256).
type WorkerBearerFact struct {
	Holder             WorkerHolder
	Subject, Audience  string
	Active             bool
	NotBefore, Expires time.Time
}

// VerifyWorkerBearer authenticates an opaque service credential and checks its
// current active state. Implementations must not log bearer values or cache a
// positive result through revocation. The input audience is deployment-owned.
type WorkerBearerAuthority interface {
	VerifyWorkerBearer(context.Context, string, string) (WorkerBearerFact, error)
}

type MTLSWorkerHolderVerifier struct {
	tokens                               WorkerBearerAuthority
	delegationAudience, exchangeAudience string
}

func NewMTLSWorkerHolderVerifier(tokens WorkerBearerAuthority, delegationAudience, exchangeAudience string) (*MTLSWorkerHolderVerifier, error) {
	if tokens == nil || !runtimeIDs(delegationAudience, exchangeAudience) || delegationAudience == exchangeAudience {
		return nil, WorkerRuntimeFault(500002)
	}
	return &MTLSWorkerHolderVerifier{tokens, delegationAudience, exchangeAudience}, nil
}

// Only a peer certificate from the direct, chain-verified TLS connection is
// eligible. A trusted reverse proxy still cannot assert proof via headers.
func workerPeerCertificate(state *tls.ConnectionState, now time.Time) *x509.Certificate {
	if state == nil || !state.HandshakeComplete || state.Version < tls.VersionTLS13 || len(state.PeerCertificates) == 0 {
		return nil
	}
	peer := state.PeerCertificates[0]
	if peer == nil || peer.IsCA || len(peer.Raw) == 0 || now.Before(peer.NotBefore) || !now.Before(peer.NotAfter) {
		return nil
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && chain[0].Equal(peer) {
			return peer
		}
	}
	return nil
}

func workerPeerThumbprint(peer *x509.Certificate) string {
	digest := sha256.Sum256(peer.Raw)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (v *MTLSWorkerHolderVerifier) AuthenticateWorker(ctx context.Context, r *http.Request, operation string) (WorkerHolder, error) {
	if v == nil || v.tokens == nil {
		return WorkerHolder{}, WorkerRuntimeFault(503002)
	}
	var audience string
	switch operation {
	case WorkerIssueOperation:
		audience = v.delegationAudience
	case WorkerExchangeOperation:
		audience = v.exchangeAudience
	default:
		return WorkerHolder{}, WorkerRuntimeFault(403001)
	}
	if r == nil {
		return WorkerHolder{}, WorkerRuntimeFault(401001)
	}
	peer := workerPeerCertificate(r.TLS, time.Now())
	if peer == nil {
		return WorkerHolder{}, WorkerRuntimeFault(401001)
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		return WorkerHolder{}, WorkerRuntimeFault(401001)
	}
	scheme, token, ok := strings.Cut(auth[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(token) > 8192 || !runtimeBearer.MatchString(token) {
		return WorkerHolder{}, WorkerRuntimeFault(401001)
	}
	if err := ctx.Err(); err != nil {
		return WorkerHolder{}, err
	}
	fact, err := v.tokens.VerifyWorkerBearer(ctx, token, audience)
	if err != nil {
		return WorkerHolder{}, err
	}
	if err := ctx.Err(); err != nil {
		return WorkerHolder{}, err
	}
	now := time.Now()
	if workerPeerCertificate(r.TLS, now) == nil || !fact.Active || fact.Subject != "WORKER" || fact.Audience != audience || !fact.Holder.valid() || subtle.ConstantTimeCompare([]byte(fact.Holder.Proof), []byte(workerPeerThumbprint(peer))) != 1 || fact.NotBefore.IsZero() || now.Before(fact.NotBefore) {
		return WorkerHolder{}, WorkerRuntimeFault(401001)
	}
	if !now.Before(fact.Expires) {
		return WorkerHolder{}, WorkerRuntimeFault(401002)
	}
	return fact.Holder, nil
}

var _ WorkerHolderVerifier = (*MTLSWorkerHolderVerifier)(nil)

const (
	WorkerCoordinationVerificationPath = Internal + "/worker-runtime-verifications"
	WorkerCoordinationAudience         = "workerRuntime"
	workerCoordinationOperation        = "verifyWorkerCoordination"
)

// WorkerCoordinationAuthority is the Identity-owned, proof-bound live read.
// Only the coordination handler uses it; callers cannot select the token audience.
type WorkerCoordinationAuthority interface {
	VerifyWorkerRuntime(ctx context.Context, bearer, certificateProof string) (WorkerBearerFact, error)
}

// workerCoordinationResult projects active authority facts, not secrets or expiry windows.
// The receiving service must not cache it or treat authentication as task authorization.
type workerCoordinationResult struct {
	Subject     string `json:"subject_kind"`
	Audience    string `json:"audience"`
	Tenant      string `json:"tenant_id"`
	Environment string `json:"environment_ref"`
	Lane        string `json:"lane_key"`
	Instance    string `json:"worker_ref"`
	Proof       string `json:"certificate_thumbprint"`
}

// NewWorkerCoordinationVerification creates the opt-in candidate HTTP endpoint.
// Its pinned peer is Governance, not the Worker whose credential is being checked.
// It does not register a route or configure trusted TLS client roots.
func NewWorkerCoordinationVerification(pin string, authority WorkerCoordinationAuthority) (http.Handler, error) {
	return workerVerificationHandler(pin, authority, nil)
}

// WorkerExecutionReadAuthority resolves a read credential bound to the exact
// reader TLS leaf, route audience, and claim. It does not verify current leases.
type WorkerExecutionReadAuthority interface {
	VerifyWorkerExecutionRead(context.Context, string, string, WorkerReadAudience, WorkerClaim) (WorkerHolder, error)
}

// NewWorkerVerification enables both disjoint input shapes on the same private route.
func NewWorkerVerification(pin string, coordination WorkerCoordinationAuthority, reads WorkerExecutionReadAuthority) (http.Handler, error) {
	if reads == nil {
		return nil, WorkerRuntimeFault(500002)
	}
	return workerVerificationHandler(pin, coordination, reads)
}

func workerVerificationHandler(pin string, authority WorkerCoordinationAuthority, reads WorkerExecutionReadAuthority) (http.Handler, error) {
	if authority == nil {
		return nil, WorkerRuntimeFault(500002)
	}
	peer, err := PinnedServicePeer(pin, workerCoordinationOperation)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// Reject the service caller before inspecting any Worker credential material.
		if workerPeerCertificate(r.TLS, time.Now()) == nil || !peer(r, workerCoordinationOperation) {
			workerRuntimeFailure(w, WorkerRuntimeFault(403001))
			return
		}
		verifyWorkerCoordination(w, r, authority, reads)
	}), nil
}

type workerExecutionReadInput struct {
	Credential string             `json:"read_bearer"`
	Proof      string             `json:"reader_certificate_thumbprint"`
	Audience   WorkerReadAudience `json:"audience"`
	Binding    WorkerClaim        `json:"binding"`
}

func verifyWorkerExecutionRead(w http.ResponseWriter, ctx context.Context, raw []byte, reads WorkerExecutionReadAuthority) {
	var q workerExecutionReadInput
	if !workerFields(raw, &q, "read_bearer", "reader_certificate_thumbprint", "audience", "binding") ||
		!workerNested(raw, "binding", "task_id", "attempt_id", "claim_id", "epoch") || !q.Binding.valid() ||
		(q.Audience != WorkerTaskRecovery && q.Audience != WorkerRuntimeRead) {
		workerRuntimeFailure(w, WorkerRuntimeFault(400001))
		return
	}
	if ValidateChallenge(q.Credential) != nil || ValidateChallenge(q.Proof) != nil {
		workerRuntimeFailure(w, WorkerRuntimeFault(401001))
		return
	}
	if reads == nil {
		workerRuntimeFailure(w, WorkerRuntimeFault(503002))
		return
	}
	h, err := reads.VerifyWorkerExecutionRead(ctx, q.Credential, q.Proof, q.Audience, q.Binding)
	if ctx.Err() != nil || (err == nil && (!h.valid() || h.Proof == q.Proof || ValidateChallenge(h.Proof) != nil)) {
		workerRuntimeFailure(w, WorkerRuntimeFault(503002))
		return
	}
	if err != nil {
		var fault WorkerRuntimeFault
		if !errors.As(err, &fault) || fault != 401001 {
			fault = 503002
		}
		workerRuntimeFailure(w, fault)
		return
	}
	writeJSON(w, http.StatusOK, 0, "success", map[string]any{
		"subject_kind": "WORKER", "audience": q.Audience, "binding": q.Binding,
		"reader_certificate_thumbprint": q.Proof, "tenant_id": h.Tenant,
		"environment_ref": h.Environment, "lane_key": h.Lane, "worker_ref": h.Instance,
	})
}

func verifyWorkerCoordination(w http.ResponseWriter, r *http.Request, authority WorkerCoordinationAuthority, reads WorkerExecutionReadAuthority) {
	// Correlate authenticated calls only. Never use this identifier to authorize or deduplicate a read.
	ids := r.Header.Values("X-Request-ID")
	if len(ids) == 0 {
		workerRuntimeFailure(w, WorkerRuntimeFault(400002))
		return
	}
	if len(ids) != 1 || !identifier.MatchString(ids[0]) {
		workerRuntimeFailure(w, WorkerRuntimeFault(400003))
		return
	}
	w.Header().Set("X-Request-ID", ids[0])
	raw, code := workerVerificationBody(w, r)
	if code != 0 {
		workerRuntimeFailure(w, code)
		return
	}
	// Only one fresh read per HTTP request; there is no offline or retry path.
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var selector map[string]json.RawMessage
	if err := json.Unmarshal(raw, &selector); err != nil || selector == nil {
		workerRuntimeFailure(w, WorkerRuntimeFault(400001))
		return
	}
	if _, scoped := selector["audience"]; scoped {
		verifyWorkerExecutionRead(w, ctx, raw, reads)
		return
	}
	token, proof, code := readWorkerCoordination(raw)
	if code != 0 {
		workerRuntimeFailure(w, code)
		return
	}
	fact, err := authority.VerifyWorkerRuntime(ctx, token, proof)
	if ctx.Err() != nil {
		workerRuntimeFailure(w, WorkerRuntimeFault(503002))
		return
	}
	if err != nil {
		// Normalize upstream failures; only confirmed credential errors cross this boundary.
		var fault WorkerRuntimeFault
		if !errors.As(err, &fault) || (fault != 401001 && fault != 401002) {
			fault = 503002
		}
		workerRuntimeFailure(w, fault)
		return
	}
	// A mismatched success is an authority failure rather than a trustworthy denial or allow.
	h := fact.Holder
	if !fact.Active || fact.Subject != "WORKER" || fact.Audience != WorkerCoordinationAudience ||
		!h.valid() || h.Proof != proof {
		workerRuntimeFailure(w, WorkerRuntimeFault(503002))
		return
	}
	writeJSON(w, http.StatusOK, 0, "success", workerCoordinationResult{
		Subject: fact.Subject, Audience: fact.Audience, Tenant: h.Tenant, Environment: h.Environment,
		Lane: h.Lane, Instance: h.Instance, Proof: h.Proof,
	})
}

func workerVerificationBody(w http.ResponseWriter, r *http.Request) ([]byte, WorkerRuntimeFault) {
	// Reject alternate credential channels even for a trusted Governance caller.
	// A generic gateway or exchange client must not accidentally send its own headers here.
	if len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Task-Delegation")) != 0 ||
		len(r.Header.Values("Idempotency-Key")) != 0 {
		return nil, 400001
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || media != "application/json" ||
		r.Method != http.MethodPost || r.URL.EscapedPath() != WorkerCoordinationVerificationPath ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, 400001
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		return nil, 400001
	}
	return raw, 0
}

func readWorkerCoordination(raw []byte) (string, string, WorkerRuntimeFault) {
	var bearer, proof string
	// The existing strict reader rejects duplicate keys, null fields and trailing input.
	fields := map[string]*string{"worker_bearer": &bearer, "certificate_thumbprint": &proof}
	if code := decodeRequiredStrings(bytes.NewReader(raw), fields); code != 0 {
		return "", "", WorkerRuntimeFault(code)
	}
	if ValidateChallenge(bearer) != nil || ValidateChallenge(proof) != nil {
		return "", "", 401001
	}
	return bearer, proof, 0
}
