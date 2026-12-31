package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

const workflowVerificationPath = Internal + "/gateway-token-verifications"

// WorkflowVerifyScopeResolver derives the trusted scope from the verified
// gateway peer and the presented credential, never from request-body claims.
type WorkflowVerifyScopeResolver interface {
	ResolveWorkflowVerifyScope(context.Context, *http.Request, string) (WorkflowNodeScope, error)
}

// WorkflowVerificationEndpoint is the WORKFLOW VERIFY branch of the gateway
// verification route. It is selected only by the dedicated gateway TLS peer;
// the request body cannot select this branch or widen scope. It returns a
// point-in-time decision, never a reusable admission ticket.
type WorkflowVerificationEndpoint struct {
	peer     [sha256.Size]byte
	resolver WorkflowVerifyScopeResolver
	verify   *WorkflowCredentialVerification
}

func NewWorkflowVerificationEndpoint(peer string, resolver WorkflowVerifyScopeResolver,
	verify *WorkflowCredentialVerification) (*WorkflowVerificationEndpoint, error) {
	pin, err := hex.DecodeString(peer)
	if err != nil || len(pin) != sha256.Size || resolver == nil || verify == nil {
		return nil, ErrWorkflowNodeInput
	}
	h := &WorkflowVerificationEndpoint{resolver: resolver, verify: verify}
	copy(h.peer[:], pin)
	return h, nil
}

func (h *WorkflowVerificationEndpoint) ownsPeer(r *http.Request) bool {
	return h != nil && workflowEnginePeer(r, h.peer)
}

func (h *WorkflowVerificationEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.ownsPeer(r) {
		workflowIssueFailure(w, ErrWorkflowNodeDenied)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		workflowIssueFailure(w, ErrWorkflowNodeDenied)
		return
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || len(token) > 8192 || !runtimeBearer.MatchString(token) {
		workflowIssueFailure(w, ErrWorkflowNodeDenied)
		return
	}
	corr := gatewayRequestCorrelation(r)
	if corr.requestID != "" {
		w.Header().Set("X-Request-ID", corr.requestID)
	}
	ctx := context.WithValue(r.Context(), gatewayCorrelationKey{}, corr)
	var body struct {
		Subject    string               `json:"execution_subject"`
		Binding    workflowIssueBinding `json:"binding"`
		Target     workflowIssueTarget  `json:"target"`
		Delegation string               `json:"delegation_ref"`
		Credential string               `json:"credential_id"`
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.Path != workflowVerificationPath || r.URL.EscapedPath() != r.URL.Path ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		writeJSON(w, 400, 400001, "invalid workflow verification request", nil)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil || !json.Valid(raw) {
		writeJSON(w, 400, 400001, "invalid workflow verification request", nil)
		return
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || body.Subject != "WORKFLOW" {
		writeJSON(w, 400, 400003, "invalid workflow verification request", nil)
		return
	}
	scope, err := h.resolver.ResolveWorkflowVerifyScope(ctx, r, token)
	if err != nil {
		workflowIssueFailure(w, err)
		return
	}
	coordinates := (workflowIssueWire{Binding: body.Binding, Target: body.Target}).request().WorkflowNodeBinding
	coordinates.Phase = ""
	coordinates.Authorization = ""
	proof, err := h.verify.Verify(ctx, scope, body.Delegation, body.Credential, token, coordinates)
	if err != nil {
		workflowIssueFailure(w, err)
		return
	}
	writeJSON(w, 200, 0, "success", struct {
		Authorization     string    `json:"authorization_ref"`
		PolicyRevision    string    `json:"policy_revision"`
		EmployeeID        string    `json:"employee_id"`
		CheckedAt         time.Time `json:"checked_at"`
		Binding           workflowIssueBinding `json:"binding"`
		Target            workflowIssueTarget  `json:"target"`
	}{
		Authorization:  proof.Authorization,
		PolicyRevision: proof.Policy,
		EmployeeID:     proof.Employee,
		CheckedAt:      proof.CheckedAt,
		Binding:        body.Binding,
		Target:         body.Target,
	})
}
