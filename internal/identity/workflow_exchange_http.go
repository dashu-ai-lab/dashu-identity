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

const workflowExchangePath = Internal + "/gateway-token-exchanges"

// WorkflowEngineExchangeCredentials 独立验证 Engine 的兑换动作及证书绑定，不能用签发凭据代替。
type WorkflowEngineExchangeCredentials interface {
	AuthenticateWorkflowExchange(context.Context, string, string) (WorkflowNodeScope, error)
}

// WorkflowExchangeEndpoint 由固定 Engine 对端选择，正文不能切换认证分支或打开续签。
type WorkflowExchangeEndpoint struct {
	peer        [sha256.Size]byte
	credentials WorkflowEngineExchangeCredentials
	exchange    *WorkflowCredentialExchange
}

func NewWorkflowExchangeEndpoint(peer string, credentials WorkflowEngineExchangeCredentials,
	exchange *WorkflowCredentialExchange) (*WorkflowExchangeEndpoint, error) {
	pin, err := hex.DecodeString(peer)
	if err != nil || len(pin) != sha256.Size || credentials == nil || exchange == nil {
		return nil, ErrWorkflowNodeInput
	}
	h := &WorkflowExchangeEndpoint{credentials: credentials, exchange: exchange}
	copy(h.peer[:], pin)
	return h, nil
}

func (h *WorkflowExchangeEndpoint) ownsPeer(r *http.Request) bool {
	return h != nil && workflowEnginePeer(r, h.peer)
}

func (h *WorkflowExchangeEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.ownsPeer(r) {
		workflowIssueFailure(w, ErrWorkflowNodeDenied)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || len(r.Header.Values("X-Task-Delegation")) != 0 {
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
	scope, err := h.credentials.AuthenticateWorkflowExchange(ctx, token, hex.EncodeToString(h.peer[:]))
	if err != nil {
		workflowIssueFailure(w, err)
		return
	}
	in, key, code := readWorkflowExchangeRequest(w, r)
	if code != 0 {
		writeJSON(w, 400, code, "invalid workflow exchange request", nil)
		return
	}
	coordinates := (workflowIssueWire{Binding: in.Binding, Target: in.Target}).request().WorkflowNodeBinding
	coordinates.Phase = ""
	out, err := h.exchange.Exchange(ctx, scope, in.Delegation, key, coordinates)
	if err != nil {
		workflowIssueFailure(w, err)
		return
	}
	writeJSON(w, 200, 0, "success", workflowExchangeReceipt{ID: out.ID, Token: out.Token, Type: "Bearer",
		Audience: scope.Audience, Expires: out.ExpiresAt, Binding: in.Binding, Target: in.Target})
}

type workflowExchangeWire struct {
	Subject    string               `json:"execution_subject"`
	Binding    workflowIssueBinding `json:"binding"`
	Target     workflowIssueTarget  `json:"target"`
	Delegation string               `json:"delegation_ref"`
	Mode       string               `json:"mode"`
}

type workflowExchangeReceipt struct {
	ID       string               `json:"credential_id"`
	Token    string               `json:"access_token"`
	Type     string               `json:"token_type"`
	Audience string               `json:"audience"`
	Expires  time.Time            `json:"expires_at"`
	Binding  workflowIssueBinding `json:"binding"`
	Target   workflowIssueTarget  `json:"target"`
}

// 兑换不读取调用者自报授权、员工、受众或前代凭据；它们不是可选扩展字段。
func readWorkflowExchangeRequest(w http.ResponseWriter, r *http.Request) (workflowExchangeWire, string, int) {
	var in workflowExchangeWire
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.Path != workflowExchangePath || r.URL.EscapedPath() != r.URL.Path ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		return in, "", 400001
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) == 0 || (len(keys) == 1 && keys[0] == "") {
		return in, "", 400002
	}
	if len(keys) != 1 || !idemKey.MatchString(keys[0]) {
		return in, "", 400003
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	fields, ok := workerObject(raw, "execution_subject", "binding", "target", "delegation_ref", "mode")
	if err != nil || !ok || json.Unmarshal(raw, &in) != nil || in.Subject != "WORKFLOW" ||
		in.Mode != "EXCHANGE" || in.Target.Kind != "MCP" || !runtimeIDs(in.Delegation) ||
		!workerFields(fields["binding"], &in.Binding, "task_id", "attempt_id", "run_id", "node_execution_id",
			"execution_epoch", "version_id", "invocation_id") ||
		!workerFields(fields["target"], &in.Target, "kind", "resource_version_ref", "action", "tool_ref") {
		return workflowExchangeWire{}, "", 400001
	}
	return in, keys[0], 0
}
