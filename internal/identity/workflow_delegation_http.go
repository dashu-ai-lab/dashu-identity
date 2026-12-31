package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

const workflowIssuePath = Internal + "/runtime-delegations"

// WorkflowEngineIssueCredentials 验证受众为 Identity 的专用 Engine 凭据及证书绑定。
// 实现从在线权威读取租户、环境及实际主体；受众取获批部署配置，不从正文提取。
type WorkflowEngineIssueCredentials interface {
	AuthenticateWorkflowIssue(context.Context, string, string) (WorkflowNodeScope, error)
}

// WorkflowIssueEndpoint 与 Worker 共用路径，但只由独立 Engine 对端进入。
// 先认证对端及服务身份再解析正文；BODY 的主体名不能选择绕过认证的分支。
type WorkflowIssueEndpoint struct {
	peer        [sha256.Size]byte
	credentials WorkflowEngineIssueCredentials
	issuer      *WorkflowDelegationIssuer
}

func NewWorkflowIssueEndpoint(peer string, credentials WorkflowEngineIssueCredentials,
	issuer *WorkflowDelegationIssuer) (*WorkflowIssueEndpoint, error) {
	pin, err := hex.DecodeString(peer)
	if err != nil || len(pin) != sha256.Size || credentials == nil || issuer == nil {
		return nil, ErrWorkflowNodeInput
	}
	out := &WorkflowIssueEndpoint{credentials: credentials, issuer: issuer}
	copy(out.peer[:], pin)
	return out, nil
}

// ownsPeer 只依赖实际 TLS 连接，不使用反向代理转发的证书或身份头。
func (h *WorkflowIssueEndpoint) ownsPeer(r *http.Request) bool {
	return h != nil && workflowEnginePeer(r, h.peer)
}

func workflowEnginePeer(r *http.Request, pin [sha256.Size]byte) bool {
	return r.TLS != nil && r.TLS.Version >= tls.VersionTLS13 &&
		len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 &&
		sha256.Sum256(r.TLS.PeerCertificates[0].Raw) == pin
}

func (h *WorkflowIssueEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.ownsPeer(r) {
		workflowIssueFailure(w, ErrWorkflowNodeDenied)
		return
	}
	corr := gatewayRequestCorrelation(r)
	if corr.requestID != "" {
		w.Header().Set("X-Request-ID", corr.requestID)
	}
	ctx := context.WithValue(r.Context(), gatewayCorrelationKey{}, corr)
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
	scope, err := h.credentials.AuthenticateWorkflowIssue(ctx, token, hex.EncodeToString(h.peer[:]))
	if err != nil {
		workflowIssueFailure(w, err)
		return
	}
	in, key, code := readWorkflowIssueRequest(w, r)
	if code != 0 {
		writeJSON(w, 400, code, "invalid workflow delegation request", nil)
		return
	}
	d, err := h.issuer.Issue(ctx, scope, in.request(), key)
	if err != nil {
		workflowIssueFailure(w, err)
		return
	}
	writeJSON(w, 200, 0, "success", workflowIssueReceipt{
		Ref: d.Ref, Subject: "WORKFLOW", Binding: in.Binding, Target: in.Target,
		Audience: d.Audience, Expires: d.ExpiresAt, Policy: d.Policy,
	})
}

// 线规将坐标与目标显式分组；没有 claim、阶段或租户等自报字段。
type workflowIssueBinding struct {
	Task       string `json:"task_id"`
	Attempt    string `json:"attempt_id"`
	Run        string `json:"run_id"`
	Node       string `json:"node_execution_id"`
	Epoch      string `json:"execution_epoch"`
	Version    string `json:"version_id"`
	Invocation string `json:"invocation_id"`
}

type workflowIssueTarget struct {
	Kind     string `json:"kind"`
	Resource string `json:"resource_version_ref"`
	Action   string `json:"action"`
	Tool     string `json:"tool_ref"`
}

type workflowIssueWire struct {
	Subject       string               `json:"execution_subject"`
	Binding       workflowIssueBinding `json:"binding"`
	Target        workflowIssueTarget  `json:"target"`
	Authorization string               `json:"authorization_ref"`
}

type workflowIssueReceipt struct {
	Ref      string               `json:"delegation_ref"`
	Subject  string               `json:"execution_subject"`
	Binding  workflowIssueBinding `json:"binding"`
	Target   workflowIssueTarget  `json:"target"`
	Audience string               `json:"audience"`
	Expires  time.Time            `json:"expires_at"`
	Policy   string               `json:"policy_revision"`
}

func (w workflowIssueWire) request() WorkflowNodeRequest {
	return WorkflowNodeRequest{WorkflowNodeBinding: WorkflowNodeBinding{
		Phase: WorkflowNodeIssue, Authorization: w.Authorization,
		Task: w.Binding.Task, Attempt: w.Binding.Attempt, Run: w.Binding.Run,
		Node: w.Binding.Node, Epoch: w.Binding.Epoch, Version: w.Binding.Version,
		Invocation: w.Binding.Invocation, Resource: w.Target.Resource,
		Action: w.Target.Action, Tool: w.Target.Tool,
	}}
}

// 逐层核对字段名和精确形状，防止重复键、大小写别名和额外执行主体混入。
func readWorkflowIssueRequest(w http.ResponseWriter, r *http.Request) (workflowIssueWire, string, int) {
	var in workflowIssueWire
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.Path != workflowIssuePath || r.URL.EscapedPath() != r.URL.Path ||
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
	fields, ok := workerObject(raw, "execution_subject", "binding", "target", "authorization_ref")
	if err != nil || !ok || json.Unmarshal(raw, &in) != nil ||
		in.Subject != "WORKFLOW" || in.Target.Kind != "MCP" ||
		!workerFields(fields["binding"], &in.Binding, "task_id", "attempt_id", "run_id", "node_execution_id",
			"execution_epoch", "version_id", "invocation_id") ||
		!workerFields(fields["target"], &in.Target, "kind", "resource_version_ref", "action", "tool_ref") {
		return workflowIssueWire{}, "", 400001
	}
	return in, keys[0], 0
}

func workflowIssueFailure(w http.ResponseWriter, err error) {
	code, message := 503002, "workflow delegation unavailable"
	switch {
	case errors.Is(err, ErrWorkflowNodeDenied):
		code, message = 403001, "access denied"
	case errors.Is(err, ErrWorkflowNodeInput):
		code, message = 400001, "invalid workflow delegation request"
	case errors.Is(err, ErrWorkflowDelegationConflict):
		code, message = 409002, "workflow delegation conflict"
	case errors.Is(err, ErrWorkflowNodePending):
		code, message = 409001, "workflow run binding pending"
	case errors.Is(err, ErrWorkflowDelegationExpired):
		code, message = 409001, "workflow delegation no longer current"
	}
	writeJSON(w, code/1000, code, message, nil)
}
