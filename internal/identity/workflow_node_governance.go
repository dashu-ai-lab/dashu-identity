package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

// 路径由接收方契约固定；资源、节点及工具引用不会拼接进请求地址。
const workflowNodeGovernancePath = "/internal/v1/workflow-runtime-authorizations"

// 这是跨服务证据的最大时钟偏差，不是委托、凭据或节点租约的有效期。
// 部署需保持两端时钟同步；超过窗口时拒绝，不使用 Identity 收包时间覆盖上游时间。
const workflowNodeEvidenceWindow = 5 * time.Second

// WorkflowNodePhase 区分三次独立在线检查，不包含派发、版本读取或 Worker 的动作。
type WorkflowNodePhase string

const (
	WorkflowNodeIssue    WorkflowNodePhase = "ISSUE"
	WorkflowNodeExchange WorkflowNodePhase = "EXCHANGE"
	WorkflowNodeVerify   WorkflowNodePhase = "VERIFY"
)

var (
	// ErrWorkflowNodePending 只允许用相同任务、尝试及节点重新核验，不证明启动或签发失败。
	ErrWorkflowNodePending     = errors.New("workflow node run binding pending")
	ErrWorkflowNodeDenied      = errors.New("workflow node authorization denied")
	ErrWorkflowNodeUnavailable = errors.New("workflow node authority unavailable")
	ErrWorkflowNodeInput       = errors.New("invalid workflow node authority input")
	workflowNodeUUID           = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
	)
)

// WorkflowNodeBinding 绑定 Engine 已持久化的调用意图；纪元以字符串传输，避免整数精度损失。
// Authorization 是节点授权引用，不是启动派发引用、员工委托或访问令牌。
type WorkflowNodeBinding struct {
	Phase         WorkflowNodePhase `json:"phase"`
	Authorization string            `json:"authorization_ref"`
	Task          string            `json:"task_id"`
	Attempt       string            `json:"attempt_id"`
	Run           string            `json:"run_id"`
	Node          string            `json:"node_execution_id"`
	Epoch         string            `json:"execution_epoch"`
	Version       string            `json:"version_id"`
	Invocation    string            `json:"invocation_id"`
	Resource      string            `json:"resource_version_ref"`
	Action        string            `json:"action"`
	Tool          string            `json:"tool_ref"`
}

// WorkflowNodeRequest 只允许已确切选定工具的 W1 节点；委托和凭据引用由 Identity 本域取得。
// EXCHANGE 和 VERIFY 必须读回原节点授权引用，不接受兑换方自报的替代引用。
type WorkflowNodeRequest struct {
	WorkflowNodeBinding
	Delegation string `json:"delegation_ref,omitempty"`
	Credential string `json:"credential_id,omitempty"`
}

// WorkflowNodeScope 只能由已认证持有者、部署配置及 Identity 原记录构造，不从 HTTP 正文反填。
// Tenant 约束出站凭据，不发送自报租户字段；兑换及核验还必须与原员工归因一致。
type WorkflowNodeScope struct {
	Tenant, Environment, Holder, Audience, Employee string
}

// WorkflowNodeEvidence 是 Governance 当前的判定证据，不是可缓存的发送许可或签发凭据。
// 调用方仍须进行本域的原记录校验，并在网关物理发送前执行独立准入及计量。
type WorkflowNodeEvidence struct {
	WorkflowNodeBinding
	Employee    string    `json:"employee_id"`
	Environment string    `json:"environment_ref"`
	Holder      string    `json:"execution_subject_ref"`
	Audience    string    `json:"audience"`
	Policy      string    `json:"policy_revision"`
	CheckedAt   time.Time `json:"checked_at"`
}

// WorkflowNodeCredentialSource 申请 Governance 专用阶段凭据，不转发 Engine 或网关的 Bearer。
// 实现必须绑定租户、环境、持有者及阶段，不能返回仅凭环境配置即可通用的调用凭据。
type WorkflowNodeCredentialSource interface {
	WorkflowNodeBearer(context.Context, WorkflowNodeScope, WorkflowNodeBinding) (string, error)
}

// WorkflowNodeAuthority 是 Identity 三阶段用例依赖的窄端口，不复用 Worker 任务查询。
type WorkflowNodeAuthority interface {
	AuthorizeWorkflowNode(context.Context, WorkflowNodeScope, WorkflowNodeRequest) (WorkflowNodeEvidence, error)
}

// GovernanceWorkflowNodes 固定治理 HTTPS 源站、专用客户端证书和独立阶段凭据。
// 不使用系统代理、不跟随重定向、不自动重试或缓存权威判定。
type GovernanceWorkflowNodes struct {
	origin      string
	client      *http.Client
	credentials WorkflowNodeCredentialSource
	now         func() time.Time
}

// NewGovernanceWorkflowNodes 仅接受无路径的 HTTPS 源及明确配置的 CA 和 mTLS 身份。
// 凭据来源缺失或证书配置缺失时不创建客户端；部署时不得配置 Worker 证书。
func NewGovernanceWorkflowNodes(origin string, ca []byte, cert tls.Certificate,
	credentials WorkflowNodeCredentialSource) (*GovernanceWorkflowNodes, error) {
	u, err := url.Parse(origin)
	roots := x509.NewCertPool()
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host ||
		len(cert.Certificate) == 0 || cert.PrivateKey == nil ||
		!roots.AppendCertsFromPEM(ca) || credentials == nil {
		return nil, ErrWorkflowNodeInput
	}
	// 新建传输器而不是复用默认传输，避免进程代理或共享客户端改变治理信任边界。
	// 证书由握手核验服务名称与信任链；不允许为了连接自签部署而关闭校验。
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert},
		},
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 4 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &GovernanceWorkflowNodes{origin: origin, client: client, credentials: credentials, now: time.Now}, nil
}

// AuthorizeWorkflowNode 先验证本地作用域和阶段，再请求专用身份，最后核对全部回显字段。
// 只读 POST 不加幂等键；上游故障时不给调用方部分证据或上游返回的诊断正文。
func (a *GovernanceWorkflowNodes) AuthorizeWorkflowNode(ctx context.Context, scope WorkflowNodeScope,
	in WorkflowNodeRequest) (WorkflowNodeEvidence, error) {
	if !in.valid(scope) {
		return WorkflowNodeEvidence{}, ErrWorkflowNodeInput
	}
	if a == nil || a.credentials == nil || a.client == nil || a.now == nil || ctx.Err() != nil {
		return WorkflowNodeEvidence{}, ErrWorkflowNodeUnavailable
	}
	// 只提供精确节点与已认证作用域给凭据工厂；委托、凭据引用不是服务认证材料。
	// 每次请求重新取得阶段凭据，不允许上一个阶段的鉴权结果替代当前阶段。
	token, err := a.credentials.WorkflowNodeBearer(ctx, scope, in.WorkflowNodeBinding)
	if err != nil || len(token) > 8192 || !runtimeBearer.MatchString(token) || ctx.Err() != nil {
		return WorkflowNodeEvidence{}, ErrWorkflowNodeUnavailable
	}
	body, err := json.Marshal(in)
	if err != nil {
		return WorkflowNodeEvidence{}, ErrWorkflowNodeInput
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.origin+workflowNodeGovernancePath,
		bytes.NewReader(body))
	if err != nil {
		return WorkflowNodeEvidence{}, ErrWorkflowNodeUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	// 只转发入口已校验的追踪上下文；无入站关联号的后台调用生成本次请求号。
	// 当前治理响应信封不回显请求号，响应对象由 mTLS、精确节点坐标和时钟共同核对。
	governanceCorrelation(req, rand.Text())
	res, err := a.client.Do(req)
	if err != nil {
		return WorkflowNodeEvidence{}, ErrWorkflowNodeUnavailable
	}
	defer res.Body.Close()
	return readWorkflowNodeEvidence(ctx, res, scope, in.WorkflowNodeBinding, a.now)
}

// valid 以字符串比较规范十进制纪元，拒绝多余阶段引用；W1 不开放模型和续签分支。
func (in WorkflowNodeRequest) valid(scope WorkflowNodeScope) bool {
	epoch, err := strconv.ParseInt(in.Epoch, 10, 64)
	if err != nil || epoch <= 0 || strconv.FormatInt(epoch, 10) != in.Epoch ||
		!workflowNodeUUID.MatchString(in.Run) || !workflowNodeUUID.MatchString(in.Node) ||
		!workflowNodeUUID.MatchString(in.Version) ||
		!runtimeIDs(in.Authorization, in.Task, in.Attempt, in.Invocation, in.Resource, in.Action, in.Tool) ||
		!runtimeIDs(scope.Tenant, scope.Environment, scope.Holder, scope.Audience) {
		return false
	}
	// 首次签发可以从治理取归因；一旦委托存在，后续步骤必须维护原员工绑定。
	// 空引用只允许出现在尚未产生该对象的阶段，不提供阶段降级或自动选择工具。
	switch in.Phase {
	case WorkflowNodeIssue:
		return in.Delegation == "" && in.Credential == "" &&
			(scope.Employee == "" || runtimeIDs(scope.Employee))
	case WorkflowNodeExchange:
		return runtimeIDs(scope.Employee, in.Delegation) && in.Credential == ""
	case WorkflowNodeVerify:
		return runtimeIDs(scope.Employee, in.Delegation, in.Credential)
	default:
		return false
	}
}

// readWorkflowNodeEvidence 先区分上游协议错误与业务拒绝，再核对回显，不缓存结果。
// 不把代理的普通 409、其他业务冲突或形状异常的失败信封解释为待绑定。
func readWorkflowNodeEvidence(ctx context.Context, res *http.Response, scope WorkflowNodeScope,
	in WorkflowNodeBinding, now func() time.Time) (WorkflowNodeEvidence, error) {
	bad := ErrWorkflowNodeUnavailable
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	cache := res.Header.Values("Cache-Control")
	if err != nil || media != "application/json" || len(cache) != 1 || cache[0] != "no-store" {
		return WorkflowNodeEvidence{}, bad
	}
	// 从流中限制已解码正文，而不是依赖 Content-Length；恰好超出一字节也不可接受。
	const limit = 32 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var reply struct {
		Code    *int            `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err != nil || len(raw) > limit || !workerFields(raw, &reply, "code", "message", "data") ||
		reply.Code == nil || reply.Message == "" || ctx.Err() != nil {
		return WorkflowNodeEvidence{}, bad
	}
	if res.StatusCode != http.StatusOK || *reply.Code != 0 || reply.Message != "success" {
		return WorkflowNodeEvidence{}, workflowNodeFailure(res.StatusCode, *reply.Code, reply.Data)
	}
	var evidence WorkflowNodeEvidence
	if !workerFields(reply.Data, &evidence, "phase", "authorization_ref", "task_id", "attempt_id", "run_id",
		"node_execution_id", "execution_epoch", "version_id", "invocation_id", "resource_version_ref", "action",
		"tool_ref", "employee_id", "environment_ref", "execution_subject_ref", "audience", "policy_revision",
		"checked_at") {
		return WorkflowNodeEvidence{}, bad
	}
	if !evidence.matches(scope, in, now()) || ctx.Err() != nil {
		return WorkflowNodeEvidence{}, bad
	}
	return evidence, nil
}

// matches 比较本地受信持有者、原归因和预期受众，不以对方自报替代本地约束。
// 证据时钟窗口与 Governance 对 Engine 的窗口一致；过旧或未来漂移时均拒绝。
func (e WorkflowNodeEvidence) matches(scope WorkflowNodeScope, in WorkflowNodeBinding, now time.Time) bool {
	return e.WorkflowNodeBinding == in && e.Holder == scope.Holder && e.Audience == scope.Audience &&
		e.Environment == scope.Environment && runtimeIDs(e.Employee, e.Policy) &&
		(scope.Employee == "" || e.Employee == scope.Employee) && !e.CheckedAt.IsZero() &&
		!e.CheckedAt.Before(now.Add(-workflowNodeEvidenceWindow)) &&
		!e.CheckedAt.After(now.Add(workflowNodeEvidenceWindow))
}

// workflowNodeFailure 只映射本接口明确登记的拒绝与待绑定，其余均为权威不可用。
func workflowNodeFailure(status, code int, data json.RawMessage) error {
	if string(bytes.TrimSpace(data)) != "null" || code/1000 != status {
		return ErrWorkflowNodeUnavailable
	}
	switch code {
	case 403001, 404001:
		return ErrWorkflowNodeDenied
	case 409001:
		return ErrWorkflowNodePending
	default:
		return ErrWorkflowNodeUnavailable
	}
}

var _ WorkflowNodeAuthority = (*GovernanceWorkflowNodes)(nil)
