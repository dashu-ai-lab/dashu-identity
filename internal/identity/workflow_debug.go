package identity

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const WorkflowDebugAudience = "workflow-definition-debug"
const WorkflowDebugIssue = "issueWorkflowDebugCredentials"
const WorkflowDebugVerify = "verifyWorkflowDebugCredentials"

var debugVersionID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// WorkflowDebugCredentials 从当前 BFF 会话交换专用的设计态调试身份。
// 与草稿、发布和运行委托使用不同的签名域；既不生成任务，也不决定对象权限。
// Governance 与 Definition 分别使用独立的已验证 TLS 客户端证书访问两个操作。
type WorkflowDebugCredentials struct {
	source *TaskBFF
	target *sessionCredentialExchange
}

// NewWorkflowDebugCredentials 复用 Identity 已有会话权威，不新增凭据数据库。
// 独立密钥仅留在 Identity，消费者必须走在线验证，不能自行构造调试身份。
func NewWorkflowDebugCredentials(source *TaskBFF, key []byte) (*WorkflowDebugCredentials, error) {
	if source == nil || source.sessionCredentialExchange == nil {
		return nil, ErrInvalidLogin
	}
	target, err := newSessionCredentialExchange(source.store, key, WorkflowDebugAudience)
	if err != nil || target.key == source.key {
		return nil, ErrInvalidLogin
	}
	return &WorkflowDebugCredentials{source: source, target: target}, nil
}

// debugOperation 将唯一允许的动作和两个精确对象绑定到签名材料中。
// UUID 不允许别名、路径片段或分隔符注入，也不接受通配版本。
func debugOperation(workflow, version string) string {
	if !debugVersionID.MatchString(workflow) || !debugVersionID.MatchString(version) {
		return ""
	}
	return "read-debug-version:" + workflow + ":" + version
}

func validDebugOperation(operation string) bool {
	parts := strings.Split(operation, ":")
	return len(parts) == 3 && operation == debugOperation(parts[1], parts[2])
}

// issue 先在线验证原 BFF 凭据，再从已验签的载荷取原始有效期。
// 交换不能延长原委托期限，也不能在刷新、登出或切换范围后恢复旧会话。
func (s *WorkflowDebugCredentials) issue(ctx context.Context, bearer, delegation, operation string) (string, error) {
	if !validDebugOperation(operation) {
		return "", ErrCredentialInvalid
	}
	p, err := s.source.verify(ctx, bearer, delegation)
	if err != nil {
		return "", err
	}
	payload, _, _ := strings.Cut(delegation, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	var original taskClaims
	if err != nil || json.Unmarshal(raw, &original) != nil {
		return "", ErrCredentialInvalid
	}
	if !original.Expires.After(time.Now()) {
		return "", ErrCredentialExpired
	}
	// verify 返回 BFF 受众；签名主体恢复已验证的原平台会话，供在线复核。
	p.Audience = PlatformAudience
	return s.sign(p, original.Expires, operation)
}

// sign 签发不可扩权的三段凭据，原 BFF bearer 与平台 token 均不进入新凭据。
// 同一个原委托可交换多个目标，但每枚凭据只绑定一个确切 DEBUG 版本。
func (s *WorkflowDebugCredentials) sign(p TaskSession, expires time.Time, operation string) (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	bearer := base64.RawURLEncoding.EncodeToString(nonce[:])
	raw, err := json.Marshal(taskClaims{Principal: p, Expires: expires, Operation: operation})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(s.target.signature(bearer, payload))
	return bearer + "." + payload + "." + sig, nil
}

// verify 将请求中的确切版本作为验证条件，而非信任调用方提供的员工或租户。
// 复用原会话权威的在线撤权检查，不允许通过本地签名校验降级为离线授权。
func (s *WorkflowDebugCredentials) verify(ctx context.Context, token, operation string) (TaskSession, error) {
	bearer, delegation, ok := strings.Cut(token, ".")
	if !ok || len(token) > 4096 || !validDebugOperation(operation) {
		return TaskSession{}, ErrCredentialInvalid
	}
	return s.target.verifyFor(ctx, bearer, delegation, operation)
}

// Handlers 返回仅限明确证书固定值的签发、校验处理器。
// 即使外层路由配置错误，治理以外的主体也不能交换，Definition 以外不能校验。
func (s *WorkflowDebugCredentials) Handlers(governancePin, definitionPin string) (http.Handler, http.Handler, error) {
	issue, err := PinnedServicePeer(governancePin, WorkflowDebugIssue)
	verify, verifyErr := PinnedServicePeer(definitionPin, WorkflowDebugVerify)
	if err != nil || verifyErr != nil || strings.EqualFold(governancePin, definitionPin) {
		return nil, nil, ErrInvalidLogin
	}
	return s.handler(true, issue), s.handler(false, verify), nil
}

// Attach 在已有完整服务认证链上安装两个专用操作，默认不开放任何新入口。
// 调用方须先配置对应 CA；本方法不改变其他内部操作的认证条件。
func (s *WorkflowDebugCredentials) Attach(opts *Options, governancePin, definitionPin string) error {
	if opts == nil || opts.Internal == nil || opts.Operations == nil ||
		opts.Operations[WorkflowDebugIssue] != nil || opts.Operations[WorkflowDebugVerify] != nil {
		return ErrInvalidLogin
	}
	issue, verify, err := s.Handlers(governancePin, definitionPin)
	if err != nil {
		return err
	}
	issuePeer, _ := PinnedServicePeer(governancePin, WorkflowDebugIssue)
	verifyPeer, _ := PinnedServicePeer(definitionPin, WorkflowDebugVerify)
	previous := opts.Internal
	opts.Internal = func(r *http.Request, op string) bool {
		switch op {
		case WorkflowDebugIssue:
			return issuePeer(r, op)
		case WorkflowDebugVerify:
			return verifyPeer(r, op)
		default:
			return previous(r, op)
		}
	}
	opts.Operations[WorkflowDebugIssue], opts.Operations[WorkflowDebugVerify] = issue, verify
	return nil
}

// handler 只接受固定受众、确切版本和对应的凭据字段。
// 校验只返回最小身份投影，避免泄漏内部会话、设备与原 BFF 凭据。
func (s *WorkflowDebugCredentials) handler(issue bool, peer func(*http.Request, string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		op := WorkflowDebugVerify
		if issue {
			op = WorkflowDebugIssue
		}
		if !peer(r, op) {
			writeJSON(w, 403, 403001, "access denied", nil)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method != http.MethodPost || err != nil || media != "application/json" ||
			r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var audience, workflow, version, bearer, delegation, token string
		fields := map[string]*string{"audience": &audience, "workflow_id": &workflow, "version_id": &version}
		if issue {
			fields["service_token"], fields["delegation"] = &bearer, &delegation
		} else {
			fields["credential"] = &token
		}
		if code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 8192), fields); code != 0 {
			writeJSON(w, 400, code, "invalid debug credential request", nil)
			return
		}
		operation := debugOperation(workflow, version)
		if audience != WorkflowDebugAudience || operation == "" {
			writeSessionExchangeError(w, ErrIdentityDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if issue {
			token, err = s.issue(ctx, bearer, delegation, operation)
			if err != nil {
				writeSessionExchangeError(w, err)
				return
			}
			writeJSON(w, 200, 0, "success", map[string]string{"credential": token})
			return
		}
		p, err := s.verify(ctx, token, operation)
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		writeJSON(w, 200, 0, "success", map[string]string{
			"employee_id": p.EmployeeID, "tenant_id": p.TenantID, "environment_ref": p.EnvironmentRef,
			"audience": p.Audience, "service": "governance", "workflow_id": workflow, "version_id": version,
		})
	})
}
