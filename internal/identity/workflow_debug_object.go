package identity

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"strings"
	"time"
)

const WorkflowDebugObjectAudience = "workflow-debug-object-authority"
const WorkflowDebugObjectIssue = "issueWorkflowDebugObjectCredentials"
const WorkflowDebugObjectVerify = "verifyWorkflowDebugObjectCredentials"
const workflowDebugObjectAction = "DEBUG_VERSION_READ"

// WorkflowDebugObjectCredentials 是从已验证 DEBUG 原委托交换的下一跳身份，不授予对象或执行权限。
// 独立签名域与密钥保证原调试、BFF、草稿和运行凭据不能直接作为判权身份。
type WorkflowDebugObjectCredentials struct {
	source *WorkflowDebugCredentials
	target *sessionCredentialExchange
}

type debugObjectClaims struct {
	taskClaims
	Issued time.Time `json:"issued_at"`
}

func NewWorkflowDebugObjectCredentials(source *WorkflowDebugCredentials, key []byte) (*WorkflowDebugObjectCredentials, error) {
	if source == nil || source.source == nil || source.target == nil {
		return nil, ErrInvalidLogin
	}
	target, err := newSessionCredentialExchange(source.target.store, key, WorkflowDebugObjectAudience)
	if err != nil || target.key == source.target.key || target.key == source.source.key {
		return nil, ErrInvalidLogin
	}
	return &WorkflowDebugObjectCredentials{source: source, target: target}, nil
}

func debugObjectOperation(workflow, version string) string {
	if !debugVersionID.MatchString(workflow) || !debugVersionID.MatchString(version) {
		return ""
	}
	return "authorize-debug-version:" + workflow + ":" + version
}

func validDebugObjectOperation(op string) bool {
	parts := strings.Split(op, ":")
	return len(parts) == 3 && op == debugObjectOperation(parts[1], parts[2])
}

// issue 在线验真原委托，并继承其更早失效期限，不接受自报员工或作用域。
func (s *WorkflowDebugObjectCredentials) issue(ctx context.Context, original, workflow, version string) (string, error) {
	op := debugObjectOperation(workflow, version)
	if op == "" {
		return "", ErrCredentialInvalid
	}
	p, err := s.source.verify(ctx, original, debugOperation(workflow, version))
	if err != nil {
		return "", err
	}
	_, body, _ := strings.Cut(original, ".")
	payload, _, _ := strings.Cut(body, ".")
	var old taskClaims
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || json.Unmarshal(raw, &old) != nil {
		return "", ErrCredentialInvalid
	}
	now := time.Now().UTC()
	expires := now.Add(taskBFFTTL)
	if old.Expires.Before(expires) {
		expires = old.Expires
	}
	if !now.Before(expires) {
		return "", ErrCredentialExpired
	}
	p.Audience = PlatformAudience
	claims := debugObjectClaims{taskClaims: taskClaims{Principal: p, Expires: expires, Operation: op}, Issued: now}
	return s.sign(claims)
}

func (s *WorkflowDebugObjectCredentials) sign(claims debugObjectClaims) (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	bearer := base64.RawURLEncoding.EncodeToString(nonce[:])
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(s.target.signature(bearer, payload))
	return bearer + "." + payload + "." + sig, nil
}

// verify 仅使用签名载荷取得确切动作；未通过签名与当前会话复核之前，绝不返回其中字段。
func (s *WorkflowDebugObjectCredentials) verify(ctx context.Context, token string) (TaskSession, debugObjectClaims, error) {
	var none debugObjectClaims
	bearer, delegation, ok := strings.Cut(token, ".")
	if !ok || len(token) > 4096 {
		return TaskSession{}, none, ErrCredentialInvalid
	}
	payload, _, ok := strings.Cut(delegation, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	var claims debugObjectClaims
	if !ok || err != nil || json.Unmarshal(raw, &claims) != nil || !validDebugObjectOperation(claims.Operation) {
		return TaskSession{}, none, ErrCredentialInvalid
	}
	p, err := s.target.verifyFor(ctx, bearer, delegation, claims.Operation)
	if err != nil {
		return TaskSession{}, none, err
	}
	now := time.Now()
	if claims.Issued.IsZero() || claims.Issued.After(now) || !claims.Issued.Before(claims.Expires) ||
		claims.Expires.Sub(claims.Issued) > taskBFFTTL || !now.Before(claims.Expires) {
		return TaskSession{}, none, ErrCredentialInvalid
	}
	return p, claims, nil
}

// Handlers 交换只能由 Definition 发起，验真只能由 Governance 发起，均要求已验证的直接 mTLS 对端。
func (s *WorkflowDebugObjectCredentials) Handlers(definitionPin, governancePin string) (http.Handler, http.Handler, error) {
	i, iErr := PinnedServicePeer(definitionPin, WorkflowDebugObjectIssue)
	v, vErr := PinnedServicePeer(governancePin, WorkflowDebugObjectVerify)
	if iErr != nil || vErr != nil || strings.EqualFold(definitionPin, governancePin) {
		return nil, nil, ErrInvalidLogin
	}
	return s.handler(true, i), s.handler(false, v), nil
}

// Attach 将可选的下一跳操作接到原 DEBUG 路由，不改变其认证条件。
func (s *WorkflowDebugObjectCredentials) Attach(opts *Options, definitionPin, governancePin string) error {
	if opts == nil || opts.Internal == nil || opts.Operations[WorkflowDebugIssue] == nil ||
		opts.Operations[WorkflowDebugVerify] == nil || opts.Operations[WorkflowDebugObjectIssue] != nil ||
		opts.Operations[WorkflowDebugObjectVerify] != nil {
		return ErrInvalidLogin
	}
	i, v, err := s.Handlers(definitionPin, governancePin)
	if err != nil {
		return err
	}
	iPeer, _ := PinnedServicePeer(definitionPin, WorkflowDebugObjectIssue)
	vPeer, _ := PinnedServicePeer(governancePin, WorkflowDebugObjectVerify)
	previous := opts.Internal
	opts.Internal = func(r *http.Request, op string) bool {
		switch op {
		case WorkflowDebugObjectIssue:
			return iPeer(r, op)
		case WorkflowDebugObjectVerify:
			return vPeer(r, op)
		default:
			return previous(r, op)
		}
	}
	opts.Operations[WorkflowDebugObjectIssue], opts.Operations[WorkflowDebugObjectVerify] = i, v
	return nil
}

func (s *WorkflowDebugObjectCredentials) handler(issue bool, peer func(*http.Request, string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		op := WorkflowDebugObjectVerify
		if issue {
			op = WorkflowDebugObjectIssue
		}
		if !peer(r, op) {
			writeJSON(w, 403, 403001, "access denied", nil)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method != http.MethodPost || err != nil || media != "application/json" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var audience, credential, workflow, version string
		fields := map[string]*string{"audience": &audience, "credential": &credential}
		if issue {
			fields["workflow_id"], fields["version_id"] = &workflow, &version
		}
		if code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 8192), fields); code != 0 {
			writeJSON(w, 400, code, "invalid debug object credential request", nil)
			return
		}
		if audience != WorkflowDebugObjectAudience {
			writeSessionExchangeError(w, ErrIdentityDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if issue {
			token, err := s.issue(ctx, credential, workflow, version)
			if err != nil {
				writeSessionExchangeError(w, err)
				return
			}
			writeJSON(w, 200, 0, "success", map[string]string{"credential": token})
			return
		}
		s.verifyHTTP(ctx, w, credential)
	})
}

func (s *WorkflowDebugObjectCredentials) verifyHTTP(ctx context.Context, w http.ResponseWriter, token string) {
	p, c, err := s.verify(ctx, token)
	if err != nil {
		writeSessionExchangeError(w, err)
		return
	}
	parts := strings.Split(c.Operation, ":")
	writeJSON(w, 200, 0, "success", map[string]any{"audience": p.Audience, "service": "workflow-definition",
		"tenant_id": p.TenantID, "environment_ref": p.EnvironmentRef, "employee_id": p.EmployeeID, "action": workflowDebugObjectAction,
		"workflow_id": parts[1], "version_id": parts[2], "issued_at": c.Issued, "expires_at": c.Expires})
}
