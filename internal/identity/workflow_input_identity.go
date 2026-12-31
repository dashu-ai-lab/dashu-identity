package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"time"
)

const WorkflowInputVerificationPath = Internal + "/workflow-input-verifications"
const WorkflowInputAudience = "governance:INPUT_READ"

// WorkflowInputFact 是当前工作负载身份，不包含员工权限或任务授权。
// 只能由主库权威返回，调用者仍须独立检查原派发及输入策略。
type WorkflowInputFact struct {
	Tenant      string    `json:"tenant_id"`
	Environment string    `json:"environment_ref"`
	Holder      string    `json:"engine_ref"`
	Proof       string    `json:"certificate_thumbprint"`
	Audience    string    `json:"audience"`
	Expires     time.Time `json:"expires_at"`
}

// WorkflowInputIdentity 只核验固定受众，不接受正文选择其他阶段。
type WorkflowInputIdentity interface {
	VerifyWorkflowInput(context.Context, string, string) (WorkflowInputFact, error)
}

// ValidWorkflowInputProof 要求实际 TLS 叶证书的规范小写摘要。
func ValidWorkflowInputProof(proof string) bool {
	raw, err := hex.DecodeString(proof)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == proof
}

// WorkflowInputDigest 仅允许 32 字节随机不透明凭据的规范编码；查询只使用摘要。
func WorkflowInputDigest(token string) ([32]byte, bool) {
	if len(token) != 43 {
		return [32]byte{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	defer clear(raw)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(token)), true
}

// NewWorkflowInputVerification 只信任专用 Governance 对端，不是公开身份查询接口。
// 由 Governance 从已验证 Engine TLS 连接提取证明，禁止代理身份头或员工令牌。
func NewWorkflowInputVerification(pin string, authority WorkflowInputIdentity) (http.Handler, error) {
	if !ValidWorkflowInputProof(pin) || authority == nil {
		return nil, ErrWorkflowNodeInput
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		peer := workerPeerCertificate(r.TLS, time.Now())
		if peer == nil {
			workflowInputIdentityFailure(w, ErrWorkflowNodeDenied)
			return
		}
		digest := sha256.Sum256(peer.Raw)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(pin)) != 1 {
			workflowInputIdentityFailure(w, ErrWorkflowNodeDenied)
			return
		}
		verifyWorkflowInput(w, r, authority)
	}), nil
}

// verifyWorkflowInput 每次请求重新查询，不缓存成功、不自动重试。
// 身份核验仅返回有限期事实，不返回原凭据或授权引用。
func verifyWorkflowInput(w http.ResponseWriter, r *http.Request, authority WorkflowInputIdentity) {
	token, proof, ok := readWorkflowInputVerification(w, r)
	if !ok {
		workflowInputIdentityFailure(w, ErrWorkflowNodeInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	fact, err := authority.VerifyWorkflowInput(ctx, token, proof)
	if err != nil {
		workflowInputIdentityFailure(w, err)
		return
	}
	if ctx.Err() != nil || !runtimeIDs(fact.Tenant, fact.Environment, fact.Holder) ||
		fact.Proof != proof || fact.Audience != WorkflowInputAudience || !time.Now().Before(fact.Expires) ||
		fact.Expires.After(time.Now().Add(5*time.Minute)) {
		workflowInputIdentityFailure(w, ErrWorkflowNodeUnavailable)
		return
	}
	writeJSON(w, 200, 0, "success", fact)
}

// 身份读回只暴露已确认的拒绝和输入错误；其他错误统一为不可用。
func workflowInputIdentityFailure(w http.ResponseWriter, err error) {
	code, message := 503002, "workflow input identity unavailable"
	switch {
	case errors.Is(err, ErrWorkflowNodeDenied):
		code, message = 403001, "access denied"
	case errors.Is(err, ErrWorkflowNodeInput):
		code, message = 400001, "invalid workflow input identity request"
	}
	writeJSON(w, code/1000, code, message, nil)
}

// 请求只允许凭据和受信对端证明，不接收指定受众或其他授权通道。
func readWorkflowInputVerification(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		r.Method != http.MethodPost || r.URL.EscapedPath() != WorkflowInputVerificationPath ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("X-Task-Delegation")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 {
		return "", "", false
	}
	var token, proof string
	fields := map[string]*string{"input_bearer": &token, "certificate_thumbprint": &proof}
	if decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 4096), fields) != 0 {
		return "", "", false
	}
	_, valid := WorkflowInputDigest(token)
	return token, proof, valid && ValidWorkflowInputProof(proof)
}
