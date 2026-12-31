package identity

import (
	"context"
	"errors"
	"net/http"
	"time"
)

const SubmitIdentityRevocationOp = "submitIdentityRevocation"

// RevocationScope 是授权所需的目标范围，不包含回执键，也不接受客户端自报环境或审计主体。
// 所有字段均来自待核验的请求，不是已确认的权威事实。
type RevocationScope struct {
	TargetKind, TargetID, TenantID, Reason, EvidenceRef string
}

// RevocationAuthorizer 从已校验的 TLS 对端和可信登记确定身份及环境，
// 核验租户、目标、原因与权威证据的关系和动作权限，返回可信审计主体。
// 无法查证时必须拒绝；同键重放不可绕过此检查。
type RevocationAuthorizer func(*http.Request, RevocationScope) (RevocationPrincipal, error)

// RevocationPrincipal 由授权器从受信登记取得；调用方引用在证书轮换后保持稳定。
// Actor 是审计主体，既不从请求体取得，也不能代替服务调用方。
type RevocationPrincipal struct {
	Environment, Caller, Actor string
}

func (p RevocationPrincipal) valid() bool {
	return identifier.MatchString(p.Environment) && identifier.MatchString(p.Caller) &&
		identifier.MatchString(p.Actor)
}

type RevocationBackend interface {
	SubmitRevocation(ctx context.Context, in RevocationInput) (RevocationResult, error)
}

type RevocationInput struct {
	TargetKind, TargetID, TenantID, Reason, EvidenceRef, Key string
	RevocationPrincipal
}

type RevocationResult struct {
	RevocationID string `json:"revocation_id"`
	TargetKind   string `json:"target_kind"`
	TargetID     string `json:"target_id"`
	RevokedAt    string `json:"revoked_at"`
}

// NewRevocationHandler 创建撤权命令，缺少权威授权器时不装配。
// 后端原子提交撤权事实、审计和发件箱记录；成功不表示通知已送达。
// 重放先重新授权，再由后端返回原来的撤权事实。
func NewRevocationHandler(backend RevocationBackend, authorize RevocationAuthorizer) (http.Handler, error) {
	if backend == nil || authorize == nil {
		return nil, ErrPolicyUnavailable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(405)
			return
		}
		if workerPeerCertificate(r.TLS, time.Now()) == nil {
			writeJSON(w, 403, 403001, "access denied", nil)
			return
		}
		keys := r.Header.Values("Idempotency-Key")
		if len(keys) != 1 || !idemKey.MatchString(keys[0]) {
			writeJSON(w, 400, 400002, "missing or invalid idempotency key", nil)
			return
		}
		var in struct {
			TargetKind  string `json:"target_kind"`
			TargetID    string `json:"target_id"`
			TenantID    string `json:"tenant_id"`
			Reason      string `json:"reason"`
			EvidenceRef string `json:"evidence_ref"`
		}
		if code := decodeAccountBody(r, &in); code != 0 {
			writeJSON(w, 400, code, "invalid revocation request", nil)
			return
		}
		if !validRevocationKind(in.TargetKind) || !identifier.MatchString(in.TargetID) ||
			!identifier.MatchString(in.TenantID) || !validRevocationReason(in.Reason) ||
			!identifier.MatchString(in.EvidenceRef) {
			writeJSON(w, 400, 400003, "invalid revocation parameter", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		// 只传入待核验范围，不让授权器用幂等键决定访问权限。
		scope := RevocationScope{
			TargetKind: in.TargetKind, TargetID: in.TargetID, TenantID: in.TenantID,
			Reason: in.Reason, EvidenceRef: in.EvidenceRef,
		}
		principal, err := authorize(r.WithContext(ctx), scope)
		if err != nil {
			writeAccountError(w, err)
			return
		}
		if !principal.valid() {
			writeJSON(w, 503, 503002, "revocation authority unavailable", nil)
			return
		}
		out, err := backend.SubmitRevocation(ctx, RevocationInput{
			TargetKind: in.TargetKind, TargetID: in.TargetID, TenantID: in.TenantID,
			Reason: in.Reason, EvidenceRef: in.EvidenceRef, Key: keys[0], RevocationPrincipal: principal,
		})
		if errors.Is(err, ErrRequestMismatch) {
			writeJSON(w, http.StatusConflict, 409002, "idempotency key conflict", nil)
			return
		}
		if err != nil {
			writeAccountError(w, err)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	}), nil
}

func validRevocationKind(v string) bool {
	switch v {
	case "binding", "session", "employee", "delegation":
		return true
	}
	return false
}

func validRevocationReason(v string) bool {
	switch v {
	case "source_unlinked", "employee_disabled", "device_unmanaged", "manual_security", "delegation_invalidated":
		return true
	}
	return false
}
