package identity

import (
	"context"
	"net/http"
	"time"
)

const (
	CreateIdentityBindingOp = "createIdentityBinding"
	DeleteIdentityBindingOp = "deleteIdentityBinding"
)

// BindingScope 包含待查证的操作及完整绑定目标；字段不是已验证事实。
type BindingScope struct {
	Operation string
	Create    *CreateBindingInput
	Delete    *DeleteBindingInput
}

// BindingAuthority 是从可信登记查证的环境、连接和审计主体。
type BindingAuthority struct {
	Environment, Connection, Actor string
}

// BindingAuthorizer 按 TLS 调用方、目标及证据授权；解绑须读回实际绑定范围。
// 无法核验或调用方不能访问目标时须拒绝，不得根据请求自报值直接放行。
type BindingAuthorizer func(*http.Request, BindingScope) (BindingAuthority, error)

type BindingManagementBackend interface {
	CreateBinding(ctx context.Context, in CreateBindingInput) (BindingResult, error)
	DeleteBinding(ctx context.Context, in DeleteBindingInput) (BindingResult, error)
}

type CreateBindingInput struct {
	TenantID, EmployeeID, EnvironmentRef, ConnectionID           string
	Provider, ProviderTenantID, ProviderAppID, ProviderSubjectID string
	EvidenceRef, Actor, Reason, Key                              string
}

type DeleteBindingInput struct {
	BindingID, TenantID, EnvironmentRef, ConnectionID, Actor, Reason, Key string
}

type BindingResult struct {
	BindingID string `json:"binding_id"`
	Status    string `json:"status"`
}

// NewBindingManagementHandlers 为绑定登记和解绑装配独立的受信授权器。
// 两条路径都不接受由普通身份头声明的调用方。
func NewBindingManagementHandlers(
	backend BindingManagementBackend, authorize BindingAuthorizer,
) (map[string]http.Handler, error) {
	if backend == nil || authorize == nil {
		return nil, ErrPolicyUnavailable
	}
	return map[string]http.Handler{
		CreateIdentityBindingOp: guardBindingManagement(createManagedBindingHandler(backend, authorize)),
		DeleteIdentityBindingOp: guardBindingManagement(unlinkManagedBindingHandler(backend, authorize)),
	}, nil
}

// guardBindingManagement 在解析命令前检查实际对端和原幂等键。
func guardBindingManagement(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if workerPeerCertificate(r.TLS, time.Now()) == nil {
			writeJSON(w, 403, 403001, "access denied", nil)
			return
		}
		keys := r.Header.Values("Idempotency-Key")
		if len(keys) != 1 || !idemKey.MatchString(keys[0]) {
			writeJSON(w, 400, 400002, "missing or invalid idempotency key", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// createManagedBindingHandler 将完整目标交给授权器，环境字段只作一致性断言。
func createManagedBindingHandler(backend BindingManagementBackend, authorize BindingAuthorizer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(405)
			return
		}
		var in struct {
			TenantID          string `json:"tenant_id"`
			EmployeeID        string `json:"employee_id"`
			EnvironmentRef    string `json:"environment_ref"`
			Provider          string `json:"provider"`
			ProviderTenantID  string `json:"provider_tenant_id"`
			ProviderAppID     string `json:"provider_app_id"`
			ProviderSubjectID string `json:"provider_subject_id"`
			EvidenceRef       string `json:"evidence_ref"`
			Reason            string `json:"reason"`
		}
		if code := decodeAccountBody(r, &in); code != 0 {
			writeJSON(w, 400, code, "invalid binding request", nil)
			return
		}
		if !runtimeIDs(in.TenantID, in.EmployeeID, in.EnvironmentRef, in.ProviderTenantID,
			in.ProviderAppID, in.ProviderSubjectID, in.EvidenceRef) ||
			!validProvider(in.Provider) || !validReason(in.Reason) {
			writeJSON(w, 400, 400003, "invalid binding parameter", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		command := CreateBindingInput{
			TenantID: in.TenantID, EmployeeID: in.EmployeeID, EnvironmentRef: in.EnvironmentRef,
			Provider: in.Provider, ProviderTenantID: in.ProviderTenantID, ProviderAppID: in.ProviderAppID,
			ProviderSubjectID: in.ProviderSubjectID, EvidenceRef: in.EvidenceRef, Reason: in.Reason,
		}
		facts := command
		grant, err := authorize(r.WithContext(ctx), BindingScope{Operation: CreateIdentityBindingOp, Create: &facts})
		if !acceptBindingAuthority(w, grant, err) {
			return
		}
		if grant.Environment != command.EnvironmentRef {
			writeAccountError(w, ErrPolicyForbidden)
			return
		}
		command.Actor, command.ConnectionID = grant.Actor, grant.Connection
		command.Key = first(r.Header.Values("Idempotency-Key"))
		out, err := backend.CreateBinding(ctx, command)
		if err != nil {
			writeAccountError(w, err)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	})
}

// unlinkManagedBindingHandler 要求授权器按目标绑定读回真实环境与连接。
func unlinkManagedBindingHandler(backend BindingManagementBackend, authorize BindingAuthorizer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			w.WriteHeader(405)
			return
		}
		var in struct {
			TenantID string `json:"tenant_id"`
			Reason   string `json:"reason"`
		}
		if r.ContentLength != 0 {
			if code := decodeAccountBody(r, &in); code != 0 {
				writeJSON(w, 400, code, "invalid binding request", nil)
				return
			}
		}
		if !identifier.MatchString(in.TenantID) || !validReason(in.Reason) {
			writeJSON(w, 400, 400003, "invalid binding parameter", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		command := DeleteBindingInput{BindingID: r.PathValue("binding_id"), TenantID: in.TenantID, Reason: in.Reason}
		if !identifier.MatchString(command.BindingID) {
			writeJSON(w, 400, 400003, "invalid binding target", nil)
			return
		}
		facts := command
		grant, err := authorize(r.WithContext(ctx), BindingScope{Operation: DeleteIdentityBindingOp, Delete: &facts})
		if !acceptBindingAuthority(w, grant, err) {
			return
		}
		command.Actor, command.EnvironmentRef, command.ConnectionID = grant.Actor, grant.Environment, grant.Connection
		command.Key = first(r.Header.Values("Idempotency-Key"))
		out, err := backend.DeleteBinding(ctx, command)
		if err != nil {
			writeAccountError(w, err)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	})
}

// acceptBindingAuthority 不接受缺可信环境或连接的授权结果。
func acceptBindingAuthority(w http.ResponseWriter, grant BindingAuthority, err error) bool {
	if err != nil {
		writeAccountError(w, err)
		return false
	}
	if !runtimeIDs(grant.Environment, grant.Connection, grant.Actor) {
		writeAccountError(w, ErrPolicyUnavailable)
		return false
	}
	return true
}

func validProvider(v string) bool {
	switch v {
	case "wecom", "dingtalk", "feishu", "wechat":
		return true
	}
	return false
}
