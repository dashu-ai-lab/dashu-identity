package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

const (
	GetAuthPolicyOperation = "getAuthPolicy"
	PutAuthPolicyOperation = "putAuthPolicy"
)

var (
	ErrPolicyConflict     = errors.New("authentication policy version or request conflict")
	ErrPolicyPrecondition = errors.New("authentication policy expected revision mismatch")
	ErrPolicyForbidden    = errors.New("authentication policy action forbidden")
	ErrPolicyUnavailable  = errors.New("authentication policy authority unavailable")
)

// AuthPolicyScopeResolver 由可信装配侧判定租户是否为独立企业租户。
// 该能力是可选窄端口，不把租户类型交给请求头或正文自报。
type AuthPolicyScopeResolver interface {
	EnterpriseTenant(context.Context, string) (bool, error)
}

// ValidatePolicyMethodScope 按租户类型锁定认证来源，返回已登记拒绝码。
// 企业租户仅允许同一已核验企业的企业来源且 directory 入驻；个人租户只允许 internal 目录源。
func ValidatePolicyMethodScope(enterprise bool, c AuthPolicyChange) int {
	// 企业租户禁止平台密码、个人微信与逐人审批准入，不作兼容降级。
	if enterprise {
		if c.DirectorySource == "internal" || c.EnrollmentMode != "directory" {
			return specconst.CodeStateConflict
		}
		for _, method := range c.Methods {
			if method.Method == "localaccount" || method.Method == "wechat" {
				return specconst.CodeStateConflict
			}
		}
		return specconst.CodeSuccess
	}
	// 默认个人租户的目录来源固定为内部目录，不采信企业目录断言。
	if c.DirectorySource != "internal" {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

type AuthMethod struct {
	Method       string `json:"method"`
	ConnectionID string `json:"connection_id,omitempty"`
}

type AuthPolicySettings struct {
	Methods          []AuthMethod `json:"methods"`
	AllowMultiSource bool         `json:"allow_multi_source"`
	DirectorySource  string       `json:"directory_source"`
	EnrollmentMode   string       `json:"enrollment_mode"`
}

type AuthPolicy struct {
	Tenant   string `json:"tenant_id"`
	Revision int64  `json:"revision"`
	AuthPolicySettings
}

type AuthPolicyChange struct {
	ExpectedRevision *int64 `json:"expected_revision"`
	AuthPolicySettings
	Reason string `json:"reason"`
}

// Normalize validates a full replacement, without assigning any authorization.
func (c *AuthPolicyChange) Normalize() bool {
	if c.ExpectedRevision == nil || *c.ExpectedRevision < 0 || *c.ExpectedRevision >= 1<<53-1 ||
		len(c.Methods) < 1 || len(c.Methods) > 5 || (len(c.Methods) > 1 && !c.AllowMultiSource) ||
		!utf8.ValidString(c.Reason) || c.Reason == "" || len(c.Reason) > 500 || strings.TrimSpace(c.Reason) != c.Reason || strings.ContainsFunc(c.Reason, unicode.IsControl) {
		return false
	}
	switch c.DirectorySource {
	case "internal", "wecom", "dingtalk", "feishu":
	default:
		return false
	}
	switch c.EnrollmentMode {
	case "admin", "invite", "approval", "directory":
	default:
		return false
	}
	seen := map[string]bool{}
	connections := map[string]bool{}
	for _, m := range c.Methods {
		if seen[m.Method] {
			return false
		}
		seen[m.Method] = true
		switch m.Method {
		case "localaccount":
			if m.ConnectionID != "" {
				return false
			}
		case "wecom", "dingtalk", "feishu", "wechat":
			if !identifier.MatchString(m.ConnectionID) || m.ConnectionID == "." || m.ConnectionID == ".." ||
				connections[m.ConnectionID] {
				return false
			}
			connections[m.ConnectionID] = true
		default:
			return false
		}
	}
	c.Methods = append([]AuthMethod(nil), c.Methods...)
	sort.Slice(c.Methods, func(i, j int) bool { return c.Methods[i].Method < c.Methods[j].Method })
	return true
}

type AuthPolicyBackend interface {
	GetAuthPolicy(context.Context, string) (AuthPolicy, error)
	PutAuthPolicy(context.Context, string, string, string, AuthPolicyChange) (AuthPolicy, error)
}

// AuthPolicyAuthorizer must resolve the audit actor and current tenant-specific
// permission from verified identity, not from caller-supplied actor headers.
// Return ErrNotFound for a hidden tenant, or ErrPolicyForbidden when the tenant
// is visible but the requested operation is not allowed. An indeterminate
// decision is an authority failure, never an authorization decision.
type AuthPolicyAuthorizer func(*http.Request, string, string) (string, error)

func NewAuthPolicyHandlers(store AuthPolicyBackend, authorize AuthPolicyAuthorizer) (map[string]http.Handler, error) {
	if store == nil || authorize == nil {
		return nil, ErrPolicyUnavailable
	}
	makeHandler := func(operation, method string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				w.Header().Set("Allow", method)
				w.WriteHeader(405)
				return
			}
			if workerPeerCertificate(r.TLS, time.Now()) == nil {
				writeJSON(w, 403, 403001, "access denied", nil)
				return
			}
			tenant := r.PathValue("tenant_id")
			if !identifier.MatchString(tenant) {
				writePolicyError(w, ErrNotFound)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			actor, err := authorize(r.WithContext(ctx), tenant, operation)
			if err != nil {
				switch {
				case errors.Is(err, ErrNotFound):
					writeJSON(w, 404, 404001, "not found", nil)
				case errors.Is(err, ErrPolicyForbidden):
					writeJSON(w, 403, 403001, "access denied", nil)
				default:
					writePolicyError(w, ErrPolicyUnavailable)
				}
				return
			}
			if !identifier.MatchString(actor) {
				writePolicyError(w, ErrPolicyUnavailable)
				return
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery {
				writeJSON(w, 400, 400003, "invalid query", nil)
				return
			}
			var policy AuthPolicy
			if operation == GetAuthPolicyOperation {
				policy, err = store.GetAuthPolicy(ctx, tenant)
			} else {
				keys := r.Header.Values("Idempotency-Key")
				if len(keys) != 1 || !idemKey.MatchString(keys[0]) {
					writeJSON(w, 400, 400002, "missing or invalid idempotency key", nil)
					return
				}
				media, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
				raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
				if mediaErr != nil || media != "application/json" || readErr != nil || !utf8.Valid(raw) {
					writeJSON(w, 400, 400001, "invalid policy request", nil)
					return
				}
				fields, ok := exactJSONObject(raw, "expected_revision", "methods", "allow_multi_source", "directory_source", "enrollment_mode", "reason")
				var change AuthPolicyChange
				var methods []json.RawMessage
				multiSource := string(fields["allow_multi_source"])
				if !ok || (multiSource != "true" && multiSource != "false") || json.Unmarshal(fields["methods"], &methods) != nil || json.Unmarshal(raw, &change) != nil {
					writeJSON(w, 400, 400001, "invalid policy request", nil)
					return
				}
				for _, item := range methods {
					if _, local := exactJSONObject(item, "method"); !local {
						v, external := exactJSONObject(item, "method", "connection_id")
						var connection string
						if !external || json.Unmarshal(v["connection_id"], &connection) != nil || connection == "" {
							writeJSON(w, 400, 400001, "invalid policy method", nil)
							return
						}
					}
				}
				if !change.Normalize() {
					writeJSON(w, 400, 400003, "invalid policy settings", nil)
					return
				}
				// 租户类型由可信装配侧判定，拒绝在写入前生效，不改员工绑定。
				if resolver, ok := store.(AuthPolicyScopeResolver); ok {
					enterprise, scopeErr := resolver.EnterpriseTenant(ctx, tenant)
					if scopeErr != nil {
						writePolicyError(w, ErrPolicyUnavailable)
						return
					}
					if code := ValidatePolicyMethodScope(enterprise, change); code != specconst.CodeSuccess {
						writeJSON(w, specconst.StatusOf(code), code, "authentication policy conflict", nil)
						return
					}
				}
				policy, err = store.PutAuthPolicy(ctx, tenant, actor, keys[0], change)
			}
			if err != nil {
				writePolicyError(w, err)
				return
			}
			writeJSON(w, 200, 0, "success", policy)
		})
	}
	return map[string]http.Handler{GetAuthPolicyOperation: makeHandler(GetAuthPolicyOperation, http.MethodGet), PutAuthPolicyOperation: makeHandler(PutAuthPolicyOperation, http.MethodPut)}, nil
}

func writePolicyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSON(w, 404, 404001, "not found", nil)
	case errors.Is(err, ErrRequestMismatch):
		writeJSON(w, 409, 409002, "idempotency key conflict", nil)
	case errors.Is(err, ErrPolicyPrecondition):
		writeJSON(w, 412, 412001, "authentication policy precondition failed", nil)
	case errors.Is(err, ErrPolicyConflict):
		writeJSON(w, 409, 409001, "authentication policy conflict", nil)
	case errors.Is(err, ErrInvalidLogin):
		writeJSON(w, 400, 400003, "invalid policy settings", nil)
	default:
		writeJSON(w, 503, 503002, "authentication policy unavailable", nil)
	}
}
