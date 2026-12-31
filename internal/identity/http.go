package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const Public = "/api/v1/identity"
const Internal = "/internal/v1/identity"

// Operations enable only when the complete adapter and authorization chain are installed.
// Internal must authenticate and authorize the actual service, not a forwarded identity header.
type Options struct {
	Operations map[string]http.Handler
	Internal   func(*http.Request, string) bool
	// WorkflowIssue 只接收独立 Engine 对端，其签发请求不走 Worker 的授权回调。
	WorkflowIssue    *WorkflowIssueEndpoint
	WorkflowExchange *WorkflowExchangeEndpoint
	// GatewayVerification owns its own peer authentication, not the generic internal callback.
	GatewayVerification *GatewayVerificationEndpoint
	// WorkflowVerification is the WORKFLOW VERIFY branch, selected only by the
	// dedicated gateway TLS peer on the gateway-token-verifications route.
	WorkflowVerification *WorkflowVerificationEndpoint
	// VendorAllowed enables only the configured operation for this connection.
	// The callback handler still authenticates the incoming provider request.
	VendorAllowed          func(connectionID, operation string) bool
	LoginProviders         []LoginProvider
	LoginProviderAvailable func(context.Context, LoginProvider) (bool, error)
}

// TenantID is a presentation filter, not an authentication decision.
type LoginProvider struct {
	TenantID     string `json:"-"`
	ConnectionID string `json:"connection_id"`
	Provider     string `json:"provider"`
	DisplayName  string `json:"display_name"`
	LoginEnabled bool   `json:"login_enabled"`
}

type route struct {
	pattern string
	methods []string
	ops     []string
	browser bool
}

var routes = []route{
	{Public + "/login-providers", []string{"GET"}, []string{"listLoginProviders"}, false},
	{Public + "/password-sessions", []string{"POST"}, []string{PasswordSessionOperation}, false},
	{Public + "/login-transactions", []string{"POST"}, []string{"createLoginTransaction"}, false},
	{Public + "/login-transactions/{login_transaction_id}/authorization", []string{"GET"}, []string{"redirectToProvider"}, true},
	{Public + "/callbacks/{connection_id}", []string{"GET", "POST"}, []string{"completeProviderLoginGet", "completeProviderLoginPost"}, true},
	{Public + "/session-exchanges", []string{"POST"}, []string{SessionExchangeOperation}, false},
	{Public + "/sessions/{session_id}", []string{"GET", "DELETE"}, []string{"getPlatformSession", "revokePlatformSession"}, false},
	{Public + "/sessions/{session_id}/renewals", []string{"POST"}, []string{"renewPlatformSession"}, false},
	{Public + "/gateway-token-exchanges", []string{"POST"}, []string{"exchangeNativeGatewayToken"}, false},
	{Internal + "/platform-session-verifications", []string{"POST"}, []string{PlatformVerificationOperation}, false},
	{Internal + "/task-bff-credentials", []string{"POST"}, []string{TaskBFFIssue}, false},
	{Internal + "/task-bff-credential-verifications", []string{"POST"}, []string{TaskBFFVerify}, false},
	{Internal + "/resource-catalog-credentials", []string{"POST"}, []string{ResourceCatalogIssue}, false},
	{Internal + "/resource-catalog-credential-verifications", []string{"POST"}, []string{ResourceCatalogVerify}, false},
	{Internal + "/usage-report-credentials", []string{"POST"}, []string{UsageReportIssue}, false},
	{Internal + "/usage-report-credential-verifications", []string{"POST"}, []string{UsageReportVerify}, false},
	{Internal + "/workflow-draft-credentials", []string{"POST"}, []string{WorkflowDraftIssue}, false},
	{Internal + "/workflow-draft-credential-verifications", []string{"POST"}, []string{WorkflowDraftVerify}, false},
	{Internal + "/workflow-debug-credentials", []string{"POST"}, []string{WorkflowDebugIssue}, false},
	{Internal + "/workflow-debug-credential-verifications", []string{"POST"}, []string{WorkflowDebugVerify}, false},
	{Internal + "/workflow-debug-object-credentials", []string{"POST"}, []string{WorkflowDebugObjectIssue}, false},
	{Internal + "/workflow-debug-object-credential-verifications", []string{"POST"}, []string{WorkflowDebugObjectVerify}, false},
	{Internal + "/task-login-origins", []string{"POST"}, []string{TaskLoginOriginOperation}, false},
	{Internal + "/connections/{connection_id}/employee-bindings/{provider_subject_id}", []string{"PUT"}, []string{BindingSyncOperation}, false},
	{Internal + "/runtime-delegations", []string{"POST"}, []string{WorkerIssueOperation}, false},
	{Internal + "/gateway-token-exchanges", []string{"POST"}, []string{WorkerExchangeOperation}, false},
	{Internal + "/gateway-token-verifications", []string{"POST"}, []string{GatewayVerificationOperation}, false},
	{Internal + "/revocations", []string{"POST"}, []string{"submitIdentityRevocation"}, false},
	{Internal + "/auth-policies/{tenant_id}", []string{"GET", "PUT"}, []string{GetAuthPolicyOperation, PutAuthPolicyOperation}, false},
	{Internal + "/accounts", []string{"POST"}, []string{"createInternalAccount"}, false},
	{Internal + "/accounts/{account_id}", []string{"PATCH"}, []string{"updateInternalAccount"}, false},
	{Internal + "/accounts/{account_id}/password-resets", []string{"POST"}, []string{"resetInternalAccountPassword"}, false},
	{Internal + "/accounts/{account_id}/unlock", []string{"POST"}, []string{"unlockInternalAccount"}, false},
	{Internal + "/accounts/{account_id}/disable", []string{"POST"}, []string{"disableInternalAccount"}, false},
	{Internal + "/bindings", []string{"POST"}, []string{"createIdentityBinding"}, false},
	{Internal + "/bindings/{binding_id}", []string{"DELETE"}, []string{"deleteIdentityBinding"}, false},
	{Public + "/provider-events/{connection_id}", []string{"POST"}, []string{"receiveProviderIdentityEvent"}, true},
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

type envelope struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

func writeJSON(w http.ResponseWriter, status, code int, message string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(envelope{code, message, data})
}

type headWriter struct{ http.ResponseWriter }

func (w headWriter) Write(p []byte) (int, error) { return len(p), nil }

func NewHandler(opts Options) http.Handler {
	// Capture a private registry; runtime enablement is a deployment decision.
	ops := make(map[string]http.Handler, len(opts.Operations))
	for name, h := range opts.Operations {
		ops[name] = h
	}
	providers := append([]LoginProvider(nil), opts.LoginProviders...)
	if ops["listLoginProviders"] == nil {
		ops["listLoginProviders"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || (r.URL.RawQuery != "" && (len(q) != 1 || len(q["tenant_hint"]) != 1 || !identifier.MatchString(q.Get("tenant_hint")))) {
				writeJSON(w, 400, 400003, "invalid query", nil)
				return
			}
			items := make([]LoginProvider, 0, len(providers))
			for _, provider := range providers {
				if hint := q.Get("tenant_hint"); hint != "" && hint != provider.TenantID {
					continue
				}
				if opts.LoginProviderAvailable != nil {
					available, err := opts.LoginProviderAvailable(r.Context(), provider)
					if err != nil {
						writeJSON(w, 503, 503001, "login providers unavailable", nil)
						return
					}
					if !available {
						continue
					}
				}
				items = append(items, provider)
			}
			if len(items) > 50 {
				writeJSON(w, 500, 500002, "invalid provider configuration", nil)
				return
			}
			writeJSON(w, 200, 0, "success", struct {
				Items []LoginProvider `json:"items"`
				Next  *string         `json:"next_cursor"`
			}{Items: items})
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w = headWriter{w}
		}
		var rid [16]byte
		if _, err := rand.Read(rid[:]); err != nil {
			panic(err)
		}
		w.Header().Set("X-Request-ID", hex.EncodeToString(rid[:]))
		w.Header().Set("Cache-Control", "no-store")
		// Rebuild W3C context for untrusted callers; tracing never authorizes a route.
		trace := rebuildTraceContext(r)
		trace.Apply(r.Header)
		r = r.WithContext(context.WithValue(r.Context(), traceContextKey{}, trace))
		r, cancel := withBudget(r)
		defer cancel()
		// No redirects or multiple decoding of identity-bearing routes.
		if r.URL.EscapedPath() != r.URL.Path {
			writeJSON(w, 404, 404001, "not found", nil)
			return
		}
		for _, rt := range routes {
			params, ok := match(rt.pattern, r.URL.Path)
			if !ok {
				continue
			}
			for k, v := range params {
				r.SetPathValue(k, v)
			}
			// Vendor callbacks have no supported methods until a concrete adapter is installed.
			var allowed []string
			operation := ""
			for i, m := range rt.methods {
				op := rt.ops[i]
				if connection := params["connection_id"]; rt.browser && connection != "" &&
					(ops[op] == nil || opts.VendorAllowed == nil || !opts.VendorAllowed(connection, op)) {
					continue
				}
				allowed = append(allowed, m)
				if r.Method == m {
					operation = op
				}
			}
			if len(allowed) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if operation == "" {
				w.Header().Set("Allow", strings.Join(allowed, ", "))
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if operation == WorkerIssueOperation && opts.WorkflowIssue.ownsPeer(r) {
				opts.WorkflowIssue.ServeHTTP(w, r)
				return
			}
			if operation == WorkerExchangeOperation && opts.WorkflowExchange.ownsPeer(r) {
				opts.WorkflowExchange.ServeHTTP(w, r)
				return
			}
			if operation == WorkerIssueOperation || operation == WorkerExchangeOperation {
				// Correlation only; never used to identify or authorize the workload.
				if ids := r.Header.Values("X-Request-ID"); len(ids) == 1 && identifier.MatchString(ids[0]) {
					w.Header().Set("X-Request-ID", ids[0])
				}
			}
			if operation == GatewayVerificationOperation {
				if opts.WorkflowVerification.ownsPeer(r) {
					opts.WorkflowVerification.ServeHTTP(w, r)
					return
				}
				if opts.GatewayVerification == nil {
					writeJSON(w, 503, 503002, "identity operation unavailable", nil)
					return
				}
				// 入口按路径分档收紧，处理器内部更窄的限制仍各自保留。
				r.Body = http.MaxBytesReader(w, r.Body, BodyLimitFor(r.URL.Path))
				opts.GatewayVerification.ServeHTTP(w, r)
				return
			}
			if strings.HasPrefix(rt.pattern, Internal+"/") {
				if opts.Internal == nil {
					writeJSON(w, 503, 503002, "service authentication unavailable", nil)
					return
				}
				if !opts.Internal(r, operation) {
					writeJSON(w, 403, 403001, "access denied", nil)
					return
				}
			}
			h := ops[operation]
			if h == nil {
				if rt.browser {
					w.Header().Set("Referrer-Policy", "no-referrer")
					w.WriteHeader(503)
					return
				}
				writeJSON(w, 503, 503002, "identity operation unavailable", nil)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, BodyLimitFor(r.URL.Path))
			h.ServeHTTP(w, r)
			return
		}
		writeJSON(w, 404, 404001, "not found", nil)
	})
}

func match(pattern, path string) (map[string]string, bool) {
	template, actual := strings.Split(pattern, "/"), strings.Split(path, "/")
	if len(template) != len(actual) {
		return nil, false
	}
	var params map[string]string
	for i, part := range template {
		if strings.HasPrefix(part, "{") {
			value := actual[i]
			if !identifier.MatchString(value) || value == "." || value == ".." {
				return nil, false
			}
			if params == nil {
				params = make(map[string]string)
			}
			params[part[1:len(part)-1]] = value
		} else if part != actual[i] {
			return nil, false
		}
	}
	return params, true
}
