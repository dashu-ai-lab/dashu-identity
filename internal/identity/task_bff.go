package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"strings"
	"time"
)

const TaskBFFAudience = "taskBff"
const TaskBFFIssue = "issueTaskBFFCredentials"
const TaskBFFVerify = "verifyTaskBFFCredentials"
const taskBFFTTL = 30 * time.Second
const TaskLoginOriginOperation = "recordTaskLoginOrigin"

const ResourceCatalogAudience = "resource-catalog-management"
const ResourceCatalogIssue = "issueResourceCatalogCredentials"
const ResourceCatalogVerify = "verifyResourceCatalogCredentials"

const WorkflowDraftAudience = "workflow-definition-management"
const WorkflowDraftIssue = "issueWorkflowDraftCredentials"
const WorkflowDraftVerify = "verifyWorkflowDraftCredentials"

func validWorkflowDraftOperation(s string) bool {
	switch s {
	case "listWorkflowDefinitions", "getWorkflowDraft", "replaceWorkflowDraft":
		return true
	default:
		return false
	}
}

type TaskLoginOriginRecorder interface {
	RecordTaskLoginOrigin(ctx context.Context, taskID, employee, sessionID string) error
}

// LoginOriginHandler independently pins the Governance peer. The outer
// internal router must also allow this operation on the dedicated listener.
func (s *TaskBFF) LoginOriginHandler(governancePin string) (http.Handler, error) {
	if s == nil || s.sessionCredentialExchange == nil {
		return nil, ErrInvalidLogin
	}
	pin, err := PinnedServicePeer(governancePin, TaskLoginOriginOperation)
	store, ok := s.store.(TaskLoginOriginRecorder)
	if !ok || err != nil {
		return nil, ErrInvalidLogin
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !pin(r, TaskLoginOriginOperation) {
			writeJSON(w, 403, 403001, "access denied", nil)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/json" || err != nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var audience, bearer, delegation, task, tenant, environment, employee string
		fields := map[string]*string{"audience": &audience, "service_token": &bearer, "delegation": &delegation,
			"task_id": &task, "tenant_id": &tenant, "environment_ref": &environment, "employee_id": &employee}
		if code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 8192), fields); code != 0 {
			writeJSON(w, 400, code, "invalid task origin request", nil)
			return
		}
		if !identifier.MatchString(task) || task == "." || task == ".." {
			writeJSON(w, 400, 400003, "invalid task reference", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if audience != TaskBFFAudience {
			writeSessionExchangeError(w, ErrIdentityDenied)
			return
		}
		p, err := s.verify(ctx, bearer, delegation)
		if err == nil && (p.EmployeeID != employee || p.TenantID != tenant || p.EnvironmentRef != environment) {
			err = ErrIdentityDenied
		}
		if err == nil {
			err = store.RecordTaskLoginOrigin(ctx, task, p.EmployeeID, p.SessionID)
		}
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		writeJSON(w, 200, 0, "success", map[string]string{"task_id": task})
	}), nil
}

type TaskSession struct {
	PlatformPrincipal
	Device string `json:"device_thumbprint"`
}

type TaskSessionAuthority interface {
	TaskSessionByToken(context.Context, string) (TaskSession, error)
	TaskSessionByID(context.Context, string) (TaskSession, error)
}

type TaskBFF struct{ *sessionCredentialExchange }

// ResourceCatalogCredentials proves a current platform identity only. Catalog
// membership, scope revision and object permissions are owned by Governance.
type ResourceCatalogCredentials struct{ *sessionCredentialExchange }

// WorkflowDraftCredentials proves identity and the intended route, never object permissions.
type WorkflowDraftCredentials struct{ *sessionCredentialExchange }

func NewWorkflowDraftCredentials(store TaskSessionAuthority, key []byte) (*WorkflowDraftCredentials, error) {
	s, err := newSessionCredentialExchange(store, key, WorkflowDraftAudience)
	if err != nil {
		return nil, err
	}
	return &WorkflowDraftCredentials{s}, nil
}

type sessionCredentialExchange struct {
	store    TaskSessionAuthority
	key      [32]byte
	audience string
}

type taskClaims struct {
	Principal TaskSession `json:"principal"`
	Expires   time.Time   `json:"expires_at"`
	Operation string      `json:"operation,omitempty"`
}

type taskCredentials struct {
	Bearer      string    `json:"service_token"`
	Delegation  string    `json:"delegation"`
	Expires     time.Time `json:"expires_at"`
	Employee    string    `json:"employee_id"`
	Tenant      string    `json:"tenant_id"`
	Environment string    `json:"environment_ref"`
	Audience    string    `json:"audience"`
}

func NewTaskBFF(store TaskSessionAuthority, key []byte) (*TaskBFF, error) {
	s, err := newSessionCredentialExchange(store, key, TaskBFFAudience)
	if err != nil {
		return nil, err
	}
	return &TaskBFF{s}, nil
}

func NewResourceCatalogCredentials(store TaskSessionAuthority, key []byte) (*ResourceCatalogCredentials, error) {
	s, err := newSessionCredentialExchange(store, key, ResourceCatalogAudience)
	if err != nil {
		return nil, err
	}
	return &ResourceCatalogCredentials{s}, nil
}

func newSessionCredentialExchange(store TaskSessionAuthority, key []byte, audience string) (*sessionCredentialExchange, error) {
	if store == nil || len(key) != 32 {
		return nil, ErrInvalidLogin
	}
	s := &sessionCredentialExchange{store: store, audience: audience}
	copy(s.key[:], key)
	return s, nil
}

func (s *sessionCredentialExchange) signature(bearer, payload string) []byte {
	mac := hmac.New(sha256.New, s.key[:])
	mac.Write([]byte("identity:" + s.audience + ":v1\x00" + bearer + "." + payload))
	return mac.Sum(nil)
}

func validTaskSession(p TaskSession, now time.Time) bool {
	return identifier.MatchString(p.SessionID) && identifier.MatchString(p.EmployeeID) && identifier.MatchString(p.TenantID) && identifier.MatchString(p.EnvironmentRef) && ValidateChallenge(p.Device) == nil && p.Audience == PlatformAudience && p.AccessExpiresAt.After(now)
}

func (s *sessionCredentialExchange) issue(ctx context.Context, token string) (taskCredentials, error) {
	return s.issueFor(ctx, token, "")
}

func (s *sessionCredentialExchange) issueFor(ctx context.Context, token, operation string) (taskCredentials, error) {
	if ValidateChallenge(token) != nil || !s.validOperation(operation) {
		return taskCredentials{}, ErrCredentialInvalid
	}
	p, e := s.store.TaskSessionByToken(ctx, token)
	if e != nil {
		return taskCredentials{}, e
	}
	now := time.Now().UTC()
	if !validTaskSession(p, now) {
		return taskCredentials{}, ErrIdentityDenied
	}
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return taskCredentials{}, e
	}
	bearer := base64.RawURLEncoding.EncodeToString(nonce[:])
	expires := now.Add(taskBFFTTL)
	if p.AccessExpiresAt.Before(expires) {
		expires = p.AccessExpiresAt
	}
	raw, e := json.Marshal(taskClaims{Principal: p, Expires: expires, Operation: operation})
	if e != nil {
		return taskCredentials{}, e
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return taskCredentials{bearer, payload + "." + base64.RawURLEncoding.EncodeToString(s.signature(bearer, payload)), expires, p.EmployeeID, p.TenantID, p.EnvironmentRef, s.audience}, nil
}

func (s *sessionCredentialExchange) validOperation(operation string) bool {
	if s.audience == WorkflowDraftAudience {
		return validWorkflowDraftOperation(operation)
	}
	if s.audience == WorkflowDebugAudience {
		return validDebugOperation(operation)
	}
	if s.audience == WorkflowDebugObjectAudience {
		return validDebugObjectOperation(operation)
	}
	return operation == ""
}

func (s *sessionCredentialExchange) verify(ctx context.Context, bearer, delegation string) (TaskSession, error) {
	return s.verifyFor(ctx, bearer, delegation, "")
}

func (s *sessionCredentialExchange) verifyFor(ctx context.Context, bearer, delegation, operation string) (TaskSession, error) {
	if !s.validOperation(operation) || ValidateChallenge(bearer) != nil || len(delegation) > 4096 {
		return TaskSession{}, ErrCredentialInvalid
	}
	payload, sig, ok := strings.Cut(delegation, ".")
	signature, e := base64.RawURLEncoding.Strict().DecodeString(sig)
	if !ok || e != nil || !hmac.Equal(signature, s.signature(bearer, payload)) {
		return TaskSession{}, ErrCredentialInvalid
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(payload)
	var claims taskClaims
	if e != nil || json.Unmarshal(raw, &claims) != nil || claims.Operation != operation {
		return TaskSession{}, ErrCredentialInvalid
	}
	if !claims.Expires.After(time.Now()) {
		return TaskSession{}, ErrCredentialExpired
	}
	p, e := s.store.TaskSessionByID(ctx, claims.Principal.SessionID)
	if e != nil {
		return TaskSession{}, e
	}
	now := time.Now()
	prev := claims.Principal
	if !claims.Expires.After(now) {
		return TaskSession{}, ErrCredentialExpired
	}
	if !validTaskSession(p, now) || p.SessionID != prev.SessionID || p.EmployeeID != prev.EmployeeID || p.TenantID != prev.TenantID || p.EnvironmentRef != prev.EnvironmentRef || p.Device != prev.Device || !p.AccessExpiresAt.Equal(prev.AccessExpiresAt) {
		return TaskSession{}, ErrIdentityDenied
	}
	p.Audience = s.audience
	return p, nil
}

func (s *sessionCredentialExchange) Handler(issue bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var audience, token, bearer, delegation, operation string
		fields := map[string]*string{"audience": &audience}
		if s.audience == WorkflowDraftAudience {
			fields["operation"] = &operation
		}
		if issue {
			fields["access_token"] = &token
		} else {
			fields["service_token"] = &bearer
			fields["delegation"] = &delegation
		}
		if code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 8192), fields); code != 0 {
			writeJSON(w, 400, code, "invalid service credential request", nil)
			return
		}
		if audience != s.audience || !s.validOperation(operation) {
			writeJSON(w, 403, 403001, "audience denied", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		var out any
		if issue {
			if operation == "" {
				out, e = s.issue(ctx, token)
			} else {
				var credentials taskCredentials
				credentials, e = s.issueFor(ctx, token, operation)
				out = struct {
					taskCredentials
					Operation string `json:"operation"`
				}{credentials, operation}
			}
		} else {
			var p TaskSession
			if operation == "" {
				p, e = s.verify(ctx, bearer, delegation)
			} else {
				p, e = s.verifyFor(ctx, bearer, delegation, operation)
			}
			out = p
			if e == nil && operation != "" {
				out = map[string]string{"employee_id": p.EmployeeID, "tenant_id": p.TenantID,
					"environment_ref": p.EnvironmentRef, "audience": p.Audience, "operation": operation}
			}
			if e == nil && (s.audience == ResourceCatalogAudience || s.audience == UsageReportAudience) {
				out = map[string]string{"employee_id": p.EmployeeID, "tenant_id": p.TenantID,
					"environment_ref": p.EnvironmentRef, "audience": p.Audience}
			}
		}
		if e != nil {
			writeSessionExchangeError(w, e)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	})
}
