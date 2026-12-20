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

type TaskSession struct {
	PlatformPrincipal
	Device string `json:"device_thumbprint"`
}

type TaskSessionAuthority interface {
	TaskSessionByToken(context.Context, string) (TaskSession, error)
	TaskSessionByID(context.Context, string) (TaskSession, error)
}

type TaskBFF struct {
	store TaskSessionAuthority
	key   [32]byte
}

type taskClaims struct {
	Principal TaskSession `json:"principal"`
	Expires   time.Time   `json:"expires_at"`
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
	if store == nil || len(key) != 32 {
		return nil, ErrInvalidLogin
	}
	s := &TaskBFF{store: store}
	copy(s.key[:], key)
	return s, nil
}

func (s *TaskBFF) signature(bearer, payload string) []byte {
	mac := hmac.New(sha256.New, s.key[:])
	mac.Write([]byte("identity:taskBff:v1\x00" + bearer + "." + payload))
	return mac.Sum(nil)
}

func validTaskSession(p TaskSession, now time.Time) bool {
	return identifier.MatchString(p.SessionID) && identifier.MatchString(p.EmployeeID) && identifier.MatchString(p.TenantID) && identifier.MatchString(p.EnvironmentRef) && ValidateChallenge(p.Device) == nil && p.Audience == PlatformAudience && p.AccessExpiresAt.After(now)
}

func (s *TaskBFF) issue(ctx context.Context, token string) (taskCredentials, error) {
	if ValidateChallenge(token) != nil {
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
	raw, e := json.Marshal(taskClaims{Principal: p, Expires: expires})
	if e != nil {
		return taskCredentials{}, e
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return taskCredentials{bearer, payload + "." + base64.RawURLEncoding.EncodeToString(s.signature(bearer, payload)), expires, p.EmployeeID, p.TenantID, p.EnvironmentRef, TaskBFFAudience}, nil
}

func (s *TaskBFF) verify(ctx context.Context, bearer, delegation string) (TaskSession, error) {
	if ValidateChallenge(bearer) != nil || len(delegation) > 4096 {
		return TaskSession{}, ErrCredentialInvalid
	}
	payload, sig, ok := strings.Cut(delegation, ".")
	signature, e := base64.RawURLEncoding.Strict().DecodeString(sig)
	if !ok || e != nil || !hmac.Equal(signature, s.signature(bearer, payload)) {
		return TaskSession{}, ErrCredentialInvalid
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(payload)
	var claims taskClaims
	if e != nil || json.Unmarshal(raw, &claims) != nil {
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
	p.Audience = TaskBFFAudience
	return p, nil
}

func (s *TaskBFF) Handler(issue bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var audience, token, bearer, delegation string
		fields := map[string]*string{"audience": &audience}
		if issue {
			fields["access_token"] = &token
		} else {
			fields["service_token"] = &bearer
			fields["delegation"] = &delegation
		}
		if code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 8192), fields); code != 0 {
			writeJSON(w, 400, code, "invalid task credential request", nil)
			return
		}
		if audience != TaskBFFAudience {
			writeJSON(w, 403, 403001, "audience denied", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		var out any
		if issue {
			out, e = s.issue(ctx, token)
		} else {
			out, e = s.verify(ctx, bearer, delegation)
		}
		if e != nil {
			writeSessionExchangeError(w, e)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	})
}
