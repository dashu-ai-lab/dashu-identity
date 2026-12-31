package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// Account operation names double as the authorization operation passed to the
// actor resolver. An actor is never accepted from the request body or a header;
// the injected authorizer derives it from the verified management caller.
const (
	CreateInternalAccountOp  = "createInternalAccount"
	UpdateInternalAccountOp  = "updateInternalAccount"
	ResetInternalPasswordOp  = "resetInternalAccountPassword"
	UnlockInternalAccountOp  = "unlockInternalAccount"
	DisableInternalAccountOp = "disableInternalAccount"
)

// AccountAuthorizer resolves the audited management actor from the verified
// caller and authorizes the exact operation on the target tenant. tenant_id is
// a scope selector, not an identity assertion. A hidden tenant returns
// ErrNotFound; a visible but unauthorized action returns ErrPolicyForbidden;
// an indeterminate decision returns an authority error (fail closed).
type AccountAuthorizer = AuthPolicyAuthorizer

// AccountManagementBackend owns the atomic account mutations. Passwords are
// byte slices held only in memory; the backend must hash them before storage
// and never persist or forward the plaintext. The key scopes idempotency.
type AccountManagementBackend interface {
	CreateAccount(ctx context.Context, in CreateAccountInput) (AccountResult, error)
	UpdateAccount(ctx context.Context, in UpdateAccountInput) (AccountResult, error)
	ResetPassword(ctx context.Context, in ResetPasswordInput) (AccountResult, error)
	UnlockAccount(ctx context.Context, in AccountActionInput) (AccountResult, error)
	DisableAccount(ctx context.Context, in AccountActionInput) (AccountResult, error)
}

type CreateAccountInput struct {
	TenantID, EmployeeID, AccountID, Login, Actor, Reason, Key string
	Password                                                   []byte
}

// maxAccountRevision 保证 JSON 数值对所有客户端精确可读。
const maxAccountRevision = 9007199254740991

// UpdateAccountInput 使用独立资料修订号，不借用密码代次为改名做并发保护。
type UpdateAccountInput struct {
	TenantID, AccountID, Actor, Reason, Key string
	ExpectedRevision                        int64
	Login                                   string
}

type ResetPasswordInput struct {
	TenantID, AccountID, Actor, Reason, Key string
	Generation                              int64
	Password                                []byte
}

type AccountActionInput struct {
	TenantID, AccountID, Actor, Reason, Key string
	Generation                              int64
}

type AccountResult struct {
	AccountID  string `json:"account_id"`
	Generation int64  `json:"generation"`
	Revision   int64  `json:"revision,omitempty"`
	Status     string `json:"status"`
}

// NewAccountManagementHandlers builds the five internal account lifecycle
// handlers. All depend on an injected authorizer and backend; missing
// dependencies fail construction closed.
func NewAccountManagementHandlers(backend AccountManagementBackend, authorize AccountAuthorizer) (map[string]http.Handler, error) {
	if backend == nil || authorize == nil {
		return nil, ErrPolicyUnavailable
	}
	// Each operation reads its own body, resolves the actor through the trusted
	// authorizer, and then invokes the backend. tenant_id is read from the body
	// only as a scope and is passed to the authorizer for a live decision.
	withActor := func(op string, parse func(*http.Request) (string, func(context.Context, string) (AccountResult, error), error)) http.Handler {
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
			media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || media != "application/json" {
				writeJSON(w, 400, 400001, "invalid request format", nil)
				return
			}
			tenant, call, err := parse(r)
			if err != nil {
				writeAccountError(w, err)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			actor, err := authorize(r.WithContext(ctx), tenant, op)
			if err != nil {
				writeAccountError(w, err)
				return
			}
			if !identifier.MatchString(actor) {
				writeJSON(w, 503, 503002, "account authority unavailable", nil)
				return
			}
			out, err := call(ctx, actor)
			if err != nil {
				writeAccountError(w, err)
				return
			}
			writeJSON(w, 200, 0, "success", out)
		})
	}
	keyOf := func(r *http.Request) string { return first(r.Header.Values("Idempotency-Key")) }
	accountIDOf := func(r *http.Request) string { return r.PathValue("account_id") }
	return map[string]http.Handler{
		CreateInternalAccountOp: withActor(CreateInternalAccountOp, func(r *http.Request) (string, func(context.Context, string) (AccountResult, error), error) {
			var in struct {
				TenantID   string `json:"tenant_id"`
				EmployeeID string `json:"employee_id"`
				AccountID  string `json:"account_id"`
				Login      string `json:"login"`
				Reason     string `json:"reason"`
				Password   string `json:"password"`
			}
			if code := decodeAccountBody(r, &in); code != 0 {
				return "", nil, accountHTTPError{400, code}
			}
			if !identifier.MatchString(in.TenantID) || !identifier.MatchString(in.EmployeeID) ||
				!identifier.MatchString(in.AccountID) || !validLogin(in.Login) || !validReason(in.Reason) || !validPassword(in.Password) {
				return "", nil, ErrInvalidLogin
			}
			return in.TenantID, func(ctx context.Context, actor string) (AccountResult, error) {
				return backend.CreateAccount(ctx, CreateAccountInput{
					TenantID: in.TenantID, EmployeeID: in.EmployeeID, AccountID: in.AccountID, Login: in.Login,
					Actor: actor, Reason: in.Reason, Key: keyOf(r), Password: []byte(in.Password),
				})
			}, nil
		}),
		UpdateInternalAccountOp: withActor(UpdateInternalAccountOp, func(r *http.Request) (string, func(context.Context, string) (AccountResult, error), error) {
			var in struct {
				TenantID         string `json:"tenant_id"`
				Reason           string `json:"reason"`
				Login            string `json:"login"`
				ExpectedRevision int64  `json:"expected_revision"`
			}
			if code := decodeAccountBody(r, &in); code != 0 {
				return "", nil, accountHTTPError{400, code}
			}
			if !identifier.MatchString(in.TenantID) || in.ExpectedRevision < 1 ||
				in.ExpectedRevision >= maxAccountRevision || !validReason(in.Reason) || !validLogin(in.Login) {
				return "", nil, ErrInvalidLogin
			}
			return in.TenantID, func(ctx context.Context, actor string) (AccountResult, error) {
				return backend.UpdateAccount(ctx, UpdateAccountInput{
					TenantID: in.TenantID, AccountID: accountIDOf(r), Actor: actor, Reason: in.Reason,
					Key: keyOf(r), ExpectedRevision: in.ExpectedRevision, Login: in.Login,
				})
			}, nil
		}),
		ResetInternalPasswordOp: withActor(ResetInternalPasswordOp, func(r *http.Request) (string, func(context.Context, string) (AccountResult, error), error) {
			var in struct {
				TenantID   string `json:"tenant_id"`
				Reason     string `json:"reason"`
				Password   string `json:"password"`
				Generation int64  `json:"generation"`
			}
			if code := decodeAccountBody(r, &in); code != 0 {
				return "", nil, accountHTTPError{400, code}
			}
			if !identifier.MatchString(in.TenantID) || in.Generation < 1 || !validReason(in.Reason) || !validPassword(in.Password) {
				return "", nil, ErrInvalidLogin
			}
			return in.TenantID, func(ctx context.Context, actor string) (AccountResult, error) {
				return backend.ResetPassword(ctx, ResetPasswordInput{
					TenantID: in.TenantID, AccountID: accountIDOf(r), Actor: actor, Reason: in.Reason,
					Key: keyOf(r), Generation: in.Generation, Password: []byte(in.Password),
				})
			}, nil
		}),
		UnlockInternalAccountOp:  withActor(UnlockInternalAccountOp, accountActionParser(backend.UnlockAccount)),
		DisableInternalAccountOp: withActor(DisableInternalAccountOp, accountActionParser(backend.DisableAccount)),
	}, nil
}

func accountActionParser(run func(context.Context, AccountActionInput) (AccountResult, error)) func(*http.Request) (string, func(context.Context, string) (AccountResult, error), error) {
	return func(r *http.Request) (string, func(context.Context, string) (AccountResult, error), error) {
		var in struct {
			TenantID   string `json:"tenant_id"`
			Reason     string `json:"reason"`
			Generation int64  `json:"generation"`
		}
		if code := decodeAccountBody(r, &in); code != 0 {
			return "", nil, accountHTTPError{400, code}
		}
		if !identifier.MatchString(in.TenantID) || in.Generation < 1 || !validReason(in.Reason) {
			return "", nil, ErrInvalidLogin
		}
		return in.TenantID, func(ctx context.Context, actor string) (AccountResult, error) {
			return run(ctx, AccountActionInput{
				TenantID: in.TenantID, AccountID: r.PathValue("account_id"), Actor: actor, Reason: in.Reason,
				Key: first(r.Header.Values("Idempotency-Key")), Generation: in.Generation,
			})
		}, nil
	}
}

// accountHTTPError carries an explicit HTTP status and business code for
// request-shape failures that must not be conflated with backend state errors.
type accountHTTPError struct {
	code     int
	business int
}

func (e accountHTTPError) Error() string { return "account request error" }

func writeAccountError(w http.ResponseWriter, err error) {
	var shaped accountHTTPError
	if errors.As(err, &shaped) {
		writeJSON(w, shaped.code, shaped.business, "invalid account request", nil)
		return
	}
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSON(w, 404, 404001, "not found", nil)
	case errors.Is(err, ErrPolicyForbidden), errors.Is(err, ErrIdentityDenied):
		writeJSON(w, 403, 403001, "access denied", nil)
	case errors.Is(err, ErrRequestMismatch):
		writeJSON(w, 409, 409002, "idempotency key conflict", nil)
	case errors.Is(err, ErrState):
		writeJSON(w, 409, 409001, "account state conflict", nil)
	case errors.Is(err, ErrInvalidLogin):
		writeJSON(w, 400, 400003, "invalid account parameter", nil)
	default:
		writeJSON(w, 503, 503002, "account management unavailable", nil)
	}
}

func decodeAccountBody(r *http.Request, out any) int {
	d := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8192))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return 400001
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return 400001
	}
	return 0
}

func validLogin(v string) bool {
	return len(v) >= 1 && len(v) <= 128 && strings.TrimSpace(v) == v
}

func validReason(v string) bool {
	return len(v) >= 1 && len(v) <= 500 && strings.TrimSpace(v) != ""
}

func validPassword(v string) bool {
	return len(v) >= 15 && len(v) <= passwordMaxBytes
}
