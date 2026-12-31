package wecom

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

const CallbackOperation = "completeProviderLoginGet"

var ErrRejected = errors.New("login not authorized")

type ClaimedLogin struct {
	TransactionID string
	// ClaimRef is server-generated and must be consumed by Complete.
	ClaimRef string
	TenantID string
}

type CompletedLogin struct {
	RedirectURI  string
	ClientState  string
	ExchangeCode string
}

// CallbackStore must persist and atomically claim the original, unexpired
// connection + state row before any provider request. Repeated, expired or
// processing claims must not return a second successful claim. On provider
// failure do not reset the claim to reusable. Complete must recheck tenant,
// claim and expiry, and persist only a digest of the one-time exchange code
// atomically with readiness; it returns the original registered redirect.
type CallbackStore interface {
	Claim(context.Context, string, string) (ClaimedLogin, error)
	Complete(context.Context, ClaimedLogin, identity.SubjectKey, string) (CompletedLogin, error)
}

// EmployeeDirectory must verify the exact external key, app authorization,
// current employee status and tenant membership using authoritative data.
type EmployeeDirectory interface {
	ResolveActiveEmployee(context.Context, string, identity.SubjectKey) (string, error)
}

func (p *Provider) CallbackAllowed(connectionID, operation string) bool {
	return connectionID == p.config.ConnectionID && operation == CallbackOperation
}

func (p *Provider) Callback(store CallbackStore, directory EmployeeDirectory) (http.Handler, error) {
	if store == nil || directory == nil {
		return nil, ErrConfig
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != "GET" || !p.CallbackAllowed(r.PathValue("connection_id"), CallbackOperation) {
			w.WriteHeader(404)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(r.URL.RawQuery) > 4096 || len(query["state"]) != 1 || len(query["code"]) != 1 || !statePattern.MatchString(query.Get("state")) || !codePattern.MatchString(query.Get("code")) {
			w.WriteHeader(400)
			return
		}
		if id, present := query["appid"]; present && (len(id) != 1 || id[0] != p.config.CorpID) {
			w.WriteHeader(403)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		claim, err := store.Claim(ctx, p.config.ConnectionID, query.Get("state"))
		if err != nil {
			callbackError(w, err)
			return
		}
		if !connectionPattern.MatchString(claim.TransactionID) || claim.ClaimRef == "" || claim.TenantID == "" {
			w.WriteHeader(503)
			return
		}
		key, err := p.ResolveSubject(ctx, query.Get("code"))
		if err != nil {
			callbackError(w, err)
			return
		}
		employee, err := directory.ResolveActiveEmployee(ctx, claim.TenantID, key)
		if err != nil {
			callbackError(w, err)
			return
		}
		if employee == "" {
			w.WriteHeader(403)
			return
		}
		result, err := store.Complete(ctx, claim, key, employee)
		if err != nil {
			callbackError(w, err)
			return
		}
		if identity.ValidateLoopback(result.RedirectURI) != nil || result.ClientState == "" || !statePattern.MatchString(result.ExchangeCode) {
			w.WriteHeader(503)
			return
		}
		q := url.Values{"login_transaction_id": {claim.TransactionID}, "exchange_code": {result.ExchangeCode}, "client_state": {result.ClientState}}
		w.Header().Set("Location", result.RedirectURI+"?"+q.Encode())
		w.WriteHeader(303)
	}), nil
}

// LoginOptions assembles the browser handlers for one configured connection.
// The durable login backend must use this provider's AuthorizationURL and
// persist the same provider state later consumed by CallbackStore. No defaults
// allow production wiring without persistent state and an employee directory.
func (p *Provider) LoginOptions(login identity.LoginBackend, store CallbackStore, directory EmployeeDirectory) (identity.Options, error) {
	ops, err := identity.LoginOperations(login, p.config.PublicOrigin)
	if err != nil {
		return identity.Options{}, err
	}
	cb, err := p.Callback(store, directory)
	if err != nil {
		return identity.Options{}, err
	}
	ops[CallbackOperation] = cb
	return identity.Options{Operations: ops, VendorAllowed: p.CallbackAllowed}, nil
}

func callbackError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, identity.ErrNotFound), errors.Is(err, ErrInvalidInput):
		w.WriteHeader(400)
	case errors.Is(err, identity.ErrState):
		w.WriteHeader(409)
	case errors.Is(err, ErrRejected), errors.Is(err, ErrNotMember):
		w.WriteHeader(403)
	default:
		w.WriteHeader(503)
	}
}
