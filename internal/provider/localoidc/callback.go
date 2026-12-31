package localoidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/wecom"
)

// LoginOptions keeps the established native callback and requires a device key on every transaction.
func (p *Provider) LoginOptions(
	login identity.LoginBackend, store wecom.CallbackStore, directory wecom.EmployeeDirectory,
) (identity.Options, error) {
	if store == nil || directory == nil {
		return identity.Options{}, errors.New("local OIDC requires durable state and employee mapping")
	}
	ops, err := identity.DeviceBoundLoginOperations(login, p.config.PublicOrigin)
	if err != nil {
		return identity.Options{}, err
	}
	ops[wecom.CallbackOperation] = p.callback(store, directory)
	return identity.Options{Operations: ops, VendorAllowed: p.callbackAllowed}, nil
}

func (p *Provider) callbackAllowed(connection, op string) bool {
	return connection == p.config.Connection && op == wecom.CallbackOperation
}

func (p *Provider) callback(store wecom.CallbackStore, directory wecom.EmployeeDirectory) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet || !p.callbackAllowed(r.PathValue("connection_id"), wecom.CallbackOperation) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		state, code := query.Get("state"), query.Get("code")
		if err != nil || len(r.URL.RawQuery) > 4096 || len(query["state"]) != 1 || len(query["code"]) != 1 ||
			identity.ValidateChallenge(state) != nil || code == "" || len(code) > 2048 || query.Has("error") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if issuers, present := query["iss"]; present && (len(issuers) != 1 || issuers[0] != p.config.Issuer) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		// Claim persistent browser state before consuming the upstream code; never reset it on failure.
		claim, err := store.Claim(ctx, p.config.Connection, state)
		if err != nil {
			writeError(w, err)
			return
		}
		key, err := p.ResolveSubject(ctx, code, state)
		if err != nil {
			writeError(w, err)
			return
		}
		employee, err := directory.ResolveActiveEmployee(ctx, claim.TenantID, key)
		if err != nil || employee == "" {
			if err == nil {
				err = ErrRejected
			}
			writeError(w, err)
			return
		}
		result, err := store.Complete(ctx, claim, key, employee)
		if err != nil {
			writeError(w, err)
			return
		}
		if identity.ValidateLoopback(result.RedirectURI) != nil || result.ClientState == "" ||
			identity.ValidateChallenge(result.ExchangeCode) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		q := url.Values{"login_transaction_id": {claim.TransactionID}, "exchange_code": {result.ExchangeCode},
			"client_state": {result.ClientState}}
		w.Header().Set("Location", result.RedirectURI+"?"+q.Encode())
		w.WriteHeader(http.StatusSeeOther)
	})
}

func writeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, identity.ErrNotFound):
		w.WriteHeader(http.StatusBadRequest)
	case errors.Is(err, identity.ErrState):
		w.WriteHeader(http.StatusConflict)
	case errors.Is(err, ErrRejected), errors.Is(err, wecom.ErrRejected):
		w.WriteHeader(http.StatusForbidden)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
