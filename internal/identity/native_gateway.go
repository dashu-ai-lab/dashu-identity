package identity

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const ExchangeNativeGatewayTokenOp = "exchangeNativeGatewayToken"

// NativeGatewayBackend validates the live platform session, device binding,
// delegation and audience, then issues a short-lived audience-scoped gateway
// credential. It must never return the session token or upstream secrets, and
// its lifetime must be bounded by delegation, session and configuration caps.
type NativeGatewayBackend interface {
	ExchangeNativeGatewayToken(ctx context.Context, in NativeGatewayInput) (GatewayToken, error)
}

type NativeGatewayInput struct {
	AccessToken    string
	DelegationRef  string
	Audience       string
	IdempotencyKey string
	Proof          SessionProof
}

type GatewayToken struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Audience    string `json:"audience"`
	ExpiresAt   string `json:"expires_at"`
}

// NewNativeGatewayExchangeHandler builds the desktop-facing exchange. It uses
// the same DPoP binding as session operations so the platform access token
// cannot be replayed without the device key, and never forwards that token to
// the gateway.
func NewNativeGatewayExchangeHandler(backend NativeGatewayBackend, publicOrigin string) (http.Handler, error) {
	origin, err := url.Parse(publicOrigin)
	if backend == nil || err != nil || !isHTTPS(origin) || publicOrigin != "https://"+origin.Host {
		return nil, ErrInvalidLogin
	}
	endpoint := publicOrigin + Public + "/gateway-token-exchanges"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		keys, proofs, auth := r.Header.Values("Idempotency-Key"), r.Header.Values("DPoP"), r.Header.Values("Authorization")
		if len(keys) != 1 || !idemKey.MatchString(keys[0]) || len(proofs) != 1 || proofs[0] == "" ||
			len(proofs[0]) > 8192 || strings.ContainsAny(proofs[0], " \t\r\n,") || len(auth) != 1 {
			writeJSON(w, 400, 400002, "missing or invalid request header", nil)
			return
		}
		kind, token, ok := strings.Cut(auth[0], " ")
		if !ok || !strings.EqualFold(kind, "Bearer") || ValidateChallenge(token) != nil {
			writeJSON(w, 401, 401001, "invalid platform credential", nil)
			return
		}
		var body struct {
			DelegationRef string `json:"delegation_ref"`
			Audience      string `json:"audience"`
		}
		if code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 4096), map[string]*string{
			"delegation_ref": &body.DelegationRef, "audience": &body.Audience,
		}); code != 0 {
			writeJSON(w, 400, code, "invalid gateway exchange request", nil)
			return
		}
		if !identifier.MatchString(body.DelegationRef) || !identifier.MatchString(body.Audience) {
			writeJSON(w, 400, 400003, "invalid gateway exchange parameter", nil)
			return
		}
		proof, err := verifyBoundDPoP(proofs[0], http.MethodPost, endpoint, token, time.Now())
		if err != nil {
			writeJSON(w, 401, 401001, "invalid sender proof", nil)
			return
		}
		if ValidateChallenge(proof.KeyThumbprint) != nil || proof.ProofID == "" || !proof.ReplayUntil.After(time.Now()) {
			writeJSON(w, 500, 500001, "invalid proof verification result", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		out, err := backend.ExchangeNativeGatewayToken(ctx, NativeGatewayInput{
			AccessToken: token, DelegationRef: body.DelegationRef, Audience: body.Audience,
			IdempotencyKey: keys[0], Proof: proof,
		})
		if err != nil {
			writeGatewayError(w, err)
			return
		}
		if out.AccessToken == "" || out.TokenType == "" || out.Audience != body.Audience || out.ExpiresAt == "" {
			writeJSON(w, 500, 500001, "invalid gateway credential result", nil)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	}), nil
}

func writeGatewayError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrCredentialInvalid), errors.Is(err, ErrNotFound):
		writeJSON(w, 401, 401001, "session or delegation unavailable", nil)
	case errors.Is(err, ErrCredentialExpired):
		writeJSON(w, 401, 401002, "credential expired", nil)
	case errors.Is(err, ErrIdentityDenied), errors.Is(err, ErrPolicyForbidden):
		writeJSON(w, 403, 403001, "gateway scope denied", nil)
	case errors.Is(err, ErrState):
		writeJSON(w, 409, 409001, "delegation state conflict", nil)
	default:
		writeJSON(w, 503, 503002, "gateway credential unavailable", nil)
	}
}
