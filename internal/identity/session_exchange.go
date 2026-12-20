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

const SessionExchangeOperation = "exchangePlatformSession"

var (
	ErrCredentialInvalid = errors.New("invalid credential")
	ErrCredentialExpired = errors.New("expired credential")
	ErrIdentityDenied    = errors.New("identity authorization denied")
)

// A SessionProofVerifier must validate the standard sender proof against the
// configured external endpoint and return only verified claims. The proof's
// unique ID must also be consumed by the store; signature validation alone
// cannot prevent reuse across processes.
type SessionProofVerifier interface {
	VerifySessionExchange(ctx context.Context, compactProof, method, endpoint string) (SessionProof, error)
}

type SessionProof struct {
	KeyThumbprint string
	ProofID       string
	ReplayUntil   time.Time
}

type SessionExchangeInput struct {
	TransactionID  string
	ExchangeCode   string
	CodeVerifier   string
	IdempotencyKey string
	Proof          SessionProof
}

type PlatformSession struct {
	SessionID        string    `json:"session_id"`
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	TokenType        string    `json:"token_type"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
	SessionExpiresAt time.Time `json:"session_expires_at"`
}

// Exchange must atomically validate the one-time code and PKCE, reserve the
// verified proof ID, recheck the current employee binding and create at most
// one session. Same-key recovery requires a fresh proof and the same device;
// it must never extend validity or return a second session.
type SessionExchangeBackend interface {
	Exchange(context.Context, SessionExchangeInput) (PlatformSession, error)
}

// NewSessionExchangeHandler deliberately has no permissive default. The
// executable registers it only after durable exchange and proof support exist.
func NewSessionExchangeHandler(store SessionExchangeBackend, verifier SessionProofVerifier, publicOrigin string) (http.Handler, error) {
	origin, err := url.Parse(publicOrigin)
	if store == nil || verifier == nil || err != nil || !isHTTPS(origin) || publicOrigin != "https://"+origin.Host {
		return nil, ErrInvalidLogin
	}
	endpoint := publicOrigin + Public + "/session-exchanges"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		keys, proofs := r.Header.Values("Idempotency-Key"), r.Header.Values("DPoP")
		if len(keys) == 0 || (len(keys) == 1 && keys[0] == "") || len(proofs) == 0 || (len(proofs) == 1 && proofs[0] == "") {
			writeJSON(w, 400, 400002, "missing required header", nil)
			return
		}
		if len(keys) != 1 || !idemKey.MatchString(keys[0]) || len(proofs) != 1 || len(proofs[0]) > 8192 || strings.ContainsAny(proofs[0], " \t\r\n,") {
			writeJSON(w, 400, 400003, "invalid request header", nil)
			return
		}
		in := SessionExchangeInput{IdempotencyKey: keys[0]}
		code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 4096), map[string]*string{"login_transaction_id": &in.TransactionID, "exchange_code": &in.ExchangeCode, "code_verifier": &in.CodeVerifier})
		if code != 0 {
			writeJSON(w, 400, code, "invalid session exchange request", nil)
			return
		}
		if !identifier.MatchString(in.TransactionID) || ValidateChallenge(in.ExchangeCode) != nil || !verifierPattern.MatchString(in.CodeVerifier) {
			writeJSON(w, 400, 400003, "invalid session exchange parameter", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		in.Proof, err = verifier.VerifySessionExchange(ctx, proofs[0], http.MethodPost, endpoint)
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		if ValidateChallenge(in.Proof.KeyThumbprint) != nil || in.Proof.ProofID == "" || len(in.Proof.ProofID) > 128 || !in.Proof.ReplayUntil.After(time.Now()) {
			writeJSON(w, 500, 500001, "invalid proof verification result", nil)
			return
		}
		session, err := store.Exchange(ctx, in)
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		now := time.Now()
		if !identifier.MatchString(session.SessionID) || session.AccessToken == "" || session.RefreshToken == "" || session.AccessToken == session.RefreshToken || session.TokenType != "Bearer" || !session.AccessExpiresAt.After(now) || !session.RefreshExpiresAt.After(now) || session.AccessExpiresAt.After(session.SessionExpiresAt) || session.RefreshExpiresAt.After(session.SessionExpiresAt) {
			writeJSON(w, 500, 500001, "invalid session exchange result", nil)
			return
		}
		session.AccessExpiresAt = session.AccessExpiresAt.UTC()
		session.RefreshExpiresAt = session.RefreshExpiresAt.UTC()
		session.SessionExpiresAt = session.SessionExpiresAt.UTC()
		writeJSON(w, 200, 0, "success", session)
	}), nil
}

func writeSessionExchangeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrCredentialInvalid), errors.Is(err, ErrNotFound):
		writeJSON(w, 401, 401001, "invalid login credential", nil)
	case errors.Is(err, ErrCredentialExpired):
		writeJSON(w, 401, 401002, "login credential expired", nil)
	case errors.Is(err, ErrIdentityDenied):
		writeJSON(w, 403, 403001, "session exchange denied", nil)
	default:
		status, code := mapLoginError(err)
		writeJSON(w, status, code, "session exchange unavailable", nil)
	}
}
