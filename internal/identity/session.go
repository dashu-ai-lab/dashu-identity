package identity

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type SessionStatus struct {
	SessionID        string    `json:"session_id"`
	Status           string    `json:"status"`
	SessionExpiresAt time.Time `json:"session_expires_at"`
}

type SessionRevocation struct {
	SessionID string    `json:"session_id"`
	RevokedAt time.Time `json:"revoked_at"`
}

type SessionBackend interface {
	GetSession(ctx context.Context, sessionID, accessToken string) (SessionStatus, error)
	RevokeSession(ctx context.Context, sessionID, accessToken, idem string, proof SessionProof) (SessionRevocation, error)
}

func SessionOperations(store SessionBackend, publicOrigin string) (map[string]http.Handler, error) {
	origin, err := url.Parse(publicOrigin)
	if store == nil || err != nil || !isHTTPS(origin) || publicOrigin != "https://"+origin.Host {
		return nil, ErrInvalidLogin
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var token string
		auth := r.Header.Values("Authorization")
		if len(auth) == 1 {
			kind, value, ok := strings.Cut(auth[0], " ")
			if ok && strings.EqualFold(kind, "Bearer") && ValidateChallenge(value) == nil {
				token = value
			}
		}
		if token == "" {
			writeSessionError(w, ErrCredentialInvalid, len(auth) == 0)
			return
		}
		id := r.PathValue("session_id")
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if r.Method == http.MethodGet {
			out, err := store.GetSession(ctx, id, token)
			if err != nil {
				writeSessionError(w, err, false)
				return
			}
			writeJSON(w, 200, 0, "success", out)
			return
		}
		keys, proofs := r.Header.Values("Idempotency-Key"), r.Header.Values("DPoP")
		if len(keys) == 0 || len(proofs) == 0 {
			writeJSON(w, 400, 400002, "missing required header", nil)
			return
		}
		if len(keys) != 1 || !idemKey.MatchString(keys[0]) || len(proofs) != 1 || len(proofs[0]) > 8192 {
			writeJSON(w, 400, 400003, "invalid request header", nil)
			return
		}
		proof, err := verifyBoundDPoP(proofs[0], http.MethodDelete, publicOrigin+Public+"/sessions/"+id, token, time.Now())
		if err != nil {
			writeSessionError(w, err, false)
			return
		}
		out, err := store.RevokeSession(ctx, id, token, keys[0], proof)
		if err != nil {
			writeSessionError(w, err, false)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	})
	return map[string]http.Handler{"getPlatformSession": handler, "revokePlatformSession": handler}, nil
}

func writeSessionError(w http.ResponseWriter, err error, missing bool) {
	switch {
	case errors.Is(err, ErrCredentialInvalid), errors.Is(err, ErrCredentialExpired):
		challenge := "Bearer"
		if !missing {
			challenge += ` error="invalid_token"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
		if errors.Is(err, ErrCredentialExpired) {
			writeJSON(w, 401, 401002, "session credential expired", nil)
			return
		}
		writeJSON(w, 401, 401001, "invalid session credential", nil)
	case errors.Is(err, ErrNotFound):
		writeJSON(w, 404, 404001, "session not found", nil)
	case errors.Is(err, ErrIdentityDenied):
		writeJSON(w, 403, 403001, "session access denied", nil)
	default:
		status, code := mapLoginError(err)
		writeJSON(w, status, code, "session operation unavailable", nil)
	}
}
