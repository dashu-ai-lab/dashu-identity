package identity

import (
	"context"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const SessionRenewalOperation = "renewPlatformSession"

type SessionRenewalInput struct {
	SessionID, RefreshToken, IdempotencyKey string
	Proof                                   SessionProof
}

type SessionRenewalBackend interface {
	RenewSession(context.Context, SessionRenewalInput) (PlatformSession, error)
}

func NewSessionRenewalHandler(store SessionRenewalBackend, verifier SessionProofVerifier, publicOrigin string) (http.Handler, error) {
	origin, err := url.Parse(publicOrigin)
	if store == nil || verifier == nil || err != nil || !isHTTPS(origin) || publicOrigin != "https://"+origin.Host {
		return nil, ErrInvalidLogin
	}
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
		in := SessionRenewalInput{SessionID: r.PathValue("session_id"), IdempotencyKey: keys[0]}
		code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 4096), map[string]*string{"refresh_token": &in.RefreshToken})
		if code != 0 {
			writeJSON(w, 400, code, "invalid renewal request", nil)
			return
		}
		if !identifier.MatchString(in.SessionID) || ValidateChallenge(in.RefreshToken) != nil {
			writeJSON(w, 400, 400003, "invalid renewal parameter", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		in.Proof, err = verifier.VerifySessionExchange(ctx, proofs[0], http.MethodPost, publicOrigin+Public+"/sessions/"+in.SessionID+"/renewals")
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		if ValidateChallenge(in.Proof.KeyThumbprint) != nil || in.Proof.ProofID == "" || len(in.Proof.ProofID) > 128 || !in.Proof.ReplayUntil.After(time.Now()) {
			writeJSON(w, 500, 500001, "invalid proof verification result", nil)
			return
		}
		out, err := store.RenewSession(ctx, in)
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		now := time.Now()
		if out.SessionID != in.SessionID || ValidateChallenge(out.AccessToken) != nil || ValidateChallenge(out.RefreshToken) != nil || out.AccessToken == out.RefreshToken || out.RefreshToken == in.RefreshToken || out.TokenType != "Bearer" || !out.AccessExpiresAt.After(now) || !out.RefreshExpiresAt.After(now) || out.AccessExpiresAt.After(out.SessionExpiresAt) || out.RefreshExpiresAt.After(out.SessionExpiresAt) {
			writeJSON(w, 500, 500001, "invalid renewal result", nil)
			return
		}
		out.AccessExpiresAt = out.AccessExpiresAt.UTC()
		out.RefreshExpiresAt = out.RefreshExpiresAt.UTC()
		out.SessionExpiresAt = out.SessionExpiresAt.UTC()
		writeJSON(w, 200, 0, "success", out)
	}), nil
}
