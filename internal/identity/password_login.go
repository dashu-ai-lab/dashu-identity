package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

const PasswordSessionOperation = "passwordSession"

// ErrPasswordRateLimited never identifies an individual account or lock state.
var ErrPasswordRateLimited = errors.New("password login rate limited")

// PasswordLoginInput contains no external identity assertion. The backend must
// resolve the tenant-local account to an existing employee and verify the
// password without returning account-enumeration details.
type PasswordLoginInput struct {
	TenantID       string
	Account        string
	Password       string
	IdempotencyKey string
	Proof          SessionProof
}

type PasswordLoginBackend interface {
	AuthenticatePassword(context.Context, PasswordLoginInput) (PlatformSession, error)
}

// NewPasswordSessionHandler adds the platform-owned login path. It shares the
// same session result and sender-proof rules as provider session exchange, but
// never creates or accepts a provider subject.
func NewPasswordSessionHandler(store PasswordLoginBackend, verifier SessionProofVerifier, publicOrigin string) (http.Handler, error) {
	origin, err := url.Parse(publicOrigin)
	if store == nil || verifier == nil || err != nil || !isHTTPS(origin) || publicOrigin != "https://"+origin.Host {
		return nil, ErrInvalidLogin
	}
	endpoint := publicOrigin + Public + "/password-sessions"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		keys, proofs := r.Header.Values("Idempotency-Key"), r.Header.Values("DPoP")
		if len(keys) != 1 || !idemKey.MatchString(first(keys)) || len(proofs) != 1 || proofs[0] == "" || len(proofs[0]) > 8192 || strings.ContainsAny(proofs[0], " \t\r\n,") {
			writeJSON(w, 400, 400002, "missing or invalid request header", nil)
			return
		}
		var in struct {
			TenantID string `json:"tenant_id"`
			Account  string `json:"account"`
			Password string `json:"password"`
		}
		if code := decodePasswordLogin(http.MaxBytesReader(w, r.Body, 8192), &in); code != 0 {
			writeJSON(w, 400, code, "invalid password login request", nil)
			return
		}
		if !identifier.MatchString(in.TenantID) || len(in.Account) < 1 || len(in.Account) > 128 ||
			strings.TrimSpace(in.Account) != in.Account || in.Password == "" || len(in.Password) > passwordMaxBytes {
			writeJSON(w, 400, 400003, "invalid password login parameter", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		proof, err := verifier.VerifySessionExchange(ctx, proofs[0], http.MethodPost, endpoint)
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		if ValidateChallenge(proof.KeyThumbprint) != nil || proof.ProofID == "" || len(proof.ProofID) > 128 || !proof.ReplayUntil.After(time.Now()) {
			writeJSON(w, 500, 500001, "invalid proof verification result", nil)
			return
		}
		session, err := store.AuthenticatePassword(ctx, PasswordLoginInput{TenantID: in.TenantID, Account: in.Account, Password: in.Password, IdempotencyKey: keys[0], Proof: proof})
		if err != nil {
			if errors.Is(err, ErrPasswordRateLimited) {
				writeJSON(w, 429, 429002, "login rate limited", nil)
				return
			}
			writeSessionExchangeError(w, err)
			return
		}
		if err := validatePlatformSession(session); err != nil {
			writeJSON(w, 500, 500001, "invalid password login result", nil)
			return
		}
		session.AccessExpiresAt = session.AccessExpiresAt.UTC()
		session.RefreshExpiresAt = session.RefreshExpiresAt.UTC()
		session.SessionExpiresAt = session.SessionExpiresAt.UTC()
		writeJSON(w, 200, 0, "success", session)
	}), nil
}

func decodePasswordLogin(r io.Reader, out any) int {
	d := json.NewDecoder(r)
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

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func validatePlatformSession(session PlatformSession) error {
	now := time.Now()
	if !identifier.MatchString(session.SessionID) || session.AccessToken == "" || session.RefreshToken == "" || session.AccessToken == session.RefreshToken || session.TokenType != "Bearer" || !session.AccessExpiresAt.After(now) || !session.RefreshExpiresAt.After(now) || session.AccessExpiresAt.After(session.SessionExpiresAt) || session.RefreshExpiresAt.After(session.SessionExpiresAt) {
		return specconst.Wrap(specconst.CodeUpstreamInvalidResponse, errors.New("invalid platform session"))
	}
	return nil
}
