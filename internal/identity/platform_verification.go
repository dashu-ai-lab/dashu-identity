package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"mime"
	"net/http"
	"time"
)

const PlatformVerificationOperation = "verifyPlatformSession"
const PlatformAudience = "control-plane-api"

type PlatformPrincipal struct {
	SessionID       string    `json:"session_id"`
	EmployeeID      string    `json:"employee_id"`
	TenantID        string    `json:"tenant_id"`
	EnvironmentRef  string    `json:"environment_ref"`
	Audience        string    `json:"audience"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
}

type PlatformVerifier interface {
	VerifyPlatformSession(context.Context, string) (PlatformPrincipal, error)
}

// ServicePeer authorizes exactly one operation, requiring a CA-verified TLS
// peer and an explicitly pinned leaf certificate. Headers cannot replace TLS.
func ServicePeer(fingerprint string) (func(*http.Request, string) bool, error) {
	return PinnedServicePeer(fingerprint, PlatformVerificationOperation)
}

func PinnedServicePeer(fingerprint, allowedOperation string) (func(*http.Request, string) bool, error) {
	pin, err := hex.DecodeString(fingerprint)
	if err != nil || len(pin) != sha256.Size {
		return nil, ErrInvalidLogin
	}
	return func(r *http.Request, operation string) bool {
		if operation != allowedOperation || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			return false
		}
		sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		return subtle.ConstantTimeCompare(pin, sum[:]) == 1
	}, nil
}

func PlatformVerificationHandler(store PlatformVerifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var token, audience string
		code := decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 4096), map[string]*string{"access_token": &token, "audience": &audience})
		if code != 0 {
			writeJSON(w, 400, code, "invalid verification request", nil)
			return
		}
		if audience != PlatformAudience {
			writeJSON(w, 403, 403001, "audience denied", nil)
			return
		}
		if ValidateChallenge(token) != nil {
			writeJSON(w, 401, 401001, "invalid platform credential", nil)
			return
		}
		if store == nil {
			writeJSON(w, 503, 503002, "identity unavailable", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		out, err := store.VerifyPlatformSession(ctx, token)
		if err != nil {
			writeSessionExchangeError(w, err)
			return
		}
		if !identifier.MatchString(out.SessionID) || !identifier.MatchString(out.EmployeeID) || !identifier.MatchString(out.TenantID) || !identifier.MatchString(out.EnvironmentRef) || out.Audience != PlatformAudience || !out.AccessExpiresAt.After(time.Now()) {
			writeJSON(w, 503, 503002, "invalid authority result", nil)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	})
}
