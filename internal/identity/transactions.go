package identity

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// CreateInput deliberately has no employee identifier: login has not proved
// one yet. The backend resolves the connection before persisting initiation.
type CreateInput struct {
	ConnectionID     string `json:"connection_id"`
	CodeChallenge    string `json:"code_challenge"`
	RedirectURI      string `json:"redirect_uri"`
	ClientState      string `json:"client_state"`
	DeviceThumbprint string `json:"device_key_thumbprint,omitempty"`
}

type LoginTransaction struct {
	ID               string    `json:"login_transaction_id"`
	AuthorizationURL string    `json:"authorization_url"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// LoginBackend owns durable, atomic initiation and authorization reads.
// Create must bind idempotency to connection/tenant/environment/challenge,
// replay the original still-valid transaction, and never overwrite its expiry.
// Authorization must not consume a ticket or perform a business write.
// Return an authorization URL only for a registered provider endpoint.
type LoginBackend interface {
	Create(*http.Request, CreateInput, string) (LoginTransaction, error)
	Authorization(*http.Request, string, string) (string, error)
}

var (
	ErrNotFound        = errors.New("not found")
	ErrState           = errors.New("state conflict")
	ErrRequestMismatch = errors.New("idempotency conflict")
	idemKey            = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	ticketPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

func NewLoginSecret() string {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(secret[:])
}

// LoginOperations returns only the two adapters implemented here. Backend
// errors are translated without exposing putative provider data or secrets.
func LoginOperations(b LoginBackend, publicOrigin string) (map[string]http.Handler, error) {
	return loginOperations(b, publicOrigin, false)
}

// DeviceBoundLoginOperations requires the JWK thumbprint before browser login.
func DeviceBoundLoginOperations(b LoginBackend, publicOrigin string) (map[string]http.Handler, error) {
	return loginOperations(b, publicOrigin, true)
}

func loginOperations(b LoginBackend, publicOrigin string, deviceBound bool) (map[string]http.Handler, error) {
	origin, err := url.Parse(publicOrigin)
	if b == nil || err != nil || !isHTTPS(origin) || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || publicOrigin != origin.Scheme+"://"+origin.Host {
		return nil, ErrInvalidLogin
	}
	create := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" || r.URL.RawQuery != "" {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		keys := r.Header.Values("Idempotency-Key")
		if len(keys) == 0 || (len(keys) == 1 && keys[0] == "") {
			writeJSON(w, 400, 400002, "missing idempotency key", nil)
			return
		}
		if len(keys) != 1 || !idemKey.MatchString(keys[0]) {
			writeJSON(w, 400, 400003, "invalid idempotency key", nil)
			return
		}
		in, code := decodeCreate(http.MaxBytesReader(w, r.Body, 4096), deviceBound)
		if code != 0 {
			writeJSON(w, 400, code, "invalid login request", nil)
			return
		}
		if !identifier.MatchString(in.ConnectionID) || !identifier.MatchString(in.ClientState) || ValidateChallenge(in.CodeChallenge) != nil || ValidateLoopback(in.RedirectURI) != nil || (deviceBound && ValidateChallenge(in.DeviceThumbprint) != nil) {
			writeJSON(w, 400, 400003, "invalid login parameter", nil)
			return
		}
		tx, err := b.Create(r, in, keys[0])
		if err != nil {
			status, code := mapLoginError(err)
			writeJSON(w, status, code, "login transaction unavailable", nil)
			return
		}
		launch, err := url.Parse(tx.AuthorizationURL)
		if err != nil || !isHTTPS(launch) || launch.Host != origin.Host || !identifier.MatchString(tx.ID) || tx.ID == "." || tx.ID == ".." || launch.EscapedPath() != Public+"/login-transactions/"+tx.ID+"/authorization" || extractTicket(launch.RawQuery) == "" || tx.ExpiresAt.IsZero() {
			writeJSON(w, 500, 500001, "invalid login transaction result", nil)
			return
		}
		tx.ExpiresAt = tx.ExpiresAt.UTC()
		w.Header().Set("Location", tx.AuthorizationURL)
		writeJSON(w, 201, 0, "success", tx)
	})
	auth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		ticket := extractTicket(r.URL.RawQuery)
		if ticket == "" {
			w.WriteHeader(404)
			return
		}
		address, err := b.Authorization(r, r.PathValue("login_transaction_id"), ticket)
		if err != nil {
			status, _ := mapLoginError(err)
			w.WriteHeader(status)
			return
		}
		redirect, err := url.Parse(address)
		if err != nil || !isHTTPS(redirect) {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Location", address)
		w.WriteHeader(302)
	})
	return map[string]http.Handler{"createLoginTransaction": create, "redirectToProvider": auth}, nil
}

func isHTTPS(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.Fragment == ""
}

func extractTicket(raw string) string {
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 1 || len(q["launch_ticket"]) != 1 || !ticketPattern.MatchString(q.Get("launch_ticket")) {
		return ""
	}
	return q.Get("launch_ticket")
}

func decodeCreate(body io.Reader, bound bool) (CreateInput, int) {
	var in CreateInput
	fields := map[string]*string{"connection_id": &in.ConnectionID, "code_challenge": &in.CodeChallenge, "redirect_uri": &in.RedirectURI, "client_state": &in.ClientState}
	if bound {
		fields["device_key_thumbprint"] = &in.DeviceThumbprint
	}
	code := decodeRequiredStrings(body, fields)
	return in, code
}

func decodeRequiredStrings(body io.Reader, fields map[string]*string) int {
	// Decode by field, rejecting duplicates and explicit nulls.
	d := json.NewDecoder(body)
	opening, err := d.Token()
	if err != nil || opening != json.Delim('{') {
		return 400001
	}
	seen := map[string]*string{}
	for d.More() {
		field, err := d.Token()
		if err != nil {
			return 400001
		}
		name, ok := field.(string)
		if !ok || fields[name] == nil || seen[name] != nil {
			return 400001
		}
		var value *string
		if d.Decode(&value) != nil || value == nil {
			return 400001
		}
		*fields[name] = *value
		seen[name] = value
	}
	closing, err := d.Token()
	if err != nil || closing != json.Delim('}') {
		return 400001
	}
	if _, err = d.Token(); err != io.EOF {
		return 400001
	}
	if len(seen) != len(fields) {
		return 400002
	}
	return 0
}

func mapLoginError(err error) (int, int) {
	switch {
	case errors.Is(err, ErrNotFound):
		return 404, 404001
	case errors.Is(err, ErrState):
		return 409, 409001
	case errors.Is(err, ErrRequestMismatch):
		return 409, 409002
	default:
		return 503, 503002
	}
}
