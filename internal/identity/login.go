package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	ErrInvalidLogin  = errors.New("invalid login input")
	verifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// ValidateLoopback checks the exact registered native callback shape. The
// caller must bind the listener before starting the browser transaction.
func ValidateLoopback(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Path != "/identity/callback" || u.User != nil || u.Opaque != "" {
		return ErrInvalidLogin
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1024 || port > 65535 || raw != "http://127.0.0.1:"+strconv.Itoa(port)+"/identity/callback" {
		return ErrInvalidLogin
	}
	return nil
}

func ValidateChallenge(challenge string) error {
	if !challengePattern.MatchString(challenge) {
		return ErrInvalidLogin
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(b) != sha256.Size {
		return ErrInvalidLogin
	}
	return nil
}

func VerifyPKCE(challenge, verifier string) bool {
	if ValidateChallenge(challenge) != nil || !verifierPattern.MatchString(verifier) {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(challenge), []byte(base64.RawURLEncoding.EncodeToString(digest[:]))) == 1
}

// SubjectKey is built from server-verified provider facts; request body values
// are not a source of authority. This key must be uniquely indexed in storage.
type SubjectKey struct{ Provider, ProviderTenantID, ProviderAppID, ProviderSubjectID string }

// LocalTestProvider identifies an internal binding scope, not a public provider enum value.
const LocalTestProvider = "local-test"

func (k SubjectKey) Valid() bool {
	switch k.Provider {
	case "wecom", "dingtalk", "feishu", LocalTestProvider:
	default:
		return false
	}
	for _, s := range []string{k.ProviderTenantID, k.ProviderAppID, k.ProviderSubjectID} {
		if len(s) == 0 || len(s) > 128 || strings.TrimSpace(s) != s {
			return false
		}
	}
	return true
}
