package localoidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

const testClient = "identity-test"
const testSecret = "fixture-client-secret-only-for-tests"

func TestResolveSubject(t *testing.T) {
	cases := []struct {
		name, nonce string
		audience    jwt.Audience
		want        bool
	}{
		{"registered subject", "", jwt.Audience{testClient}, true},
		{"wrong nonce", "not-the-authorization-nonce", jwt.Audience{testClient}, false},
		{"wrong audience", "", jwt.Audience{"other-client"}, false},
		{"multiple audiences", "", jwt.Audience{testClient, "other-client"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newOIDCFixture(t)
			cfg := f.config()
			p, err := New(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			state := identity.NewLoginSecret()
			auth, err := p.AuthorizationURL(state)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(auth)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if q.Get("state") != state || q.Get("nonce") == "" || q.Get("code_challenge") == "" ||
				q.Get("code_challenge_method") != "S256" || q.Get("prompt") != "login" {
				t.Fatal("unexpected upstream authorization parameters")
			}
			nonce := q.Get("nonce")
			if tc.nonce != "" {
				nonce = tc.nonce
			}
			f.response <- fixtureResponse{nonce: nonce, challenge: q.Get("code_challenge"), audience: tc.audience}
			subject, err := p.ResolveSubject(context.Background(), "fixture-code", state)
			if !tc.want {
				if !errors.Is(err, ErrRejected) {
					t.Fatalf("expected rejected ID token, got %v", err)
				}
				return
			}
			if err != nil || subject.Provider != identity.LocalTestProvider || subject.ProviderSubjectID != "fixture-subject" ||
				subject.ProviderTenantID != cfg.UpstreamTenant || subject.ProviderAppID != cfg.ClientID {
				t.Fatalf("unexpected upstream subject: %+v; %v", subject, err)
			}
		})
	}
}

func TestLocalOIDCConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"nonlocal environment", func(c *Config) { c.Environment = "staging" }},
		{"nonloopback public origin", func(c *Config) { c.PublicOrigin = "https://192.0.2.1:18443" }},
		{"nonloopback issuer", func(c *Config) { c.Issuer = "https://192.0.2.1:18443" }},
		{"plaintext issuer", func(c *Config) { c.Issuer = "http://127.0.0.1:18443" }},
		{"missing private CA", func(c *Config) { c.CA = nil }},
		{"untrusted upstream certificate", func(c *Config) { c.CA = otherFixtureCA(t) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newOIDCFixture(t).config()
			tc.mutate(&cfg)
			if _, err := New(context.Background(), cfg); err == nil {
				t.Fatal("rejected configuration was accepted")
			}
		})
	}
}

// Use the production OIDC verifier with test-signed tokens and actual TLS discovery/JWKS requests.
type oidcFixture struct {
	server   *httptest.Server
	response chan fixtureResponse
	key      *ecdsa.PrivateKey
}

type fixtureResponse struct {
	nonce, challenge, subject string
	audience                  jwt.Audience
}

func newOIDCFixture(t *testing.T) *oidcFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &oidcFixture{key: key, response: make(chan fixtureResponse, 1)}
	server := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.server = server
	server.StartTLS()
	t.Cleanup(server.Close)
	return f
}

func (f *oidcFixture) config() Config {
	return Config{Environment: Environment, Issuer: f.server.URL, PublicOrigin: "https://127.0.0.1:18443",
		Connection: "test-connection", UpstreamTenant: "fixture-tenant", ClientID: testClient, ClientSecret: testSecret,
		CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw})}
}

func (f *oidcFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	issuer := "https://" + r.Host
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES256"}})
	case "/jwks":
		jwk := jose.JSONWebKey{Key: &f.key.PublicKey, Algorithm: "ES256", Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	case "/token":
		f.token(issuer, w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *oidcFixture) token(issuer string, w http.ResponseWriter, r *http.Request) {
	select {
	case resp := <-f.response:
		user, password, ok := r.BasicAuth()
		if !ok || user != testClient || password != testSecret || r.FormValue("code") != "fixture-code" ||
			oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != resp.challenge {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.key}, nil)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		subject := resp.subject
		if subject == "" {
			subject = "fixture-subject"
		}
		token, err := jwt.Signed(signer).Claims(jwt.Claims{Issuer: issuer, Subject: subject,
			Audience: resp.audience, Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		}).Claims(map[string]any{"nonce": resp.nonce}).Serialize()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": token, "access_token": "fixture-access"})
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func otherFixtureCA(t *testing.T) []byte {
	t.Helper()
	// A separate, syntactically valid root must not trust the upstream test certificate.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Minute), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
