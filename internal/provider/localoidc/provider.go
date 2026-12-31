// Package localoidc adapts an isolated upstream without minting platform credentials.
package localoidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const Environment = "local-managed"

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$`)
var ErrRejected = errors.New("local identity authentication rejected")

type Config struct {
	Environment, Issuer, PublicOrigin, Connection, UpstreamTenant, ClientID, ClientSecret string
	CA                                                                                    []byte
}

type Provider struct {
	config Config
	client *http.Client
	oauth  oauth2.Config
	verify *oidc.IDTokenVerifier
}

func New(ctx context.Context, c Config) (*Provider, error) {
	issuer, err := url.Parse(c.Issuer)
	roots := x509.NewCertPool()
	if err != nil || !isLocalEndpoint(issuer) || !roots.AppendCertsFromPEM(c.CA) || !validConfig(c) {
		return nil, errors.New("invalid isolated local OIDC configuration")
	}
	// The transport independently confines discovery, token and signing-key requests.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: limitedTransport{
			issuer: issuer,
			next: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	discovered, err := oidc.NewProvider(oidc.ClientContext(ctx, client), c.Issuer)
	if err != nil {
		return nil, errors.New("local OIDC discovery failed")
	}
	var endpoints struct {
		Keys string `json:"jwks_uri"`
	}
	ep := discovered.Endpoint()
	if discovered.Claims(&endpoints) != nil || !sameHost(issuer, ep.AuthURL) ||
		!sameHost(issuer, ep.TokenURL) || !sameHost(issuer, endpoints.Keys) {
		return nil, errors.New("local OIDC endpoints must share the configured loopback issuer origin")
	}
	// Use a confidential client and keep the platform's independent PKCE/DPoP checks intact.
	ep.AuthStyle = oauth2.AuthStyleInHeader
	return &Provider{
		config: c, client: client, verify: discovered.Verifier(&oidc.Config{ClientID: c.ClientID}),
		oauth: oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: ep,
			RedirectURL: c.PublicOrigin + identity.Public + "/callbacks/" + c.Connection, Scopes: []string{oidc.ScopeOpenID}},
	}, nil
}

func validConfig(c Config) bool {
	origin, err := url.Parse(c.PublicOrigin)
	return err == nil && isLocalEndpoint(origin) &&
		c.PublicOrigin == "https://"+origin.Host && c.Environment == Environment &&
		identifier.MatchString(c.Connection) && !strings.Contains(c.Connection, ":") &&
		identifier.MatchString(c.UpstreamTenant) && identifier.MatchString(c.ClientID) && len(c.ClientSecret) >= 32
}

func isLocalEndpoint(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && net.ParseIP(u.Hostname()).IsLoopback() &&
		u.User == nil && u.Fragment == "" && u.RawQuery == "" && !u.ForceQuery
}

func sameHost(issuer *url.URL, raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && isLocalEndpoint(parsed) && parsed.Host == issuer.Host
}

type limitedTransport struct {
	issuer *url.URL
	next   http.RoundTripper
}

func (t limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !sameHost(t.issuer, r.URL.String()) {
		return nil, errors.New("out-of-scope local OIDC endpoint")
	}
	return t.next.RoundTrip(r)
}

func (p *Provider) derived(purpose, state string) string {
	mac := hmac.New(sha256.New, []byte(p.config.ClientSecret))
	_, _ = mac.Write([]byte("identity-local-oidc/v1:" + purpose + ":" + state))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (p *Provider) AuthorizationURL(state string) (string, error) {
	if identity.ValidateChallenge(state) != nil {
		return "", ErrRejected
	}
	// Exercise the chosen test identity rather than silently reusing browser SSO.
	return p.oauth.AuthCodeURL(state, oidc.Nonce(p.derived("nonce", state)),
		oauth2.S256ChallengeOption(p.derived("pkce", state)), oauth2.SetAuthURLParam("prompt", "login")), nil
}

func (p *Provider) ResolveSubject(ctx context.Context, code, state string) (identity.SubjectKey, error) {
	if code == "" || len(code) > 2048 || identity.ValidateChallenge(state) != nil {
		return identity.SubjectKey{}, ErrRejected
	}
	ctx = oidc.ClientContext(ctx, p.client)
	response, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(p.derived("pkce", state)))
	if err != nil {
		var rejected *oauth2.RetrieveError
		if errors.As(err, &rejected) && rejected.ErrorCode == "invalid_grant" {
			return identity.SubjectKey{}, ErrRejected
		}
		return identity.SubjectKey{}, errors.New("local OIDC token exchange unavailable")
	}
	raw, ok := response.Extra("id_token").(string)
	if !ok || len(raw) > 16<<10 {
		return identity.SubjectKey{}, ErrRejected
	}
	token, err := p.verify.Verify(ctx, raw)
	if err != nil || token.Issuer != p.config.Issuer || len(token.Audience) != 1 ||
		!hmac.Equal([]byte(token.Nonce), []byte(p.derived("nonce", state))) {
		return identity.SubjectKey{}, ErrRejected
	}
	if token.AccessTokenHash != "" && token.VerifyAccessToken(response.AccessToken) != nil {
		return identity.SubjectKey{}, ErrRejected
	}
	key := identity.SubjectKey{Provider: identity.LocalTestProvider, ProviderTenantID: p.config.UpstreamTenant,
		ProviderAppID: p.config.ClientID, ProviderSubjectID: token.Subject}
	if !key.Valid() {
		return identity.SubjectKey{}, ErrRejected
	}
	return key, nil
}
