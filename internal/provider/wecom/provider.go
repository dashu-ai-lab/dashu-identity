// Package wecom adapts the self-built application website login protocol.
package wecom

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

const browserEndpoint = "https://open.work.weixin.qq.com/wwopen/sso/qrConnect"
const apiOrigin = "https://qyapi.weixin.qq.com"

var (
	ErrConfig         = errors.New("invalid enterprise login configuration")
	ErrUnavailable    = errors.New("enterprise identity provider unavailable")
	ErrNotMember      = errors.New("enterprise member identity not established")
	ErrInvalidInput   = errors.New("invalid authorization input")
	connectionPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	corpPattern       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	statePattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	codePattern       = regexp.MustCompile(`^[!-~]{1,512}$`)
)

type Config struct {
	ConnectionID string
	CorpID       string
	AgentID      uint64
	PublicOrigin string
	// AppSecret is resolved by the caller's server-side secret facility.
	AppSecret string
}

type Provider struct {
	config      Config
	callback    string
	client      *http.Client
	cacheMu     sync.Mutex
	accessToken string
	tokenCutoff time.Time
}

func New(c Config) (*Provider, error) {
	u, err := url.Parse(c.PublicOrigin)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || c.PublicOrigin != "https://"+u.Host || !connectionPattern.MatchString(c.ConnectionID) || !corpPattern.MatchString(c.CorpID) || c.AgentID == 0 || c.AppSecret == "" {
		return nil, ErrConfig
	}
	// Avoid reusing pooled connections for upstream GETs carrying one-use codes:
	// net/http can otherwise automatically retry some failures on reused conns.
	transport := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: false}
	return &Provider{config: c, callback: c.PublicOrigin + identity.Public + "/callbacks/" + c.ConnectionID,
		client: &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (p *Provider) AuthorizationURL(state string) (string, error) {
	if !statePattern.MatchString(state) {
		return "", ErrInvalidInput
	}
	q := url.Values{"appid": {p.config.CorpID}, "agentid": {strconv.FormatUint(p.config.AgentID, 10)}, "redirect_uri": {p.callback}, "state": {state}}
	return browserEndpoint + "?" + q.Encode(), nil
}

// ResolveSubject returns an external identity only. App visibility, employee
// binding and current status are separate checks in the platform directory.
// A code is submitted at most once here. Callers must claim their transaction
// before invoking this method and must not retry a sent code after an error.
func (p *Provider) ResolveSubject(ctx context.Context, code string) (identity.SubjectKey, error) {
	if !codePattern.MatchString(code) {
		return identity.SubjectKey{}, ErrInvalidInput
	}
	token, err := p.token(ctx)
	if err != nil {
		return identity.SubjectKey{}, err
	}
	var result struct {
		Code   *int   `json:"errcode"`
		UserID string `json:"userid"`
	}
	err = p.get(ctx, "/cgi-bin/auth/getuserinfo", url.Values{"access_token": {token}, "code": {code}}, &result)
	if err != nil || result.Code == nil {
		return identity.SubjectKey{}, ErrUnavailable
	}
	if *result.Code != 0 {
		if *result.Code == 40001 || *result.Code == 40014 || *result.Code == 42001 {
			p.invalidate(token)
		}
		if *result.Code == 40029 || *result.Code == 42003 {
			return identity.SubjectKey{}, ErrInvalidInput
		}
		return identity.SubjectKey{}, ErrUnavailable
	}
	sub := identity.SubjectKey{Provider: "wecom", ProviderTenantID: p.config.CorpID, ProviderAppID: strconv.FormatUint(p.config.AgentID, 10), ProviderSubjectID: result.UserID}
	if !sub.Valid() {
		return identity.SubjectKey{}, ErrNotMember
	}
	return sub, nil
}

func (p *Provider) invalidate(token string) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if p.accessToken == token {
		p.accessToken = ""
		p.tokenCutoff = time.Time{}
	}
}

func (p *Provider) token(ctx context.Context) (string, error) {
	p.cacheMu.Lock()
	if p.accessToken != "" && time.Now().Before(p.tokenCutoff) {
		token := p.accessToken
		p.cacheMu.Unlock()
		return token, nil
	}
	p.cacheMu.Unlock() // never hold a lock during remote I/O
	start := time.Now()
	var result struct {
		Code    *int   `json:"errcode"`
		Token   string `json:"access_token"`
		Expires int64  `json:"expires_in"`
	}
	if p.get(ctx, "/cgi-bin/gettoken", url.Values{"corpid": {p.config.CorpID}, "corpsecret": {p.config.AppSecret}}, &result) != nil || result.Code == nil || *result.Code != 0 || result.Token == "" || len(result.Token) > 4096 || result.Expires <= 0 || result.Expires > 86400 {
		return "", ErrUnavailable
	}
	if result.Expires > 60 {
		cutoff := start.Add(time.Duration(result.Expires-60) * time.Second)
		p.cacheMu.Lock()
		if p.accessToken == "" || !time.Now().Before(p.tokenCutoff) {
			p.accessToken = result.Token
			p.tokenCutoff = cutoff
		}
		p.cacheMu.Unlock()
	}
	return result.Token, nil
}

// Fixed origin and path, no redirects, and no leaking URL-bearing client errors.
func (p *Provider) get(ctx context.Context, path string, query url.Values, result any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", apiOrigin+path+"?"+query.Encode(), nil)
	if err != nil {
		return ErrUnavailable
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 || json.Unmarshal(body, result) != nil {
		return ErrUnavailable
	}
	return nil
}
