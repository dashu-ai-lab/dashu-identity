package wecom

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newFixture(t *testing.T, memberJSON string) (*Provider, *int) {
	t.Helper()
	p, err := New(Config{ConnectionID: "corp", CorpID: "ww_example", AgentID: 1000001, PublicOrigin: "https://id.example.invalid", AppSecret: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	p.client.Transport = fakeTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "qyapi.weixin.qq.com" || r.Method != "GET" {
			t.Fatal("unexpected upstream")
		}
		var body string
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			if r.URL.Query().Get("corpsecret") != "fixture" || r.URL.Query().Get("corpid") != "ww_example" {
				t.Fatal("incorrect application binding")
			}
			body = `{"errcode":0,"access_token":"fake-token","expires_in":7200}`
		case "/cgi-bin/auth/getuserinfo":
			if r.URL.Query().Get("access_token") != "fake-token" || r.URL.Query().Get("code") != "test-code" {
				t.Fatal("unexpected authorization request")
			}
			body = memberJSON
		default:
			t.Fatal("unexpected route")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	return p, &calls
}

func TestProviderAuthorizationAndIdentity(t *testing.T) {
	p, calls := newFixture(t, `{"errcode":0,"userid":"member_demo"}`)
	raw, err := p.AuthorizationURL(identity.NewLoginSecret())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host != "open.work.weixin.qq.com" || u.Query().Get("redirect_uri") != "https://id.example.invalid/api/v1/identity/callbacks/corp" || u.Query().Get("agentid") != "1000001" || strings.Contains(raw, "fixture") {
		t.Fatal("invalid authorize URL")
	}
	for range 2 {
		sub, err := p.ResolveSubject(context.Background(), "test-code")
		if err != nil || sub != (identity.SubjectKey{Provider: "wecom", ProviderTenantID: "ww_example", ProviderAppID: "1000001", ProviderSubjectID: "member_demo"}) {
			t.Fatal("subject mismatch")
		}
	}
	if *calls != 3 {
		t.Fatalf("want one cached token request and two code queries, got %d", *calls)
	}
}

type callbackFixture struct {
	claims      int
	completions int
	accept      bool
	dirErr      error
}

func (f *callbackFixture) Claim(_ context.Context, connection, state string) (ClaimedLogin, error) {
	if !f.accept || connection != "corp" || len(state) != 43 {
		return ClaimedLogin{}, identity.ErrNotFound
	}
	f.claims++
	if f.claims > 1 {
		return ClaimedLogin{}, identity.ErrState
	}
	return ClaimedLogin{TransactionID: "tx01", ClaimRef: "claim01", TenantID: "t1"}, nil
}
func (f *callbackFixture) Complete(_ context.Context, claim ClaimedLogin, _ identity.SubjectKey, employee string) (CompletedLogin, error) {
	if claim.ClaimRef != "claim01" || employee != "emp01" {
		return CompletedLogin{}, ErrRejected
	}
	f.completions++
	return CompletedLogin{RedirectURI: "http://127.0.0.1:49152/identity/callback", ClientState: "client-state", ExchangeCode: identity.NewLoginSecret()}, nil
}
func (f *callbackFixture) ResolveActiveEmployee(_ context.Context, tenant string, subject identity.SubjectKey) (string, error) {
	if f.dirErr != nil {
		return "", f.dirErr
	}
	if tenant != "t1" || subject.ProviderSubjectID != "member_demo" {
		return "", ErrRejected
	}
	return "emp01", nil
}
func TestCallbackLifecycle(t *testing.T) {
	for _, c := range []struct {
		name, upstream, extra string
		accept                bool
		dirErr                error
		want, calls           int
	}{
		{"member", `{"errcode":0,"userid":"member_demo"}`, "", true, nil, 303, 2},
		{"unknown_state", `{"errcode":0,"userid":"member_demo"}`, "", false, nil, 400, 0},
		{"wrong_corp", `{"errcode":0,"userid":"member_demo"}`, "&appid=other", true, nil, 403, 0},
		{"duplicate_code", `{"errcode":0,"userid":"member_demo"}`, "&code=other", true, nil, 400, 0},
		{"external_user", `{"errcode":0,"openid":"external"}`, "", true, nil, 403, 2},
		{"no_binding", `{"errcode":0,"userid":"member_demo"}`, "", true, ErrRejected, 403, 2},
		{"unavailable", `{"errcode":-1}`, "", true, nil, 503, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, calls := newFixture(t, c.upstream)
			f := &callbackFixture{accept: c.accept, dirErr: c.dirErr}
			cb, err := p.Callback(f, f)
			if err != nil {
				t.Fatal(err)
			}
			h := identity.NewHandler(identity.Options{VendorAllowed: p.CallbackAllowed, Operations: map[string]http.Handler{CallbackOperation: cb}})
			path := identity.Public + "/callbacks/corp?state=" + identity.NewLoginSecret() + "&code=test-code" + c.extra
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != c.want || *calls != c.calls {
				t.Fatalf("status %d, calls %d; want %d,%d", w.Code, *calls, c.want, c.calls)
			}
			if c.want == 303 {
				target, err := url.Parse(w.Header().Get("Location"))
				if err != nil || target.Host != "127.0.0.1:49152" || target.Query().Get("client_state") != "client-state" || len(target.Query().Get("exchange_code")) != 43 || target.Query().Has("code") || f.completions != 1 {
					t.Fatal("unexpected desktop completion")
				}
			} else if w.Header().Get("Location") != "" || f.completions != 0 {
				t.Fatal("rejected user reached desktop")
			}
			if c.calls != 0 {
				dup := httptest.NewRecorder()
				h.ServeHTTP(dup, httptest.NewRequest("GET", path, nil))
				if dup.Code != 409 || *calls != c.calls {
					t.Fatal("callback must never submit the same code again")
				}
			}
		})
	}
}
