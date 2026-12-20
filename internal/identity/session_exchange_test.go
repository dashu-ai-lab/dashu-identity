package identity

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

type verifyProofFunc func(context.Context, string, string, string) (SessionProof, error)

func (f verifyProofFunc) VerifySessionExchange(c context.Context, p, m, u string) (SessionProof, error) {
	return f(c, p, m, u)
}

type exchangeFunc func(context.Context, SessionExchangeInput) (PlatformSession, error)

func (f exchangeFunc) Exchange(c context.Context, i SessionExchangeInput) (PlatformSession, error) {
	return f(c, i)
}

func TestSessionExchangeHTTP(t *testing.T) {
	const origin = "https://public.example.invalid"
	path := Public + "/session-exchanges"
	code := NewLoginSecret()
	body := `{"login_transaction_id":"lt_01","exchange_code":"` + code + `","code_verifier":"` + validVerifier + `"}`
	for _, tc := range []struct {
		name                   string
		headers                map[string]string
		body                   string
		verification, exchange error
		status                 int
		want                   string
		calls                  int
	}{
		{name: "success", body: body, status: 200, want: `"token_type":"Bearer"`, calls: 1},
		{name: "malformed body", body: `{"exchange_code":"a","exchange_code":"b"}`, status: 400, want: `"code":400001`},
		{name: "missing proof", headers: map[string]string{"DPoP": ""}, body: body, status: 400, want: `"code":400002`},
		{name: "unverified proof", body: body, verification: ErrCredentialInvalid, status: 401, want: `"code":401001`},
		{name: "expired exchange code", body: body, exchange: ErrCredentialExpired, status: 401, want: `"code":401002`, calls: 1},
		{name: "inactive binding", body: body, exchange: ErrIdentityDenied, status: 403, want: `"code":403001`, calls: 1},
		{name: "idempotency mismatch", body: body, exchange: ErrRequestMismatch, status: 409, want: `"code":409002`, calls: 1},
		{name: "backend failure", body: body, exchange: errors.New("private backend detail"), status: 503, want: `"code":503002`, calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			verify := verifyProofFunc(func(_ context.Context, proof, method, endpoint string) (SessionProof, error) {
				if proof != "verified-fixture" || method != "POST" || endpoint != origin+path {
					t.Fatal("wrong proof input or target")
				}
				return SessionProof{KeyThumbprint: validChallenge, ProofID: "fixture", ReplayUntil: time.Now().Add(time.Minute)}, tc.verification
			})
			store := exchangeFunc(func(_ context.Context, i SessionExchangeInput) (PlatformSession, error) {
				calls++
				if i.TransactionID != "lt_01" || i.ExchangeCode != code || i.CodeVerifier != validVerifier || i.Proof.ProofID != "fixture" || i.IdempotencyKey != "fixture_idem_00001" {
					t.Fatal("wrong exchange input")
				}
				now := time.Now()
				return PlatformSession{SessionID: "sess_01", AccessToken: "fixture-access", RefreshToken: "fixture-refresh", TokenType: "Bearer", AccessExpiresAt: now.Add(time.Minute), RefreshExpiresAt: now.Add(time.Hour), SessionExpiresAt: now.Add(24 * time.Hour)}, tc.exchange
			})
			handler, err := NewSessionExchangeHandler(store, verify, origin)
			if err != nil {
				t.Fatal(err)
			}
			h := NewHandler(Options{Operations: map[string]http.Handler{SessionExchangeOperation: handler}})
			headers := map[string]string{"Content-Type": "application/json", "DPoP": "verified-fixture", "Idempotency-Key": "fixture_idem_00001", "X-Forwarded-Host": "untrusted.example.invalid"}
			for k, v := range tc.headers {
				headers[k] = v
			}
			res := request(h, "POST", path, tc.body, headers)
			if res.Code != tc.status || calls != tc.calls || !strings.Contains(res.Body.String(), tc.want) || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("X-Request-ID") == "" || res.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("status=%d, backend calls=%d, body=%s", res.Code, calls, res.Body.String())
			}
			if res.Code >= 400 && (!strings.Contains(res.Body.String(), `"data":null`) || strings.Contains(res.Body.String(), "private backend detail") || strings.Contains(res.Body.String(), "fixture-access")) {
				t.Fatal("unexpected error response content")
			}
		})
	}
	if _, err := NewSessionExchangeHandler(nil, nil, origin); !errors.Is(err, ErrInvalidLogin) {
		t.Fatal("must reject missing dependencies")
	}
	res := request(NewHandler(Options{}), "POST", path, body, nil)
	if res.Code != 503 {
		t.Fatalf("exchange must stay disabled, got %d", res.Code)
	}
}
