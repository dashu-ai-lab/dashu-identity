package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

type nativeGatewayStub struct {
	issued []NativeGatewayInput
	fail   error
}

func (s *nativeGatewayStub) ExchangeNativeGatewayToken(_ context.Context, in NativeGatewayInput) (GatewayToken, error) {
	if s.fail != nil {
		return GatewayToken{}, s.fail
	}
	s.issued = append(s.issued, in)
	return GatewayToken{AccessToken: "gateway-token-00000000000000000000000", TokenType: "Bearer", Audience: in.Audience, ExpiresAt: "2026-12-22T00:14:00Z"}, nil
}

func boundProof(t *testing.T, endpoint, token string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := jose.JSONWebKey{Key: &key.PublicKey}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", pub))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(token))
	claims, _ := json.Marshal(map[string]any{
		"htm": http.MethodPost, "htu": endpoint, "jti": "native_proof_0001",
		"iat": time.Now().Unix(), "ath": base64.RawURLEncoding.EncodeToString(h[:]),
	})
	jws, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNativeGatewayExchange(t *testing.T) {
	const origin = "https://identity.example.invalid"
	const endpoint = origin + "/api/v1/identity/gateway-token-exchanges"
	const token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	backend := &nativeGatewayStub{}
	h, err := NewNativeGatewayExchangeHandler(backend, origin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Options{Operations: map[string]http.Handler{ExchangeNativeGatewayTokenOp: h}})
	call := func(proof, tok, aud string) int {
		t.Helper()
		body := `{"delegation_ref":"dlg_01","audience":"` + aud + `"}`
		r := httptest.NewRequest(http.MethodPost, "/api/v1/identity/gateway-token-exchanges", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("DPoP", proof)
		r.Header.Set("Idempotency-Key", "native-key-00001")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	good := boundProof(t, endpoint, token)
	if got := call(good, token, "gw-model-demo"); got != 200 {
		t.Fatalf("valid exchange = %d", got)
	}
	if len(backend.issued) != 1 || backend.issued[0].Audience != "gw-model-demo" || backend.issued[0].AccessToken != token {
		t.Fatalf("unexpected backend input: %+v", backend.issued)
	}
	// proof bound to another token
	if got := call(boundProof(t, endpoint, "other_token_value_0000000000000000000"), token, "gw-model-demo"); got != 401 {
		t.Fatalf("wrong-token proof = %d, want 401", got)
	}
	// backend denies
	backend.fail = ErrIdentityDenied
	if got := call(boundProof(t, endpoint, token), token, "gw-model-demo"); got != 403 {
		t.Fatalf("denied = %d, want 403", got)
	}
}

func TestNativeGatewayFailsClosed(t *testing.T) {
	if _, err := NewNativeGatewayExchangeHandler(nil, "https://identity.example.invalid"); !errors.Is(err, ErrInvalidLogin) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
	if _, err := NewNativeGatewayExchangeHandler(&nativeGatewayStub{}, "http://insecure"); !errors.Is(err, ErrInvalidLogin) {
		t.Fatalf("expected fail-closed for http, got %v", err)
	}
}
