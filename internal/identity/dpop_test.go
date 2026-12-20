package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestDPoPProof(t *testing.T) {
	now := time.Unix(1800000000, 0)
	const endpoint = "https://identity.example.invalid/api/v1/identity/session-exchanges"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := jose.JSONWebKey{Key: &key.PublicKey}
	thumb, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(typ string, public jose.JSONWebKey, payload []byte) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("jwk", public))
		if err != nil {
			t.Fatal(err)
		}
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		out, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	claims := func(method, resource string, iat int64) []byte {
		out, err := json.Marshal(map[string]any{"htm": method, "htu": resource, "iat": iat, "jti": "proof_identifier_0001"})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	body := claims("POST", endpoint, now.Unix())
	good := sign("dpop+jwt", pub, body)
	verified, err := verifyDPoP(good, "POST", endpoint, now)
	if err != nil || verified.KeyThumbprint != base64.RawURLEncoding.EncodeToString(thumb) || !verified.ReplayUntil.Equal(now.Add(time.Minute)) {
		t.Fatalf("valid proof rejected: %v", err)
	}
	duplicate := append(append([]byte{}, body[:len(body)-1]...), []byte(`,"htm":"POST"}`)...)
	tamper := strings.Split(good, ".")
	tamper[1] = base64.RawURLEncoding.EncodeToString(claims("POST", endpoint, now.Unix()-1))
	for name, proof := range map[string]string{
		"wrong method":     sign("dpop+jwt", pub, claims("GET", endpoint, now.Unix())),
		"wrong uri":        sign("dpop+jwt", pub, claims("POST", endpoint+"?x=1", now.Unix())),
		"old":              sign("dpop+jwt", pub, claims("POST", endpoint, now.Unix()-60)),
		"future":           sign("dpop+jwt", pub, claims("POST", endpoint, now.Unix()+6)),
		"wrong typ":        sign("JWT", pub, body),
		"wrong key":        sign("dpop+jwt", jose.JSONWebKey{Key: &other.PublicKey}, body),
		"duplicate claim":  sign("dpop+jwt", pub, duplicate),
		"tampered payload": strings.Join(tamper, "."),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyDPoP(proof, "POST", endpoint, now); !errors.Is(err, ErrCredentialInvalid) {
				t.Fatalf("expected invalid proof, got %v", err)
			}
		})
	}
}
