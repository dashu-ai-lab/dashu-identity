package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// DPoPVerifier validates the ES256 pilot profile for session exchange. It does
// not attest a managed device or consume a proof; the database reserves jti.
// This endpoint has no access token or negotiated server nonce.
type DPoPVerifier struct{}

func (DPoPVerifier) VerifySessionExchange(ctx context.Context, proof, method, endpoint string) (SessionProof, error) {
	if err := ctx.Err(); err != nil {
		return SessionProof{}, err
	}
	return verifyDPoP(proof, method, endpoint, time.Now())
}

func verifyDPoP(proof, method, endpoint string, now time.Time) (SessionProof, error) {
	return verifyBoundDPoP(proof, method, endpoint, "", now)
}

func verifyBoundDPoP(proof, method, endpoint, accessToken string, now time.Time) (SessionProof, error) {
	bad := ErrCredentialInvalid
	if len(proof) > 8192 || strings.ContainsAny(proof, " \t\r\n") {
		return SessionProof{}, bad
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return SessionProof{}, bad
	}
	enc := base64.RawURLEncoding.Strict()
	protected, err := enc.DecodeString(parts[0])
	if err != nil {
		return SessionProof{}, bad
	}
	fields, ok := exactJSONObject(protected, "alg", "typ", "jwk")
	if !ok {
		return SessionProof{}, bad
	}
	if _, ok = exactJSONObject(fields["jwk"], "kty", "crv", "x", "y"); !ok {
		return SessionProof{}, bad
	}
	var typ string
	if json.Unmarshal(fields["typ"], &typ) != nil || typ != "dpop+jwt" {
		return SessionProof{}, bad
	}
	signed, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(signed.Signatures) != 1 {
		return SessionProof{}, bad
	}
	jwk := signed.Signatures[0].Protected.JSONWebKey
	if jwk == nil || !jwk.IsPublic() || !jwk.Valid() {
		return SessionProof{}, bad
	}
	key, ok := jwk.Key.(*ecdsa.PublicKey)
	if !ok || key.Params().Name != "P-256" {
		return SessionProof{}, bad
	}
	payload, err := signed.Verify(key)
	if err != nil {
		return SessionProof{}, bad
	}
	names := []string{"htm", "htu", "jti", "iat"}
	if accessToken != "" {
		names = append(names, "ath")
	}
	claims, ok := exactJSONObject(payload, names...)
	if !ok {
		return SessionProof{}, bad
	}
	if accessToken != "" {
		var ath string
		h := sha256.Sum256([]byte(accessToken))
		if json.Unmarshal(claims["ath"], &ath) != nil || subtle.ConstantTimeCompare([]byte(ath), []byte(enc.EncodeToString(h[:]))) != 1 {
			return SessionProof{}, bad
		}
	}
	var m, u, id string
	var issued int64
	if json.Unmarshal(claims["htm"], &m) != nil || m != method || json.Unmarshal(claims["htu"], &u) != nil || u != endpoint || json.Unmarshal(claims["jti"], &id) != nil || !idemKey.MatchString(id) || json.Unmarshal(claims["iat"], &issued) != nil || issued < now.Unix()-60 || issued > now.Unix()+5 {
		return SessionProof{}, bad
	}
	until := time.Unix(issued, 0).Add(time.Minute)
	if !until.After(now) {
		return SessionProof{}, bad
	}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return SessionProof{}, bad
	}
	return SessionProof{KeyThumbprint: base64.RawURLEncoding.EncodeToString(thumb), ProofID: id, ReplayUntil: until.UTC()}, nil
}

func exactJSONObject(data []byte, names ...string) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	open, err := d.Token()
	if err != nil || open != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, len(names))
	for _, name := range names {
		fields[name] = nil
	}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		v, allowed := fields[name]
		if err != nil || !ok || !allowed || v != nil {
			return nil, false
		}
		if d.Decode(&v) != nil || bytes.Equal(v, []byte("null")) {
			return nil, false
		}
		fields[name] = v
	}
	closeToken, err := d.Token()
	if err != nil || closeToken != json.Delim('}') {
		return nil, false
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, false
	}
	for _, v := range fields {
		if v == nil {
			return nil, false
		}
	}
	return fields, true
}
