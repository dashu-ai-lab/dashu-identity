package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type inputIdentityFunc func(context.Context, string, string) (WorkflowInputFact, error)

func (f inputIdentityFunc) VerifyWorkflowInput(ctx context.Context, token, proof string) (WorkflowInputFact, error) {
	return f(ctx, token, proof)
}

func TestWorkflowInputIdentityHTTP(t *testing.T) {
	cert, pool := workerReadTestCert(t)
	pin := sha256.Sum256(cert.Certificate[0])
	proof := strings.Repeat("a", 64)
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	body := `{"input_bearer":"` + token + `","certificate_thumbprint":"` + proof + `"}`
	f := inputIdentityFunc(func(_ context.Context, got, p string) (WorkflowInputFact, error) {
		if got != token || p != proof {
			return WorkflowInputFact{}, ErrWorkflowNodeDenied
		}
		return WorkflowInputFact{Tenant: "tenant", Environment: "test", Holder: "engine", Proof: p,
			Audience: WorkflowInputAudience, Expires: time.Now().Add(time.Minute)}, nil
	})
	h, err := NewWorkflowInputVerification(hex.EncodeToString(pin[:]), f)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	s.StartTLS()
	defer s.Close()
	client := coordinationTLSClient(s, cert)
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		name, body string
		client     *http.Client
		status     int
	}{
		{"valid", body, client, 200},
		{"no peer", body, s.Client(), 403},
		{"wrong proof", strings.Replace(body, proof, strings.Repeat("b", 64), 1), client, 403},
		{"wrong audience", `{"audience":"worker",` + body[1:], client, 400},
		{"duplicate", `{"input_bearer":"` + token + `",` + body[1:], client, 400},
		{"trailing", body + `{}`, client, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := s.URL + WorkflowInputVerificationPath
			res, err := tc.client.Post(url, "application/json", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tc.status || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected response: %d", res.StatusCode)
			}
		})
	}
}
