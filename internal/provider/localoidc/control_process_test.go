package localoidc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type controlProcess struct {
	bin, cert, key, pin, serverCA string
	taskVerifier                  *taskProcessPeer
	taskOrigins                   bool
}

type taskProcessPeer struct{ cert, key, pin string }

func newTaskVerifier(t *testing.T) *taskProcessPeer {
	t.Helper()
	cert, key := processTLS(t, x509.ExtKeyUsageClientAuth)
	block, _ := pem.Decode(cert)
	if block == nil {
		t.Fatal("invalid test Governance certificate")
	}
	pin := sha256.Sum256(block.Bytes)
	return &taskProcessPeer{
		cert: writeProcessFile(t, "governance-client.pem", cert),
		key:  writeProcessFile(t, "governance-client-key.pem", key), pin: hex.EncodeToString(pin[:]),
	}
}

func newControlProcess(t *testing.T) *controlProcess {
	t.Helper()
	bin := os.Getenv("CONTROL_TEST_BINARY")
	if bin == "" {
		return nil
	}
	cert, key := processTLS(t, x509.ExtKeyUsageClientAuth)
	block, _ := pem.Decode(cert)
	if block == nil {
		t.Fatal("invalid test Control Plane client certificate")
	}
	pin := sha256.Sum256(block.Bytes)
	return &controlProcess{bin: bin, pin: hex.EncodeToString(pin[:]),
		cert: writeProcessFile(t, "control-client.pem", cert), key: writeProcessFile(t, "control-client-key.pem", key)}
}

func (p *controlProcess) start(t *testing.T, identityOrigin string) string {
	t.Helper()
	if p == nil {
		return ""
	}
	addr := reserveProcessAddress(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, p.bin)
	cmd.Env = append(os.Environ(), "CONTROL_MODE=identity-pilot", "CONTROL_LISTEN_PORT="+port,
		"CONTROL_IDENTITY_ORIGIN="+identityOrigin, "CONTROL_IDENTITY_TENANT_ID=fixture-platform",
		"CONTROL_IDENTITY_ENVIRONMENT_REF=local-managed", "CONTROL_IDENTITY_CA_FILE="+p.serverCA,
		"CONTROL_IDENTITY_CLIENT_CERT_FILE="+p.cert, "CONTROL_IDENTITY_CLIENT_KEY_FILE="+p.key)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	origin := "http://" + addr
	waitForProcessHTTP(t, &http.Client{Timeout: time.Second}, origin+"/api/v2/environment")
	return origin
}

func taskProcessClient(t *testing.T, ca, cert, key string) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(ca)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("cannot trust Identity fixture")
	}
	peer, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal("cannot load task peer certificate")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{peer}, MinVersion: tls.VersionTLS13,
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

type taskWirePrincipal struct {
	TaskID      string `json:"task_id"`
	Service     string `json:"service_token"`
	Delegation  string `json:"delegation"`
	Employee    string `json:"employee_id"`
	Tenant      string `json:"tenant_id"`
	Environment string `json:"environment_ref"`
	Audience    string `json:"audience"`
}

func taskPeerPost(
	t *testing.T, client *http.Client, endpoint string, input map[string]string, status int,
) taskWirePrincipal {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal("cannot encode task credential request")
	}
	res, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal("task credential request failed")
	}
	defer res.Body.Close()
	var result struct {
		Code int               `json:"code"`
		Data taskWirePrincipal `json:"data"`
	}
	if res.StatusCode != status || json.NewDecoder(res.Body).Decode(&result) != nil ||
		((status == http.StatusOK) != (result.Code == 0)) {
		t.Fatalf("task credential status=%d, want %d", res.StatusCode, status)
	}
	return result.Data
}

func verifyTaskPeerSeparation(t *testing.T, origin, token string, p *controlProcess, anonymous *http.Client) {
	t.Helper()
	control := taskProcessClient(t, p.serverCA, p.cert, p.key)
	govern := taskProcessClient(t, p.serverCA, p.taskVerifier.cert, p.taskVerifier.key)
	issue := origin + identity.Internal + "/task-bff-credentials"
	verify := origin + identity.Internal + "/task-bff-credential-verifications"
	request := map[string]string{"audience": identity.TaskBFFAudience, "access_token": token}
	issued := taskPeerPost(t, control, issue, request, http.StatusOK)
	if issued.Service == "" || issued.Service == token || issued.Delegation == "" {
		t.Fatal("Identity did not issue a separate, scoped service credential")
	}
	proof := map[string]string{"audience": identity.TaskBFFAudience,
		"service_token": issued.Service, "delegation": issued.Delegation}
	verified := taskPeerPost(t, govern, verify, proof, http.StatusOK)
	if verified.Employee != "fixture-employee" || verified.Tenant != "fixture-platform" ||
		verified.Environment != "local-managed" || verified.Audience != identity.TaskBFFAudience {
		t.Fatal("Governance verifier did not read back the verified employee scope")
	}
	for _, tc := range []struct {
		name string
		peer *http.Client
		path string
		body map[string]string
	}{
		{"Control Plane cannot verify", control, verify, proof},
		{"Governance cannot issue", govern, issue, request},
		{"anonymous cannot issue", anonymous, issue, request},
	} {
		t.Run(tc.name, func(t *testing.T) { taskPeerPost(t, tc.peer, tc.path, tc.body, http.StatusForbidden) })
	}
}

func verifyControlPrincipal(t *testing.T, origin, token string) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		name, credential string
		status           int
	}{
		{"verified employee", token, http.StatusOK},
		{"no credential", "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, origin+"/api/v2/me", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.credential != "" {
				req.Header.Set("Authorization", "Bearer "+tc.credential)
			}
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tc.status {
				t.Fatalf("Control Plane identity status=%d, want %d", res.StatusCode, tc.status)
			}
			if tc.status != http.StatusOK {
				return
			}
			var envelope struct {
				Data struct {
					Employee    string `json:"employee_id"`
					Tenant      string `json:"tenant_id"`
					Environment string `json:"environment_ref"`
				} `json:"data"`
			}
			if json.NewDecoder(res.Body).Decode(&envelope) != nil || envelope.Data.Employee != "fixture-employee" ||
				envelope.Data.Tenant != "fixture-platform" || envelope.Data.Environment != "local-managed" {
				t.Fatal("Control Plane did not return the employee verified by the real Identity process")
			}
		})
	}
}
