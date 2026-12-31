package localoidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

func TestIdentityProcessCallback(t *testing.T) {
	bin, dsn := os.Getenv("IDENTITY_TEST_BINARY"), os.Getenv("IDENTITY_TEST_LOCAL_ROLE_DSN")
	admin := os.Getenv("IDENTITY_TEST_LOCAL_ORIGIN_ADMIN_DSN")
	background := os.Getenv("IDENTITY_TEST_BACKGROUND_TASK_DSN")
	if background != "" && (bin == "" || dsn == "" || admin == "") {
		t.Fatal("background wire requires the Identity binary and migrated disposable login database")
	}
	if bin == "" || dsn == "" {
		t.Skip("set IDENTITY_TEST_BINARY and use a disposable local role database with the approved fixture mapping")
	}
	f := newOIDCFixture(t)
	control := newControlProcess(t)
	if admin != "" {
		if control == nil {
			t.Fatal("local origin process test requires the Control Plane binary")
		}
		control.taskVerifier = newTaskVerifier(t)
		control.taskOrigins = true
	}
	upstream := processUpstream{issuer: f.server.URL, secret: testSecret,
		caFile: writeProcessFile(t, "upstream.pem", f.config().CA)}
	origin, client := startIdentityProcess(t, bin, dsn, reserveProcessAddress(t), upstream, control)
	controlOrigin := control.start(t, origin)
	var session identity.PlatformSession
	for _, tc := range []struct {
		name, subject string
		status        int
	}{
		{"preauthorized employee", "fixture-subject", http.StatusSeeOther},
		{"unmapped subject", "unmapped-subject", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := newFixtureDevice(t)
			query := launchProcessLogin(t, client, origin, device).Query()
			f.response <- fixtureResponse{nonce: query.Get("nonce"), challenge: query.Get("code_challenge"),
				audience: jwt.Audience{testClient}, subject: tc.subject}
			callback := query.Get("redirect_uri") + "?" + (url.Values{
				"state": {query.Get("state")}, "code": {"fixture-code"}, "iss": {f.server.URL},
			}).Encode()
			result := processGET(t, client, callback)
			if result.StatusCode != tc.status {
				t.Fatalf("callback status=%d, want %d", result.StatusCode, tc.status)
			}
			if tc.status == http.StatusSeeOther {
				params := verifyProcessRedirect(t, result.Header.Get("Location"))
				session = verifyProcessExchange(t, client, origin, device, params)
				if controlOrigin != "" {
					verifyControlPrincipal(t, controlOrigin, session.AccessToken)
				}
			}
			retry := processGET(t, client, callback)
			if retry.StatusCode != http.StatusConflict {
				t.Fatalf("consumed callback status=%d, want conflict", retry.StatusCode)
			}
		})
	}
	if admin != "" && !t.Failed() {
		verifyTaskPeerSeparation(t, origin, session.AccessToken, control, client)
		if background != "" {
			runBackgroundTaskWire(t, origin, session.AccessToken, background, control)
			assertBackgroundOrigin(t, admin, session.SessionID)
		}
		verifyInteractiveTaskOrigin(t, admin, origin, session.AccessToken, control)
	}
}

// 将会话凭据放入私有临时文件，只传路径；子进程不继承 Identity 管理 DSN。
func runBackgroundTaskWire(t *testing.T, origin, access, dsn string, peer *controlProcess) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-race", "-count=1", "-v", "./internal/task-coordinator",
		"-run", "^(TestPostgresControlTaskWire|TestPostgresTaskOriginAdmission)$")
	cmd.Dir = "../../../../../governance/dashu-governance"
	for _, key := range []string{
		"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TMPDIR", "TMP", "TEMP",
		"GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE",
	} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "TASK_TEST_CONTROL_WIRE=1", "TASK_WIRE_BACKGROUND=1", "TASK_TEST_POSTGRES_DSN="+dsn,
		"TASK_WIRE_IDENTITY_ORIGIN="+origin, "TASK_WIRE_IDENTITY_CA="+peer.serverCA,
		"TASK_WIRE_ACCESS_FILE="+writeProcessFile(t, "wire-access", []byte(access)),
		"TASK_WIRE_CONTROL_CERT="+peer.cert, "TASK_WIRE_CONTROL_KEY="+peer.key,
		"TASK_WIRE_GOV_CERT="+peer.taskVerifier.cert, "TASK_WIRE_GOV_KEY="+peer.taskVerifier.key)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestPostgresControlTaskWire") ||
		!strings.Contains(string(out), "--- PASS: TestPostgresTaskOriginAdmission") {
		t.Fatalf("background wire: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func assertBackgroundOrigin(t *testing.T, dsn, sessionID string) {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("invalid isolated Identity fixture DSN")
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	const query = `SELECT count(*),COALESCE(bool_and(tenant_id='fixture-platform' AND environment_ref='local-managed'
		AND employee_id='fixture-employee' AND method='local-test' AND connection_id='test-connection'
		AND withdrawn_at IS NULL),false) FROM identity_auth.runtime_task_login_origin WHERE session_id=$1`
	var n int
	var match bool
	if err := db.QueryRowContext(ctx, query, sessionID).Scan(&n, &match); err != nil || n != 1 || !match {
		t.Fatalf("background provenance: count=%d match=%t err=%v", n, match, err)
	}
}

const processReturnURI = "http://127.0.0.1:49152/identity/callback"

func launchProcessLogin(t *testing.T, client *http.Client, origin string, device fixtureDevice) *url.URL {
	t.Helper()
	payload, err := json.Marshal(identity.CreateInput{ConnectionID: "test-connection",
		CodeChallenge: oauth2.S256ChallengeFromVerifier(device.verifier), DeviceThumbprint: device.thumbprint,
		ClientState: "fixture-state", RedirectURI: processReturnURI})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, origin+identity.Public+"/login-transactions", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", identity.NewLoginSecret())
	created, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer created.Body.Close()
	if created.StatusCode != http.StatusCreated {
		t.Fatalf("create status=%d, want created", created.StatusCode)
	}
	auth := processGET(t, client, created.Header.Get("Location"))
	redirect, err := url.Parse(auth.Header.Get("Location"))
	if err != nil || auth.StatusCode != http.StatusFound || redirect.Query().Get("state") == "" {
		t.Fatalf("expected upstream authorization redirect; status=%d", auth.StatusCode)
	}
	return redirect
}

func processGET(t *testing.T, client *http.Client, endpoint string) *http.Response {
	t.Helper()
	res, err := client.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res
}

func verifyProcessRedirect(t *testing.T, location string) url.Values {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal("invalid desktop return URI")
	}
	q := u.Query()
	u.RawQuery = ""
	if u.String() != processReturnURI || len(q) != 3 || q.Get("client_state") != "fixture-state" ||
		q.Get("login_transaction_id") == "" || identity.ValidateChallenge(q.Get("exchange_code")) != nil {
		t.Fatal("desktop return URI did not contain only the registered exchange parameters")
	}
	return q
}

type fixtureDevice struct {
	signer               jose.Signer
	thumbprint, verifier string
}

func newFixtureDevice(t *testing.T) fixtureDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := jose.JSONWebKey{Key: &key.PublicKey}
	thumb, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	options := (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", public)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	return fixtureDevice{signer: signer, thumbprint: base64.RawURLEncoding.EncodeToString(thumb),
		verifier: identity.NewLoginSecret()}
}

func verifyProcessExchange(
	t *testing.T, client *http.Client, origin string, device fixtureDevice, q url.Values,
) identity.PlatformSession {
	t.Helper()
	endpoint := origin + identity.Public + "/session-exchanges"
	proof, err := jwt.Signed(device.signer).Claims(map[string]any{
		"htm": http.MethodPost, "htu": endpoint, "iat": time.Now().Unix(), "jti": identity.NewLoginSecret(),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]string{"login_transaction_id": q.Get("login_transaction_id"),
		"exchange_code": q.Get("exchange_code"), "code_verifier": device.verifier})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", proof)
	req.Header.Set("Idempotency-Key", identity.NewLoginSecret())
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var result struct {
		Data identity.PlatformSession `json:"data"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&result) != nil ||
		result.Data.SessionID == "" || result.Data.AccessToken == "" || result.Data.RefreshToken == "" {
		t.Fatalf("Identity did not issue a platform session; status=%d", res.StatusCode)
	}
	return result.Data
}

type processUpstream struct {
	issuer, caFile, secret, secretFile string
}

func startIdentityProcess(
	t *testing.T, bin, dsn, addr string, upstream processUpstream, control *controlProcess,
) (string, *http.Client) {
	t.Helper()
	origin := "https://" + addr
	cert, key := processTLS(t, x509.ExtKeyUsageServerAuth)
	ctx, cancel := context.WithCancel(context.Background())
	flags := []string{"-listen", addr, "-enable-local-oidc-login", "-enable-session-exchange"}
	if control != nil {
		control.serverCA = writeProcessFile(t, "identity-ca.pem", cert)
		flags = append(flags, "-enable-platform-verification")
		if control.taskVerifier != nil {
			flags = append(flags, "-enable-task-bff-credentials")
			if control.taskOrigins {
				flags = append(flags, "-enable-task-login-origins")
			}
		}
	}
	cmd := exec.CommandContext(ctx, bin, flags...)
	cmd.Env = append(os.Environ(), "IDENTITY_ENVIRONMENT_REF=local-managed", "IDENTITY_TENANT_ID=fixture-platform",
		"IDENTITY_PUBLIC_ORIGIN="+origin, "IDENTITY_LOCAL_OIDC_ISSUER="+upstream.issuer,
		"IDENTITY_LOCAL_OIDC_CA_FILE="+upstream.caFile,
		"IDENTITY_LOCAL_OIDC_CONNECTION_ID=test-connection", "IDENTITY_LOCAL_OIDC_TENANT_ID=fixture-tenant",
		"IDENTITY_LOCAL_OIDC_CLIENT_ID="+testClient, "IDENTITY_LOCAL_OIDC_CLIENT_SECRET="+upstream.secret,
		"IDENTITY_LOCAL_OIDC_CLIENT_SECRET_FILE="+upstream.secretFile,
		"IDENTITY_LOCAL_OIDC_POSTGRES_DSN="+dsn,
		"IDENTITY_TLS_CERT_FILE="+writeProcessFile(t, "server.pem", cert),
		"IDENTITY_TLS_KEY_FILE="+writeProcessFile(t, "server-key.pem", key),
		"IDENTITY_LOGIN_BROWSER_KEY_FILE="+writeProcessFile(t, "browser.key", newProcessKey(t)),
		"IDENTITY_SESSION_RECOVERY_KEY_FILE="+writeProcessFile(t, "recovery.key", newProcessKey(t)))
	if control != nil {
		cmd.Env = append(cmd.Env, "IDENTITY_CONTROL_CLIENT_CA_FILE="+control.cert,
			"IDENTITY_CONTROL_CLIENT_CERT_SHA256="+control.pin)
		if peer := control.taskVerifier; peer != nil {
			cmd.Env = append(cmd.Env, "IDENTITY_GOVERNANCE_CLIENT_CA_FILE="+peer.cert,
				"IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256="+peer.pin,
				"IDENTITY_TASK_BFF_KEY_FILE="+writeProcessFile(t, "task-bff.key", newProcessKey(t)))
		}
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("cannot load process trust root")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	waitForProcessHTTP(t, client, origin+"/healthz")
	return origin, client
}

func waitForProcessHTTP(t *testing.T, client *http.Client, endpoint string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-deadline:
			t.Fatalf("process did not start its local listener: %s", endpoint)
		case <-tick.C:
			res, err := client.Get(endpoint)
			if err == nil {
				res.Body.Close()
				return // The callback test, not this readiness wait, establishes the business outcome.
			}
		}
	}
}

func reserveProcessAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func processTLS(t *testing.T, usage x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(5 * time.Minute), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}

func newProcessKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func writeProcessFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
