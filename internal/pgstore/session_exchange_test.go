package pgstore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/directorycheckpoint"
	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/wecom"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func readyExchange(t *testing.T, ctx context.Context, store *Login, proof identity.SessionProof) identity.SessionExchangeInput {
	t.Helper()
	req := httptest.NewRequest("POST", "/", nil).WithContext(ctx)
	tx, err := store.Create(req, identity.CreateInput{ConnectionID: store.Connection, CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", RedirectURI: "http://127.0.0.1:49152/identity/callback", ClientState: "test_state", DeviceThumbprint: proof.KeyThumbprint}, identity.NewLoginSecret())
	if err != nil {
		t.Fatal(err)
	}
	launch, _ := url.Parse(tx.AuthorizationURL)
	address, err := store.Authorization(req, tx.ID, launch.Query().Get("launch_ticket"))
	if err != nil {
		t.Fatal(err)
	}
	providerURL, _ := url.Parse(address)
	claim, err := store.Claim(ctx, store.Connection, providerURL.Query().Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	subject := identity.SubjectKey{
		Provider: store.providerName(), ProviderTenantID: store.Corp, ProviderAppID: store.App,
		ProviderSubjectID: "user1",
	}
	completed, err := store.Complete(ctx, claim, subject, "employee")
	if err != nil {
		t.Fatal(err)
	}
	return identity.SessionExchangeInput{TransactionID: tx.ID, ExchangeCode: completed.ExchangeCode, CodeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", IdempotencyKey: identity.NewLoginSecret(), Proof: proof}
}

func verifySignedExchange(t *testing.T, ctx context.Context, login *Login, store *SessionExchange) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := jose.JSONWebKey{Key: &key.PublicKey}
	thumb, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	in := readyExchange(t, ctx, login, identity.SessionProof{KeyThumbprint: base64.RawURLEncoding.EncodeToString(thumb)})
	op, err := identity.NewSessionExchangeHandler(store, identity.DPoPVerifier{}, login.Origin)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identity.SessionOperations(store, login.Origin)
	if err != nil {
		t.Fatal(err)
	}
	ops[identity.SessionExchangeOperation] = op
	renewOp, err := identity.NewSessionRenewalHandler(store, identity.DPoPVerifier{}, login.Origin)
	if err != nil {
		t.Fatal(err)
	}
	ops[identity.SessionRenewalOperation] = renewOp
	handler := identity.NewHandler(identity.Options{Operations: ops})
	path := identity.Public + "/session-exchanges"
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", pub))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{"htm": "POST", "htu": login.Origin + path, "jti": identity.NewLoginSecret(), "iat": time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	header, err := proof.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"login_transaction_id": in.TransactionID, "exchange_code": in.ExchangeCode, "code_verifier": in.CodeVerifier})
	if err != nil {
		t.Fatal(err)
	}
	var session struct {
		Data identity.PlatformSession `json:"data"`
	}
	for _, status := range []int{200, 401} {
		req := httptest.NewRequest("POST", path, strings.NewReader(string(body))).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", in.IdempotencyKey)
		req.Header.Set("DPoP", header)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("signed exchange status %d, expected %d", w.Code, status)
		}
		if status == 200 && json.Unmarshal(w.Body.Bytes(), &session) != nil {
			t.Fatal("invalid session response")
		}
	}
	path = identity.Public + "/sessions/" + session.Data.SessionID
	logoutKey := identity.NewLoginSecret()
	request := func(method, path, token, key, proof string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil).WithContext(ctx)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("session %s: got %d, want %d: %s", method, w.Code, want, w.Body.String())
		}
		return w
	}
	logoutProof := func(token string) string {
		t.Helper()
		claims, err := json.Marshal(map[string]any{"htm": "DELETE", "htu": login.Origin + path, "jti": identity.NewLoginSecret(), "iat": time.Now().Unix(), "ath": base64.RawURLEncoding.EncodeToString(digest(token))})
		if err != nil {
			t.Fatal(err)
		}
		jws, err := signer.Sign(claims)
		if err != nil {
			t.Fatal(err)
		}
		p, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	token := session.Data.AccessToken
	issueTask, verifyTask := taskBFFFixture(t, store, token)
	originalPair := issueTask(token, 200)
	verifyTask(originalPair, 200)
	verifyOnline, verifyControl, _ := onlineVerificationFixture(t, store, nil)
	verifyControl(token, 200)
	verifyControl(session.Data.RefreshToken, 401)
	verifyOnline(token, identity.PlatformAudience, true, 200)
	verifyOnline(token, identity.PlatformAudience, false, 403)
	verifyOnline(session.Data.RefreshToken, identity.PlatformAudience, true, 401)
	verifyOnline(token, "gateway", true, 403)
	if w := request("GET", path, "", "", "", 401); w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("missing Bearer challenge")
	}
	request("GET", path, session.Data.RefreshToken, "", "", 401)
	request("GET", identity.Public+"/sessions/another_session", token, "", "", 404)
	request("GET", path, token, "", "", 200)
	renewPath := path + "/renewals"
	renewKey := identity.NewLoginSecret()
	freshRenewProof := func() string {
		t.Helper()
		claims, _ := json.Marshal(map[string]any{"htm": "POST", "htu": login.Origin + renewPath, "jti": identity.NewLoginSecret(), "iat": time.Now().Unix()})
		jws, err := signer.Sign(claims)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	renewRequest := func(proof string, want int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"refresh_token": session.Data.RefreshToken})
		req := httptest.NewRequest("POST", renewPath, strings.NewReader(string(b))).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", renewKey)
		req.Header.Set("DPoP", proof)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("renewal HTTP %d want %d: %s", w.Code, want, w.Body.String())
		}
		return w
	}
	renewProof := freshRenewProof()
	renewed := renewRequest(renewProof, 200)
	renewRequest(renewProof, 401)
	if recovered := renewRequest(freshRenewProof(), 200); recovered.Body.String() != renewed.Body.String() {
		t.Fatal("renewal retry differs")
	}
	var next struct {
		Data identity.PlatformSession `json:"data"`
	}
	if json.Unmarshal(renewed.Body.Bytes(), &next) != nil || next.Data.SessionID != session.Data.SessionID || !next.Data.SessionExpiresAt.Equal(session.Data.SessionExpiresAt) || next.Data.RefreshToken == session.Data.RefreshToken || next.Data.AccessToken == token {
		t.Fatal("wrong renewed session")
	}
	verifyOnline(token, identity.PlatformAudience, true, 401)
	verifyControl(token, 401)
	verifyTask(originalPair, 403)
	issueTask(token, 401)
	token = next.Data.AccessToken
	nextPair := issueTask(token, 200)
	verifyTask(nextPair, 200)
	mix := map[string]string{"audience": identity.TaskBFFAudience, "service_token": originalPair["service_token"], "delegation": nextPair["delegation"]}
	verifyTask(mix, 401)
	verifyOnline(token, identity.PlatformAudience, true, 200)
	verifyControl(token, 200)
	request("GET", path, token, "", "", 200)
	request("DELETE", path, token, logoutKey, logoutProof(next.Data.RefreshToken), 401)
	p := logoutProof(token)
	first := request("DELETE", path, token, logoutKey, p, 200)
	verifyTask(nextPair, 403)
	issueTask(token, 403)
	request("GET", path, token, "", "", 403)
	verifyOnline(token, identity.PlatformAudience, true, 403)
	verifyControl(token, 403)
	request("DELETE", path, token, logoutKey, p, 401)
	request("DELETE", path, token, identity.NewLoginSecret(), logoutProof(token), 403)
	second := request("DELETE", path, token, logoutKey, logoutProof(token), 200)
	if first.Body.String() != second.Body.String() {
		t.Fatal("logout replay changed original receipt")
	}
}

func taskBFFFixture(t *testing.T, store *SessionExchange, accessToken string) (func(string, int) map[string]string, func(map[string]string, int)) {
	t.Helper()
	pool := x509.NewCertPool()
	controlDER, controlKey, controlPin := testPeerCertificate(t, 11, pool)
	govDER, govKey, govPin := testPeerCertificate(t, 12, pool)
	issuePeer, err := identity.PinnedServicePeer(controlPin, identity.TaskBFFIssue)
	if err != nil {
		t.Fatal(err)
	}
	controlPeer, err := identity.PinnedServicePeer(controlPin, identity.PlatformVerificationOperation)
	if err != nil {
		t.Fatal(err)
	}
	verifyPeer, err := identity.PinnedServicePeer(govPin, identity.TaskBFFVerify)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	service, err := identity.NewTaskBFF(store, key[:])
	if err != nil {
		t.Fatal(err)
	}
	h := identity.NewHandler(identity.Options{
		Internal: func(r *http.Request, operation string) bool {
			return issuePeer(r, operation) || verifyPeer(r, operation) || controlPeer(r, operation)
		},
		Operations: map[string]http.Handler{identity.TaskBFFIssue: service.Handler(true), identity.TaskBFFVerify: service.Handler(false), identity.PlatformVerificationOperation: identity.PlatformVerificationHandler(store)},
	})
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client := func(der []byte, key *ecdsa.PrivateKey) *http.Client {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 5 * time.Second}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	control, gov := client(controlDER, controlKey), client(govDER, govKey)
	const issuePath = "/task-bff-credentials"
	const verifyPath = "/task-bff-credential-verifications"
	post := func(c *http.Client, path string, in map[string]string, expected int) map[string]string {
		t.Helper()
		body, _ := json.Marshal(in)
		res, err := c.Post(srv.URL+identity.Internal+path, "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != expected || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status %d want %d", path, res.StatusCode, expected)
		}
		if expected != 200 {
			return nil
		}
		var out struct {
			Data map[string]string `json:"data"`
		}
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out.Data["audience"] != identity.TaskBFFAudience {
			t.Fatal("invalid successful task BFF response", err)
		}
		return out.Data
	}
	post(control, verifyPath, nil, 403)
	post(gov, issuePath, nil, 403)
	if os.Getenv("IDENTITY_TEST_TASK_WIRE") == "1" {
		write := func(name, kind string, payload []byte) string {
			t.Helper()
			path := filepath.Join(t.TempDir(), name)
			if kind != "" {
				payload = pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: payload})
			}
			if err := os.WriteFile(path, payload, 0600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		encodeKey := func(key *ecdsa.PrivateKey) []byte {
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			return der
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "test", "-race", "-count=1", "-v", "-run", "^TestPostgresControlTaskWire$", "./internal/task-coordinator")
		cmd.Dir = "../../../../governance/dashu-governance"
		cmd.Env = append(os.Environ(),
			"TASK_TEST_CONTROL_WIRE=1",
			"TASK_TEST_POSTGRES_DSN="+os.Getenv("IDENTITY_TEST_POSTGRES_DSN"),
			"TASK_WIRE_IDENTITY_ORIGIN="+srv.URL,
			"TASK_WIRE_IDENTITY_CA="+write("ca.pem", "CERTIFICATE", srv.Certificate().Raw),
			"TASK_WIRE_ACCESS_FILE="+write("access", "", []byte(accessToken)),
			"TASK_WIRE_CONTROL_CERT="+write("control.pem", "CERTIFICATE", controlDER),
			"TASK_WIRE_CONTROL_KEY="+write("control-key.pem", "EC PRIVATE KEY", encodeKey(controlKey)),
			"TASK_WIRE_GOV_CERT="+write("governance.pem", "CERTIFICATE", govDER),
			"TASK_WIRE_GOV_KEY="+write("governance-key.pem", "EC PRIVATE KEY", encodeKey(govKey)),
		)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestPostgresControlTaskWire") {
			t.Fatalf("three-process task wire: %v\n%s", err, out)
		}
		t.Logf("%s", out)
	}
	return func(token string, want int) map[string]string {
			out := post(control, issuePath, map[string]string{"audience": identity.TaskBFFAudience, "access_token": token}, want)
			if want != 200 {
				return nil
			}
			if out["service_token"] == "" || out["delegation"] == "" || out["service_token"] == token {
				t.Fatal("credential not independently issued")
			}
			return map[string]string{"audience": identity.TaskBFFAudience, "service_token": out["service_token"], "delegation": out["delegation"]}
		}, func(pair map[string]string, want int) {
			out := post(gov, verifyPath, pair, want)
			if want == 200 && (out["device_thumbprint"] == "" || out["employee_id"] == "") {
				t.Fatal("missing employee or device binding")
			}
		}
}

func testPeerCertificate(t *testing.T, serial int64, pool *x509.CertPool) ([]byte, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(leaf)
	pin := crypto.SHA256.New()
	pin.Write(der)
	return der, key, hex.EncodeToString(pin.Sum(nil))
}

type directoryReplayFixture struct {
	item      identity.BindingReplayItem
	confirmed bool
}

func (s *directoryReplayFixture) NextBindingReplay(context.Context) (identity.BindingReplayItem, bool, error) {
	return s.item, !s.confirmed, nil
}

func (s *directoryReplayFixture) ConfirmBindingReplay(_ context.Context, ref string) error {
	if s.confirmed || s.item.AckRef != ref {
		return identity.ErrState
	}
	s.confirmed = true
	return nil
}

type lostDirectoryReceipt struct{ sink identity.BindingSyncBackend }

func (s lostDirectoryReceipt) SyncBinding(ctx context.Context, in identity.BindingSnapshot) (identity.BindingReceipt, error) {
	if _, err := s.sink.SyncBinding(ctx, in); err != nil {
		return identity.BindingReceipt{}, err
	}
	return identity.BindingReceipt{}, &identity.BindingSyncUnconfirmed{}
}

func onlineVerificationFixture(t *testing.T, store *SessionExchange, directory *BindingSync) (func(string, string, bool, int), func(string, int), func(identity.BindingSnapshot, string)) {
	t.Helper()
	pool := x509.NewCertPool()
	der, key, pin := testPeerCertificate(t, 1, pool)
	peer, err := identity.ServicePeer(pin)
	if err != nil {
		t.Fatal(err)
	}
	opts := identity.Options{Internal: peer, Operations: map[string]http.Handler{identity.PlatformVerificationOperation: identity.PlatformVerificationHandler(store)}}
	var dirDER []byte
	var dirKey *ecdsa.PrivateKey
	if directory != nil {
		var dirPin string
		dirDER, dirKey, dirPin = testPeerCertificate(t, 2, pool)
		dirPeer, err := identity.PinnedServicePeer(dirPin, identity.BindingSyncOperation)
		if err != nil {
			t.Fatal(err)
		}
		opts.Internal = func(r *http.Request, op string) bool { return peer(r, op) || dirPeer(r, op) }
		opts.Operations[identity.BindingSyncOperation] = identity.BindingSyncHandler(directory, directory.Connection)
	}
	srv := httptest.NewUnstartedServer(identity.NewHandler(opts))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	clientFor := func(cert []byte, key *ecdsa.PrivateKey) *http.Client {
		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}}}}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	trusted := clientFor(der, key)
	anonymous := srv.Client()
	control := startControlPilot(t, srv, der, key)
	var syncSnapshot func(identity.BindingSnapshot, string)
	if directory != nil {
		dirClient := clientFor(dirDER, dirKey)
		sender, err := identity.NewBindingSyncClient(srv.URL, directory.Connection, roots, tls.Certificate{Certificate: [][]byte{dirDER}, PrivateKey: dirKey})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sender.CloseIdleConnections)
		syncSnapshot = func(in identity.BindingSnapshot, oldAccessToken string) {
			t.Helper()
			ver, err := dirClient.Post(srv.URL+identity.Internal+"/platform-session-verifications", "application/json", strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			ver.Body.Close()
			if ver.StatusCode != 403 {
				t.Fatalf("verification using directory certificate: got %d want 403", ver.StatusCode)
			}
			path := srv.URL + identity.Internal + "/connections/" + directory.Connection + "/employee-bindings/" + in.SubjectID
			body, err := json.Marshal(map[string]any{"employee_id": in.EmployeeID, "source_revision": in.Revision, "active": in.Active, "verified_until": in.VerifiedUntil})
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodPut, path, strings.NewReader(string(body)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := trusted.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 403 {
				t.Fatalf("directory sync using control certificate: got %d want 403", res.StatusCode)
			}
			feed := &directoryReplayFixture{item: identity.BindingReplayItem{AckRef: "checkpoint", Snapshot: in}}
			var unknown *identity.BindingSyncUnconfirmed
			n, err := identity.ReplayBindingBatch(t.Context(), feed, lostDirectoryReceipt{sink: sender}, 1)
			if n != 0 || feed.confirmed || !errors.As(err, &unknown) {
				t.Fatalf("lost acknowledgement advanced directory checkpoint: n=%d err=%v", n, err)
			}
			// The first mTLS write committed even though the replay coordinator
			// intentionally did not receive its receipt.
			control(oldAccessToken, 403)
			replayCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			var observed directorycheckpoint.ReplayCycle
			err = directorycheckpoint.Run(replayCtx, feed, sender, directorycheckpoint.RunnerOptions{
				BatchSize: 1, IdleInterval: time.Second, InitialBackoff: time.Second, MaxBackoff: time.Second,
				Observe: func(c directorycheckpoint.ReplayCycle) { observed = c; cancel() },
			})
			if observed.Confirmed != 1 || observed.Outcome != directorycheckpoint.ReplayDraining || !feed.confirmed || !errors.Is(err, context.Canceled) {
				t.Fatalf("scheduled replay did not confirm checkpoint: cycle=%#v confirmed=%t err=%v", observed, feed.confirmed, err)
			}
		}
	}
	return func(token, audience string, authenticated bool, want int) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"access_token": token, "audience": audience})
		client := anonymous
		if authenticated {
			client = trusted
		}
		res, err := client.Post(srv.URL+identity.Internal+"/platform-session-verifications", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("online verification status %d want %d", res.StatusCode, want)
		}
		if want == 200 {
			var v struct {
				Data identity.PlatformPrincipal `json:"data"`
			}
			if json.NewDecoder(res.Body).Decode(&v) != nil || v.Data.EmployeeID != "employee" || v.Data.TenantID != "tenant" || v.Data.EnvironmentRef != "test" || v.Data.Audience != identity.PlatformAudience {
				t.Fatal("wrong verified principal")
			}
		}
	}, control, syncSnapshot
}

// Optional cross-module test: the actual control-plane executable uses its
// bootstrap pilot configuration and the identity HTTP server backed by PG.
func startControlPilot(t *testing.T, srv *httptest.Server, der []byte, key *ecdsa.PrivateKey) func(string, int) {
	t.Helper()
	binary := os.Getenv("IDENTITY_TEST_CONTROL_BINARY")
	if binary == "" {
		t.Log("cross-process check not requested")
		return func(string, int) {}
	}
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca := write("ca.pem", "CERTIFICATE", srv.Certificate().Raw)
	cert := write("client.pem", "CERTIFICATE", der)
	private := write("client-key.pem", "PRIVATE KEY", pk)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = []string{"CONTROL_MODE=identity-pilot", "CONTROL_LISTEN_PORT=" + port, "CONTROL_IDENTITY_ORIGIN=" + srv.URL, "CONTROL_IDENTITY_TENANT_ID=tenant", "CONTROL_IDENTITY_ENVIRONMENT_REF=test", "CONTROL_IDENTITY_CA_FILE=" + ca, "CONTROL_IDENTITY_CLIENT_CERT_FILE=" + cert, "CONTROL_IDENTITY_CLIENT_KEY_FILE=" + private}
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	client := &http.Client{Timeout: 2 * time.Second}
	base := "http://127.0.0.1:" + port
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	ready := false
	for !ready {
		select {
		case <-deadline.C:
			t.Fatal("control pilot failed to listen")
		case <-tick.C:
			res, err := client.Get(base + "/api/v2/environment")
			if err == nil {
				ready = res.StatusCode == 200
				res.Body.Close()
			}
		}
	}
	t.Log("cross-process control pilot online")
	return func(token string, want int) {
		t.Helper()
		req, _ := http.NewRequest("GET", base+"/api/v2/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("real control /me: %d want %d", res.StatusCode, want)
		}
		if want == 200 {
			var out struct {
				Data struct {
					Employee string `json:"employee_id"`
					Tenant   string `json:"tenant_id"`
				} `json:"data"`
			}
			if json.NewDecoder(res.Body).Decode(&out) != nil || out.Data.Employee != "employee" || out.Data.Tenant != "tenant" {
				t.Fatal("real control /me principal mismatch")
			}
		}
	}
}

func TestPostgresSessionExchange(t *testing.T) {
	ctx, db, cfg := openTestPostgres(t, pilotSchemaMigrations...)
	var pilotOnly bool
	if err := db.QueryRowContext(ctx, `SELECT count(*) = 5 AND to_regclass('identity_auth.runtime_delegation') IS NULL
FROM pg_catalog.pg_tables WHERE schemaname = 'identity_auth'`).Scan(&pilotOnly); err != nil || !pilotOnly {
		t.Fatalf("expected only five pilot tables: %v (query error: %v)", pilotOnly, err)
	}
	p, err := wecom.New(wecom.Config{ConnectionID: "corp", CorpID: "corp1", AgentID: 123, PublicOrigin: "https://identity.example.invalid", AppSecret: "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	login := &Login{DB: db, Environment: "test", Tenant: "tenant", Connection: "corp", Corp: "corp1", App: "123", Origin: "https://identity.example.invalid", Provider: p}
	if err := login.ConfigureBrowserKey(digest("login-test-browser-key")); err != nil {
		t.Fatal(err)
	}
	execute := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	execute(`INSERT INTO identity_employee_binding VALUES ('test','wecom','corp1','123','user1','tenant','employee',true,clock_timestamp()+interval '10 minutes','corp')`)
	role := "identity_rt_" + identity.NewLoginSecret()
	quoted := pgx.Identifier{role}.Sanitize()
	execute("CREATE ROLE " + quoted + " NOLOGIN")
	t.Cleanup(func() {
		if _, err := db.ExecContext(context.Background(), "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
			t.Error(err)
		}
	})
	grants, err := os.ReadFile("../../schema/grant_runtime.sql")
	if err != nil {
		t.Fatal(err)
	}
	execute(strings.ReplaceAll(string(grants), `:"runtime_role"`, quoted))
	cfg.RuntimeParams["role"] = role
	login.DB = stdlib.OpenDB(*cfg)
	defer login.DB.Close()
	for _, query := range []string{
		`UPDATE identity_employee_binding SET active=false`,
		`CREATE TABLE identity_auth.scope_probe (id integer)`,
	} {
		var pgErr *pgconn.PgError
		if _, err := login.DB.ExecContext(ctx, query); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("runtime role unexpectedly allowed %q: %v", query, err)
		}
	}
	var k [32]byte
	if _, err = rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	store, err := NewSessionExchange(login, k[:])
	if err != nil {
		t.Fatal(err)
	}
	replicaDB := stdlib.OpenDB(*cfg)
	defer replicaDB.Close()
	replicaLogin := *login
	replicaLogin.DB = replicaDB
	replica, err := NewSessionExchange(&replicaLogin, k[:])
	if err != nil {
		t.Fatal(err)
	}
	// Proof objects here are test fixtures at the trusted verifier boundary.
	device := identity.NewLoginSecret()
	fresh := func() identity.SessionProof {
		return identity.SessionProof{KeyThumbprint: device, ProofID: identity.NewLoginSecret(), ReplayUntil: time.Now().Add(time.Minute)}
	}
	input := readyExchange(t, ctx, login, fresh())
	assertErr := func(on *SessionExchange, i identity.SessionExchangeInput, want error) {
		t.Helper()
		out, err := on.Exchange(ctx, i)
		if !errors.Is(err, want) || out.SessionID != "" || out.AccessToken != "" || out.RefreshToken != "" {
			t.Fatalf("expected %v without credentials, got %v", want, err)
		}
	}
	wrong := input
	wrong.CodeVerifier = identity.NewLoginSecret()
	assertErr(store, wrong, identity.ErrCredentialInvalid)
	wrong = input
	wrong.Proof.KeyThumbprint = identity.NewLoginSecret()
	assertErr(store, wrong, identity.ErrCredentialInvalid)
	unbound := readyExchange(t, ctx, login, identity.SessionProof{})
	unbound.Proof = fresh()
	assertErr(store, unbound, identity.ErrCredentialInvalid)
	wrong = input
	wrong.Proof.ReplayUntil = time.Now().Add(-time.Second)
	assertErr(store, wrong, identity.ErrCredentialInvalid)

	type result struct {
		out identity.PlatformSession
		err error
	}
	results := make(chan result, 8)
	inputs := make([]identity.SessionExchangeInput, cap(results))
	for i := range inputs {
		req := input
		req.Proof = fresh()
		inputs[i] = req
	}
	for i, req := range inputs {
		worker := store
		if i%2 == 0 {
			worker = replica
		}
		go func(s *SessionExchange, i identity.SessionExchangeInput) {
			out, err := s.Exchange(ctx, i)
			results <- result{out, err}
		}(worker, req)
	}
	var original identity.PlatformSession
	for i := range inputs {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if i == 0 {
			original = r.out
		}
		if r.out.SessionID != original.SessionID || r.out.AccessToken != original.AccessToken || r.out.RefreshToken != original.RefreshToken || !r.out.SessionExpiresAt.Equal(original.SessionExpiresAt) {
			t.Fatal("concurrent requests did not recover the exact same credentials")
		}
	}
	var count int
	var matches, encrypted bool
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM identity_platform_session WHERE login_transaction_id=$1`, input.TransactionID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("session count %d: %v", count, err)
	}
	var badFK *pgconn.PgError
	if _, err := db.ExecContext(ctx, `UPDATE identity_platform_session SET tenant_id='different_tenant' WHERE id=$1`, original.SessionID); !errors.As(err, &badFK) || badFK.Code != "23503" {
		t.Fatalf("cross-tenant session relationship accepted: %v", err)
	}
	execute(`UPDATE identity_login_transaction SET expires_at=clock_timestamp()-interval '25 hours' WHERE consumed_at IS NULL`)
	if err := login.PurgeAbandonedLogins(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity_login_transaction WHERE id IN ($1,$2)`, input.TransactionID, unbound.TransactionID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("cleanup did not preserve issued login and remove abandoned login: %d, %v", count, err)
	}
	err = db.QueryRowContext(ctx, `SELECT access_digest=$2 AND refresh_digest=$3, recovery_ciphertext IS NOT NULL AND position($4::bytea IN recovery_ciphertext)=0 FROM identity_platform_session WHERE id=$1`, original.SessionID, digest(original.AccessToken), digest(original.RefreshToken), []byte(original.AccessToken)).Scan(&matches, &encrypted)
	if err != nil || !matches || !encrypted {
		t.Fatalf("credential storage mismatch: %v", err)
	}
	assertErr(replica, inputs[0], identity.ErrCredentialInvalid)
	wrong = input
	wrong.Proof = fresh()
	wrong.Proof.KeyThumbprint = identity.NewLoginSecret()
	assertErr(replica, wrong, identity.ErrCredentialInvalid)
	wrong = input
	wrong.Proof = fresh()
	wrong.IdempotencyKey = identity.NewLoginSecret()
	assertErr(replica, wrong, identity.ErrState)

	other := readyExchange(t, ctx, login, fresh())
	ownKey := other.IdempotencyKey
	other.IdempotencyKey = input.IdempotencyKey
	assertErr(replica, other, identity.ErrRequestMismatch)
	other.IdempotencyKey = ownKey
	// Failure after inserting both the proof ID and session must roll back both.
	execute(`ALTER TABLE identity_login_transaction ADD CONSTRAINT test_force_rollback CHECK (consumed_at IS NULL) NOT VALID`)
	if out, err := replica.Exchange(ctx, other); err == nil || out.SessionID != "" {
		t.Fatal("forced failure returned a session")
	}
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM identity_platform_session WHERE login_transaction_id=$1`, other.TransactionID).Scan(&count)
	if err != nil || count != 0 {
		t.Fatalf("forced failure persisted a session: %v", err)
	}
	var consumed sql.NullTime
	err = db.QueryRowContext(ctx, `SELECT consumed_at FROM identity_login_transaction WHERE id=$1`, other.TransactionID).Scan(&consumed)
	if err != nil || consumed.Valid {
		t.Fatalf("forced failure consumed the code: %v", err)
	}
	execute(`ALTER TABLE identity_login_transaction DROP CONSTRAINT test_force_rollback`)
	second, err := store.Exchange(ctx, other)
	if err != nil || second.SessionID == original.SessionID || second.SessionID == "" {
		t.Fatalf("transaction did not roll back the code and proof: %v", err)
	}

	verifySignedExchange(t, ctx, login, store)
	verifyRefreshLifecycle(t, ctx, db, login, store, replica)

	// Revocation, expiration and a stale directory snapshot fail closed.
	execute(`UPDATE identity_platform_session SET revoked_at=clock_timestamp() WHERE id=$1`, original.SessionID)
	input.Proof = fresh()
	assertErr(store, input, identity.ErrIdentityDenied)
	execute(`UPDATE identity_platform_session SET recover_until=created_at WHERE id=$1`, second.SessionID)
	other.Proof = fresh()
	assertErr(replica, other, identity.ErrState)
	execute(`UPDATE identity_session_proof_replay SET expires_at=clock_timestamp()-interval '6 minutes' WHERE proof_id_digest=$1`, digest(inputs[0].Proof.ProofID))
	if err := store.PurgeExchangeSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	err = db.QueryRowContext(ctx, `SELECT recovery_ciphertext IS NULL FROM identity_platform_session WHERE id=$1`, second.SessionID).Scan(&matches)
	if err != nil || !matches {
		t.Fatalf("expired recovery not removed: %v", err)
	}
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM identity_session_proof_replay WHERE proof_id_digest IN ($1,$2)`, digest(inputs[0].Proof.ProofID), digest(inputs[1].Proof.ProofID)).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("replay cleanup count %d: %v", count, err)
	}
	assertErr(replica, inputs[1], identity.ErrIdentityDenied)
	expired := readyExchange(t, ctx, login, fresh())
	execute(`UPDATE identity_login_transaction SET exchange_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, expired.TransactionID)
	assertErr(store, expired, identity.ErrCredentialExpired)
	verifyBindingLifecycle(t, ctx, db, cfg, login, store)
	pending := readyExchange(t, ctx, login, fresh())
	execute(`UPDATE identity_employee_binding SET verified_until=clock_timestamp()-interval '1 second'`)
	assertErr(store, pending, identity.ErrIdentityDenied)
}

func TestSessionExchangeRequiresDedicatedKey(t *testing.T) {
	scope := &Login{DB: &sql.DB{}, Environment: "env", Tenant: "tenant", Connection: "corp", Corp: "corp", App: "123"}
	for _, n := range []int{0, 16, 31, 33} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			if _, err := NewSessionExchange(scope, make([]byte, n)); !errors.Is(err, errExchangeConfiguration) {
				t.Fatal("invalid key accepted")
			}
		})
	}
}
