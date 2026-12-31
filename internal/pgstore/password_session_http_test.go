package pgstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Use actual TLS, signed device proofs, production HTTP handlers and a real
// disposable PostgreSQL store with the real internal directory authority.
// The test listener does not imply the deployed Identity executable is wired.
func TestPostgresPasswordSessionHTTPS(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/015_internal_employee_directory.sql",
		"candidate/016_internal_account_provisioning.sql")
	const enroll = `SELECT identity_auth.put_internal_employee('tenant','employee3',0,true,'directory-admin','test')`
	if _, err := db.ExecContext(ctx, enroll); err != nil {
		t.Fatal(err)
	}
	store.employee = InternalEmployeeAuthority
	password := []byte(fixturePlatformPassword)
	defer clear(password)
	if err := ProvisionInternalAccount(ctx, db, "tenant", "employee3", "acct3", "carol", "account-admin",
		"HTTPS test enrollment", password); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	ops, err := identity.SessionOperations(store, origin)
	if err != nil {
		t.Fatal(err)
	}
	ops[identity.PasswordSessionOperation], err = identity.NewPasswordSessionHandler(
		store, identity.DPoPVerifier{}, origin,
	)
	if err != nil {
		t.Fatal(err)
	}
	ops[identity.SessionRenewalOperation], err = identity.NewSessionRenewalHandler(
		store, identity.DPoPVerifier{}, origin,
	)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := identity.NewResourceCatalogCredentials(store, digest("catalog-https-test"))
	if err != nil {
		t.Fatal(err)
	}
	ops[identity.ResourceCatalogIssue] = catalog.Handler(true)
	ops[identity.ResourceCatalogVerify] = catalog.Handler(false)
	workflow, err := identity.NewWorkflowDraftCredentials(store, digest("workflow-draft-https-test"))
	if err != nil {
		t.Fatal(err)
	}
	ops[identity.WorkflowDraftIssue] = workflow.Handler(true)
	ops[identity.WorkflowDraftVerify] = workflow.Handler(false)
	pool := x509.NewCertPool()
	controlDER, controlKey, controlPin := testPeerCertificate(t, 61, pool)
	catalogDER, catalogKey, catalogPin := testPeerCertificate(t, 62, pool)
	issue, err := identity.PinnedServicePeer(controlPin, identity.ResourceCatalogIssue)
	if err != nil {
		t.Fatal(err)
	}
	verify, err := identity.PinnedServicePeer(catalogPin, identity.ResourceCatalogVerify)
	if err != nil {
		t.Fatal(err)
	}
	definitionDER, definitionKey, definitionPin := testPeerCertificate(t, 63, pool)
	workflowIssue, err := identity.PinnedServicePeer(controlPin, identity.WorkflowDraftIssue)
	if err != nil {
		t.Fatal(err)
	}
	workflowVerify, err := identity.PinnedServicePeer(definitionPin, identity.WorkflowDraftVerify)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = identity.NewHandler(identity.Options{Operations: ops, Internal: func(r *http.Request, op string) bool {
		return issue(r, op) || verify(r, op) || workflowIssue(r, op) || workflowVerify(r, op)
	}})
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	peerClient := func(der []byte, key *ecdsa.PrivateKey) *http.Client {
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	control, governance := peerClient(controlDER, controlKey), peerClient(catalogDER, catalogKey)
	post := func(client *http.Client, path string, data map[string]string, want int) map[string]string {
		t.Helper()
		payload, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Post(origin+identity.Internal+path, "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct{ Data map[string]string }
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status=%d, want=%d (decode: %v)", path, resp.StatusCode, want, err)
		}
		return out.Data
	}
	signer := passwordHTTPSProofSigner(t)
	key := identity.NewLoginSecret()
	loginPath := identity.Public + "/password-sessions"
	body := map[string]string{"tenant_id": "tenant", "account": "carol", "password": fixturePlatformPassword}
	first := callPasswordHTTPS(t, server, signer, http.MethodPost, loginPath, key, "", body, http.StatusOK)
	second := callPasswordHTTPS(t, server, signer, http.MethodPost, loginPath, key, "", body, http.StatusOK)
	if first.SessionID == "" || first != second {
		t.Fatal("HTTP retry must return one original session")
	}
	const issuePath = "/resource-catalog-credentials"
	const verifyPath = "/resource-catalog-credential-verifications"
	request := map[string]string{"access_token": first.AccessToken, "audience": identity.ResourceCatalogAudience}
	post(server.Client(), issuePath, request, http.StatusForbidden)
	post(governance, issuePath, request, http.StatusForbidden)
	post(control, issuePath, map[string]string{"access_token": first.AccessToken, "audience": identity.TaskBFFAudience}, http.StatusForbidden)
	issued := post(control, issuePath, request, http.StatusOK)
	proof := map[string]string{"audience": identity.ResourceCatalogAudience, "service_token": issued["service_token"], "delegation": issued["delegation"]}
	post(control, verifyPath, proof, http.StatusForbidden)
	actor := post(governance, verifyPath, proof, http.StatusOK)
	if len(actor) != 4 || actor["employee_id"] != "employee3" || actor["tenant_id"] != "tenant" ||
		actor["environment_ref"] != "test" || actor["audience"] != identity.ResourceCatalogAudience {
		t.Fatal("catalog verification must return only scoped platform identity")
	}
	task, err := identity.NewTaskBFF(store, digest("catalog-https-test"))
	if err != nil {
		t.Fatal(err)
	}
	// The wrong audience must not accept even a valid pair relabeled at the endpoint.
	payload, err := json.Marshal(map[string]string{"audience": identity.TaskBFFAudience,
		"service_token": issued["service_token"], "delegation": issued["delegation"]})
	if err != nil {
		t.Fatal(err)
	}
	q := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(payload))
	q.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	task.Handler(false).ServeHTTP(w, q)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("task verifier accepted catalog credentials")
	}
	definition := peerClient(definitionDER, definitionKey)
	const draftIssue = "/workflow-draft-credentials"
	const draftVerify = "/workflow-draft-credential-verifications"
	const operation = "getWorkflowDraft"
	issueDraft := func(token string) map[string]string {
		out := post(control, draftIssue, map[string]string{"audience": identity.WorkflowDraftAudience,
			"access_token": token, "operation": operation}, http.StatusOK)
		if out["operation"] != operation || out["employee_id"] != "employee3" || len(out) != 8 {
			t.Fatal("workflow draft issuance returned the wrong scope")
		}
		return map[string]string{"audience": identity.WorkflowDraftAudience, "operation": operation,
			"service_token": out["service_token"], "delegation": out["delegation"]}
	}
	post(definition, draftIssue, map[string]string{"audience": identity.WorkflowDraftAudience,
		"access_token": first.AccessToken, "operation": operation}, http.StatusForbidden)
	draftProof := issueDraft(first.AccessToken)
	post(control, draftVerify, draftProof, http.StatusForbidden)
	post(governance, draftVerify, draftProof, http.StatusForbidden)
	draftActor := post(definition, draftVerify, draftProof, http.StatusOK)
	if len(draftActor) != 5 || draftActor["employee_id"] != "employee3" || draftActor["tenant_id"] != "tenant" ||
		draftActor["environment_ref"] != "test" || draftActor["operation"] != operation || draftActor["audience"] != identity.WorkflowDraftAudience {
		t.Fatal("workflow verification must return only verified route and identity scope")
	}
	draftProof["operation"] = "replaceWorkflowDraft"
	post(definition, draftVerify, draftProof, http.StatusUnauthorized)
	draftProof["operation"] = operation
	post(definition, draftVerify, map[string]string{"operation": operation, "audience": identity.WorkflowDraftAudience,
		"service_token": proof["service_token"], "delegation": proof["delegation"]}, http.StatusUnauthorized)
	path := identity.Public + "/sessions/" + first.SessionID
	callPasswordHTTPS(t, server, signer, http.MethodGet, path, "", first.AccessToken, nil, http.StatusOK)
	renewed := callPasswordHTTPS(t, server, signer, http.MethodPost, path+"/renewals", identity.NewLoginSecret(), "",
		map[string]string{"refresh_token": first.RefreshToken}, http.StatusOK)
	if renewed.AccessToken == first.AccessToken || renewed.SessionID != first.SessionID {
		t.Fatal("HTTP renewal must rotate the session credentials")
	}
	post(governance, verifyPath, proof, http.StatusForbidden)
	rotated := post(control, issuePath, map[string]string{"audience": identity.ResourceCatalogAudience,
		"access_token": renewed.AccessToken}, http.StatusOK)
	rotatedProof := map[string]string{"audience": identity.ResourceCatalogAudience,
		"service_token": rotated["service_token"], "delegation": rotated["delegation"]}
	post(governance, verifyPath, rotatedProof, http.StatusOK)
	post(definition, draftVerify, draftProof, http.StatusForbidden)
	rotatedDraft := issueDraft(renewed.AccessToken)
	post(definition, draftVerify, rotatedDraft, http.StatusOK)
	callPasswordHTTPS(t, server, signer, http.MethodDelete, path, identity.NewLoginSecret(), renewed.AccessToken,
		nil, http.StatusOK)
	callPasswordHTTPS(t, server, signer, http.MethodGet, path, "", renewed.AccessToken, nil, http.StatusForbidden)
	post(governance, verifyPath, rotatedProof, http.StatusForbidden)
	post(definition, draftVerify, rotatedDraft, http.StatusForbidden)
}

func isolatedLoopbackOrigin(raw, scheme string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != scheme || u.Hostname() != "127.0.0.1" || raw != scheme+"://"+u.Host {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0 && u.Port() == strconv.FormatUint(port, 10)
}

// TestLocalPasswordProcess requires the separately started, TLS-only local
// password executable and its dedicated disposable database. Never run it
// against a shared environment. Successful enrollment leaves an audit trail;
// the test employee is disabled on cleanup, including after a failed assertion.
func checkPasswordTaskVerificationPeer(t *testing.T, dir string, roots *x509.CertPool,
	client func(*x509.CertPool, ...tls.Certificate) *http.Client,
	post func(*http.Client, string, map[string]string, int) map[string]string,
	public, control, governance *http.Client, issue, origin map[string]string,
) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "task-verify.pem"), filepath.Join(dir, "task-verify.key"))
	if err != nil {
		t.Fatal(err)
	}
	task := client(roots, cert)
	verify := map[string]string{"audience": origin["audience"], "service_token": origin["service_token"],
		"delegation": origin["delegation"]}
	const path = "/task-bff-credential-verifications"
	for _, tc := range []struct {
		name string
		peer *http.Client
		want int
	}{
		{"task", task, http.StatusOK}, {"legacy-governance", governance, http.StatusOK},
		{"control", control, http.StatusForbidden}, {"no-cert", public, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := post(tc.peer, path, verify, tc.want)
			if tc.want == http.StatusOK && (result["employee_id"] != origin["employee_id"] ||
				result["tenant_id"] != origin["tenant_id"] || result["environment_ref"] != origin["environment_ref"] ||
				result["audience"] != origin["audience"]) {
				t.Fatal("验证结果未绑定原会话主体和作用域")
			}
		})
	}
	post(task, "/task-bff-credentials", issue, http.StatusForbidden)
	post(task, "/task-login-origins", origin, http.StatusForbidden)
	verify["service_token"] = identity.NewLoginSecret()
	post(task, path, verify, http.StatusUnauthorized)
	t.Log("独立任务证书：验证 200，签发和来源登记 403，无效服务令牌 401；旧验证证书仍为 200")
}

func TestLocalPasswordProcess(t *testing.T) {
	origin := os.Getenv("IDENTITY_TEST_PASSWORD_PROCESS_ORIGIN")
	if origin == "" {
		t.Skip("set IDENTITY_TEST_PASSWORD_PROCESS_ORIGIN for isolated executable acceptance")
	}
	const tenant = "local-test"
	cfg, err := pgx.ParseConfig(os.Getenv("IDENTITY_TEST_PASSWORD_PROCESS_ADMIN_DSN"))
	if err != nil || !isolatedLoopbackOrigin(origin, "https") ||
		cfg.Database != "identity_password_managed" || cfg.User != "identity_test" ||
		!filepath.IsAbs(cfg.Host) || len(cfg.Fallbacks) != 0 {
		t.Fatal("expected loopback TLS and a dedicated local test database socket")
	}
	certDir := os.Getenv("IDENTITY_TEST_PASSWORD_PROCESS_CERT_DIR")
	if !filepath.IsAbs(certDir) {
		t.Fatal("expected an explicit test certificate directory")
	}
	pem, err := os.ReadFile(filepath.Join(certDir, "server.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid test server CA")
	}
	control, err := tls.LoadX509KeyPair(filepath.Join(certDir, "control.pem"), filepath.Join(certDir, "control.key"))
	if err != nil {
		t.Fatal(err)
	}
	client := func(trust *x509.CertPool, certs ...tls.Certificate) *http.Client {
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: trust, Certificates: certs, MinVersion: tls.VersionTLS13,
		}}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	public, internal := client(roots), client(roots, control)
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	// Hex avoids case folding or punctuation rules in account normalization.
	var unique [8]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("process-%x", unique)
	window := os.Getenv("IDENTITY_TEST_INTERACTIVE_WINDOW") == "1"
	if window {
		id = fmt.Sprintf("window-%x", unique)
	}
	const directory = `SELECT identity_auth.put_internal_employee($1,$2,$3,$4,'process-test','isolated process verification')`
	var revision int64
	if err := db.QueryRowContext(ctx, directory, tenant, id, 0, true).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 4*time.Second)
		defer done()
		if _, err := db.ExecContext(cleanup, directory, tenant, id, revision, false); err != nil {
			t.Errorf("could not disable test employee: %v", err)
		}
	})
	password := []byte(identity.NewLoginSecret())
	if window {
		// Operator-generated temporary secret via stdin, never arguments or logs.
		input, err := io.ReadAll(io.LimitReader(os.Stdin, 128))
		if err != nil || len(input) >= 128 {
			t.Fatal("could not read the temporary window password")
		}
		defer clear(input)
		password = bytes.TrimSuffix(input, []byte("\n"))
		if len(password) < 20 {
			t.Fatal("temporary window password is too short")
		}
	}
	defer clear(password)
	if err := ProvisionInternalAccount(ctx, db, tenant, id, id, id, "process-test", "isolated process enrollment", password); err != nil {
		t.Fatal(err)
	}
	if window {
		clear(password)
		stopped, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		lease, end := context.WithTimeout(stopped, 12*time.Minute)
		defer end()
		t.Logf("isolated window account ready: %s (12 minute test window)", id)
		<-lease.Done()
		return
	}
	signer := passwordHTTPSProofSigner(t)
	login := identity.Public + "/password-sessions"
	body := map[string]string{"tenant_id": tenant, "account": id, "password": string(password)}
	callPasswordEndpoint(t, public, origin, signer, http.MethodPost, login, identity.NewLoginSecret(), "",
		map[string]string{"tenant_id": tenant, "account": id, "password": identity.NewLoginSecret()}, http.StatusUnauthorized)
	key := identity.NewLoginSecret()
	first := callPasswordEndpoint(t, public, origin, signer, http.MethodPost, login, key, "", body, http.StatusOK)
	if first.SessionID == "" || first != callPasswordEndpoint(t, public, origin, signer, http.MethodPost, login, key, "", body, http.StatusOK) {
		t.Fatal("same-key retry must return the original session")
	}
	path := identity.Public + "/sessions/" + first.SessionID
	callPasswordEndpoint(t, public, origin, signer, http.MethodGet, path, "", first.AccessToken, nil, http.StatusOK)
	verify := func(c *http.Client, token string, want int) {
		t.Helper()
		payload, err := json.Marshal(map[string]string{"access_token": token, "audience": identity.PlatformAudience})
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Post(origin+identity.Internal+"/platform-session-verifications", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("platform verification status=%d want=%d", res.StatusCode, want)
		}
		if want == http.StatusOK {
			var result struct{ Data identity.PlatformPrincipal }
			if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
			p := result.Data
			if p.TenantID != tenant || p.EmployeeID != id || p.SessionID != first.SessionID ||
				p.EnvironmentRef != "local-managed" || p.Audience != identity.PlatformAudience || !p.AccessExpiresAt.After(time.Now()) {
				t.Fatal("verification did not return the enrolled platform principal")
			}
		}
	}
	controlOrigin := os.Getenv("IDENTITY_TEST_PASSWORD_CONTROL_ORIGIN")
	desktopControlOrigin := os.Getenv("IDENTITY_TEST_PASSWORD_DESKTOP_CONTROL_ORIGIN")
	desktopControlCA := os.Getenv("IDENTITY_TEST_PASSWORD_DESKTOP_CONTROL_CA")
	controlClient := public
	if desktopControlOrigin != "" {
		if !isolatedLoopbackOrigin(desktopControlOrigin, "https") || !filepath.IsAbs(desktopControlCA) {
			t.Fatal("expected an explicit HTTPS loopback Control Plane and its CA")
		}
		pem, err := os.ReadFile(desktopControlCA)
		if err != nil {
			t.Fatal(err)
		}
		trust := x509.NewCertPool()
		if !trust.AppendCertsFromPEM(pem) {
			t.Fatal("invalid test Control Plane CA")
		}
		controlOrigin, controlClient = desktopControlOrigin, client(trust)
	} else if controlOrigin != "" && !isolatedLoopbackOrigin(controlOrigin, "http") {
		t.Fatal("expected an explicit loopback Control Plane origin")
	}
	me := func(token, employee string, admin bool, want int) {
		t.Helper()
		if controlOrigin == "" {
			return
		}
		req, err := http.NewRequest(http.MethodGet, controlOrigin+"/api/v2/me", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := controlClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("Control Plane /me status=%d want=%d", res.StatusCode, want)
		}
		if want == http.StatusOK {
			var result struct{ Data map[string]json.RawMessage }
			if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
			for field, expected := range map[string]string{"employee_id": employee, "tenant_id": tenant, "environment_ref": "local-managed"} {
				var value string
				if json.Unmarshal(result.Data[field], &value) != nil || value != expected {
					t.Fatalf("Control Plane /me returned an unexpected %s", field)
				}
			}
			var expiry time.Time
			if json.Unmarshal(result.Data["expires_at"], &expiry) != nil || !expiry.After(time.Now()) {
				t.Fatal("/me must return a live verified identity")
			}
			if admin {
				var caps []string
				if len(result.Data) != 7 || string(result.Data["policy_revision"]) != `"admin-wire-v1"` || json.Unmarshal(result.Data["capabilities"], &caps) != nil || len(caps) != 1 || caps[0] != "platform.admin.navigation" {
					t.Fatal("configured employee must receive only the admin navigation capability")
				}
			} else if len(result.Data) != 4 {
				t.Fatal("identity-only /me must not infer roles or grants")
			}
		}
	}
	verify(public, first.AccessToken, http.StatusForbidden)
	verify(internal, first.AccessToken, http.StatusOK)
	me(first.AccessToken, id, false, http.StatusOK)
	if os.Getenv("IDENTITY_TEST_LOCAL_ADMIN_WIRE") == "1" {
		if desktopControlOrigin == "" || filepath.Base(cfg.Host) != "identity" || !strings.HasPrefix(filepath.Base(filepath.Dir(cfg.Host)), "kw-wire-") {
			t.Fatal("admin wire requires the dedicated temporary Identity cluster and HTTPS control origin")
		}
		const adminEmployee = "wire-admin-employee"
		var adminRevision int64
		if err := db.QueryRowContext(ctx, directory, tenant, adminEmployee, 0, true).Scan(&adminRevision); err != nil {
			t.Fatal(err)
		}
		adminPassword := []byte(identity.NewLoginSecret())
		defer clear(adminPassword)
		if err := ProvisionInternalAccount(ctx, db, tenant, adminEmployee, "wire-admin-account", "wire-admin-account", "process-test", "isolated admin navigation", adminPassword); err != nil {
			t.Fatal(err)
		}
		adminSigner := passwordHTTPSProofSigner(t)
		adminSession := callPasswordEndpoint(t, public, origin, adminSigner, http.MethodPost, login, identity.NewLoginSecret(), "",
			map[string]string{"tenant_id": tenant, "account": "wire-admin-account", "password": string(adminPassword)}, http.StatusOK)
		me(adminSession.AccessToken, adminEmployee, true, http.StatusOK)
		me(first.AccessToken, id, false, http.StatusOK)
		callPasswordEndpoint(t, public, origin, adminSigner, http.MethodDelete, identity.Public+"/sessions/"+adminSession.SessionID,
			identity.NewLoginSecret(), adminSession.AccessToken, nil, http.StatusOK)
		me(adminSession.AccessToken, adminEmployee, false, http.StatusForbidden)
		t.Log("isolated admin navigation: password employee allowed; ordinary password employee identity-only; revoked admin session denied")
	}
	// Opt in only on the disposable password-admission listener. This probes
	// the real Identity process, not a Governance-created business task.
	if os.Getenv("IDENTITY_TEST_PASSWORD_PROCESS_TASK_ORIGIN") == "1" {
		gov, err := tls.LoadX509KeyPair(filepath.Join(certDir, "governance.pem"), filepath.Join(certDir, "governance.key"))
		if err != nil {
			t.Fatal(err)
		}
		governance := client(roots, gov)
		post := func(c *http.Client, path string, body map[string]string, want int) map[string]string {
			t.Helper()
			payload, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			res, err := c.Post(origin+identity.Internal+path, "application/json", bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != want {
				t.Fatalf("%s status=%d want=%d", path, res.StatusCode, want)
			}
			if want != http.StatusOK {
				return nil
			}
			var receipt struct{ Data map[string]json.RawMessage }
			if err := json.NewDecoder(res.Body).Decode(&receipt); err != nil {
				t.Fatal(err)
			}
			fields := map[string]string{}
			for k, v := range receipt.Data {
				var value string
				if json.Unmarshal(v, &value) == nil {
					fields[k] = value
				}
			}
			return fields
		}
		issue := map[string]string{"audience": identity.TaskBFFAudience, "access_token": first.AccessToken}
		post(governance, "/task-bff-credentials", issue, http.StatusForbidden)
		issued := post(internal, "/task-bff-credentials", issue, http.StatusOK)
		if issued["service_token"] == "" || issued["delegation"] == "" {
			t.Fatal("missing task BFF credential")
		}
		task := "origin-probe-" + id
		fact := map[string]string{"audience": identity.TaskBFFAudience, "service_token": issued["service_token"],
			"delegation": issued["delegation"], "task_id": task, "tenant_id": tenant,
			"environment_ref": "local-managed", "employee_id": id}
		post(internal, "/task-login-origins", fact, http.StatusForbidden)
		fact["tenant_id"] = "wrong-tenant"
		post(governance, "/task-login-origins", fact, http.StatusForbidden)
		fact["tenant_id"] = tenant
		if os.Getenv("IDENTITY_TEST_PASSWORD_PROCESS_TASK_PEER") == "1" {
			checkPasswordTaskVerificationPeer(t, certDir, roots, client, post, public, internal, governance, issue, fact)
		}
		for i := 0; i < 2; i++ {
			if post(governance, "/task-login-origins", fact, http.StatusOK)["task_id"] != task {
				t.Fatal("missing origin receipt")
			}
		}
		var count int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity_auth.runtime_task_login_origin
			WHERE task_id=$1 AND tenant_id=$2 AND employee_id=$3 AND session_id=$4
			AND method='localaccount' AND connection_id IS NULL`, task, tenant, id, first.SessionID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("expected one password origin, got %d: %v", count, err)
		}
		t.Log("live TLS password BFF issue and origin: distinct peer and tenant denied (403), registered and replayed (200), one localaccount source")
	}
	if dsn := os.Getenv("IDENTITY_TEST_PASSWORD_TASK_WIRE_DSN"); dsn != "" {
		gov, err := pgx.ParseConfig(dsn)
		if err != nil || gov.Database != "postgres" || gov.User != "identity_test" || !filepath.IsAbs(gov.Host) ||
			filepath.Clean(gov.Host) == filepath.Clean(cfg.Host) || len(gov.Fallbacks) != 0 {
			t.Fatal("password wire requires a separate disposable Governance PostgreSQL socket")
		}
		passwordBackgroundTaskWire(t, db, dsn, origin, certDir, id, first)
	}
	// Explicit negative readiness check for a managed BFF whose Governance
	// process could not start. Never use this mode as business acceptance.
	if os.Getenv("IDENTITY_TEST_PASSWORD_CONTROL_UNAVAILABLE_PROBE") == "1" {
		if desktopControlOrigin == "" {
			t.Fatal("unavailable probe requires HTTPS managed Control Plane")
		}
		for _, endpoint := range []string{"/tasks", "/resources?kind=MODEL", "/resources?kind=SKILL", "/resources?kind=MCP", "/resources?kind=PLUGIN", "/resources?kind=AGENT", "/projects", "/workflow-templates", "/workflow-instances", "/delivery-bindings", "/todos", "/roles", "/quota-accounts"} {
			req, err := http.NewRequest(http.MethodGet, controlOrigin+"/api/v2"+endpoint, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+first.AccessToken)
			res, err := controlClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var problem struct {
				Code int `json:"code"`
			}
			err = json.NewDecoder(res.Body).Decode(&problem)
			res.Body.Close()
			t.Logf("managed readiness %s: HTTP %d, code %d", endpoint, res.StatusCode, problem.Code)
			if err != nil || res.StatusCode != http.StatusServiceUnavailable || problem.Code != 503003 {
				t.Fatalf("expected unavailable business dependency for %s", endpoint)
			}
		}
	}
	renewed := callPasswordEndpoint(t, public, origin, signer, http.MethodPost, path+"/renewals", identity.NewLoginSecret(), "",
		map[string]string{"refresh_token": first.RefreshToken}, http.StatusOK)
	if renewed.SessionID != first.SessionID || renewed.AccessToken == first.AccessToken || renewed.RefreshToken == first.RefreshToken {
		t.Fatal("renewal did not rotate both credentials")
	}
	verify(internal, first.AccessToken, http.StatusUnauthorized)
	me(first.AccessToken, id, false, http.StatusUnauthorized)
	verify(internal, renewed.AccessToken, http.StatusOK)
	me(renewed.AccessToken, id, false, http.StatusOK)
	callPasswordEndpoint(t, public, origin, signer, http.MethodDelete, path, identity.NewLoginSecret(), renewed.AccessToken, nil, http.StatusOK)
	callPasswordEndpoint(t, public, origin, signer, http.MethodGet, path, "", renewed.AccessToken, nil, http.StatusForbidden)
	verify(internal, renewed.AccessToken, http.StatusForbidden)
	me(renewed.AccessToken, id, false, http.StatusForbidden)

	// Optional macOS wire check using the same audited temporary account. No
	// credential goes in a command argument, environment value, or output.
	if manifest := os.Getenv("IDENTITY_TEST_PASSWORD_DESKTOP_MANIFEST"); manifest != "" {
		if !filepath.IsAbs(manifest) || filepath.Base(manifest) != "Cargo.toml" || desktopControlOrigin == "" {
			t.Fatal("expected an explicit desktop Cargo manifest, HTTPS loopback Control Plane, and its CA")
		}
		credential := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(credential, password, 0600); err != nil {
			t.Fatal(err)
		}
		run, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		cargo, err := exec.LookPath("cargo")
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"test", "--locked", "--manifest-path", manifest,
			"--features", "managed-login-ui", "managed_login::https::tests::local_password_session_uses_native_proof",
			"--", "--ignored", "--exact"}
		cmd := exec.CommandContext(run, cargo, args...)
		cmd.Env = append(os.Environ(), "WB_MANAGED_IDENTITY_ORIGIN="+origin,
			"WB_MANAGED_IDENTITY_CONNECTION=platform-account", "WB_MANAGED_ISSUER="+origin,
			"WB_MANAGED_CONTROL_ORIGIN="+desktopControlOrigin, "WB_TEST_LOCAL_CONTROL_CA="+desktopControlCA,
			"WB_MANAGED_TENANT="+tenant, "WB_MANAGED_ENVIRONMENT=local-managed", "WB_MANAGED_PROFILE_ID=password-native-probe",
			"WB_TEST_PASSWORD_ACCOUNT="+id, "WB_TEST_PASSWORD_FILE="+credential,
			"WB_TEST_LOCAL_IDENTITY_CA="+filepath.Join(certDir, "server.pem"))
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("1 passed; 0 failed")) {
			t.Fatalf("native password wire test did not pass: %v\n%s", err, out)
		}
		t.Log("macOS native password submit, idempotent retry and identity-only HTTPS Control Plane readback passed")
	}

	// A live Control Plane read must follow directory revocation, not a cached
	// principal. Re-enabling the employee must never restore an old session.
	newSigner := passwordHTTPSProofSigner(t)
	fresh := callPasswordEndpoint(t, public, origin, newSigner, http.MethodPost, login, identity.NewLoginSecret(), "", body, http.StatusOK)
	if fresh.SessionID == "" || fresh.SessionID == first.SessionID {
		t.Fatal("fresh login must create a different session")
	}
	freshPath := identity.Public + "/sessions/" + fresh.SessionID
	callPasswordEndpoint(t, public, origin, newSigner, http.MethodGet, freshPath, "", fresh.AccessToken, nil, http.StatusOK)
	me(fresh.AccessToken, id, false, http.StatusOK)
	changeCtx, stopChanges := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopChanges()
	setActive := func(active bool) {
		t.Helper()
		var next int64
		if err := db.QueryRowContext(changeCtx, directory, tenant, id, revision, active).Scan(&next); err != nil {
			t.Fatal(err)
		}
		revision = next
	}
	setActive(false)
	verify(internal, fresh.AccessToken, http.StatusForbidden)
	me(fresh.AccessToken, id, false, http.StatusForbidden)
	setActive(true)
	callPasswordEndpoint(t, public, origin, newSigner, http.MethodGet, freshPath, "", fresh.AccessToken, nil, http.StatusForbidden)
	verify(internal, fresh.AccessToken, http.StatusForbidden)
	me(fresh.AccessToken, id, false, http.StatusForbidden)
	t.Log("online directory revocation denied an active session; re-enable did not restore it")
}

// Verify the actual password session through the Control Plane HTTPS command
// and a PostgreSQL-backed Governance test process. Business authority is a fixture.
func passwordBackgroundTaskWire(t *testing.T, db *sql.DB, dsn, origin, certDir, employee string,
	session identity.PlatformSession,
) {
	t.Helper()
	work := t.TempDir()
	accessFile, receiptFile := filepath.Join(work, "access"), filepath.Join(work, "receipt")
	if err := os.WriteFile(accessFile, []byte(session.AccessToken), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	modelWire := os.Getenv("IDENTITY_TEST_PASSWORD_MODEL_WIRE") == "1"
	cmd := passwordWireCommand(t, ctx, modelWire)
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "TASK_TEST_CONTROL_WIRE=1", "TASK_WIRE_BACKGROUND=1", "TASK_WIRE_PASSWORD=1",
		"TASK_TEST_POSTGRES_DSN="+dsn, "TASK_WIRE_IDENTITY_ORIGIN="+origin, "TASK_WIRE_ACCESS_FILE="+accessFile,
		"TASK_WIRE_IDENTITY_CA="+filepath.Join(certDir, "server.pem"),
		"TASK_WIRE_CONTROL_CERT="+filepath.Join(certDir, "control.pem"),
		"TASK_WIRE_CONTROL_KEY="+filepath.Join(certDir, "control.key"),
		"TASK_WIRE_GOV_CERT="+filepath.Join(certDir, "governance.pem"),
		"TASK_WIRE_GOV_KEY="+filepath.Join(certDir, "governance.key"),
		"TASK_WIRE_PASSWORD_EMPLOYEE="+employee, "TASK_WIRE_PASSWORD_RECEIPT_FILE="+receiptFile)
	listWire := os.Getenv("IDENTITY_TEST_PASSWORD_TASK_LIST_WIRE") == "1"
	if listWire {
		cmd.Env = append(cmd.Env, "TASK_WIRE_PASSWORD_LIST=1")
		if manifest := os.Getenv("TASK_WIRE_DESKTOP_MANIFEST"); manifest != "" {
			cmd.Env = append(cmd.Env, "TASK_WIRE_DESKTOP_MANIFEST="+manifest)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestPostgresControlTaskWire")) ||
		(listWire && !bytes.Contains(out, []byte("list-revoked: HTTP 403/403001"))) ||
		(modelWire && (!bytes.Contains(out, []byte("native HTTPS task read completed passed")) ||
			!bytes.Contains(out, []byte("native HTTPS task read artifact-revoked passed")))) {
		t.Fatalf("password background wire failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	ids, err := os.ReadFile(receiptFile)
	task, operation, ok := bytes.Cut(ids, []byte("\n"))
	if err != nil || !ok || len(task) == 0 || len(operation) == 0 || bytes.Equal(task, operation) {
		t.Fatal("missing durable Governance test receipt")
	}
	verify, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	const provenance = `SELECT count(*), COALESCE(bool_and(task_id=$1 AND tenant_id='local-test'
		AND employee_id=$2 AND environment_ref='local-managed' AND method='localaccount'
		AND connection_id IS NULL AND withdrawn_at IS NULL),false)
		FROM identity_auth.runtime_task_login_origin WHERE session_id=$3 AND task_id NOT LIKE 'origin-probe-%'`
	var count int
	var match bool
	row := db.QueryRowContext(verify, provenance, string(task), employee, session.SessionID)
	if err := row.Scan(&count, &match); err != nil || count != 1 || !match {
		t.Fatalf("persistent password provenance: count=%d exact=%t err=%v", count, match, err)
	}
	t.Logf("isolated password BACKGROUND admission: task_id=%s operation_id=%s; exact source registered once",
		task, operation)
}

// 仅在隔离 Higress 联调中显式启用跨模块构建标签，不传递正式供应商凭据。
func passwordWireCommand(t *testing.T, ctx context.Context, modelWire bool) *exec.Cmd {
	t.Helper()
	args := []string{"test", "-race", "-count=1", "-v"}
	if modelWire {
		args = append(args, "-tags", "local_gateway_integration", "-run", "^TestPostgresControlTaskWireHigress$")
	} else {
		args = append(args, "-run", "^TestPostgresControlTaskWire$")
	}
	cmd := exec.CommandContext(ctx, "go", append(args, "./internal/task-coordinator")...)
	cmd.Dir = "../../../../governance/dashu-governance"
	if modelWire {
		for _, key := range []string{"GOWORK", "DASHU_TEST_HIGRESS_URL", "DASHU_TEST_HIGRESS_CERT"} {
			value := os.Getenv(key)
			if value == "" {
				t.Fatalf("missing explicit model wire setting: %s", key)
			}
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	return cmd
}

func passwordHTTPSProofSigner(t *testing.T) jose.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", jose.JSONWebKey{Key: &key.PublicKey})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func callPasswordHTTPS(
	t *testing.T, server *httptest.Server, signer jose.Signer, method, path, key, access string,
	body map[string]string, want int,
) identity.PlatformSession {
	t.Helper()
	return callPasswordEndpoint(t, server.Client(), server.URL, signer, method, path, key, access, body, want)
}

func callPasswordEndpoint(
	t *testing.T, client *http.Client, origin string, signer jose.Signer, method, path, key, access string,
	body map[string]string, want int,
) identity.PlatformSession {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, origin+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
		claims := map[string]any{"htm": method, "htu": origin + path,
			"jti": identity.NewLoginSecret(), "iat": time.Now().Unix()}
		if access != "" {
			claims["ath"] = base64.RawURLEncoding.EncodeToString(digest(access))
		}
		plain, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign(plain)
		if err != nil {
			t.Fatal(err)
		}
		compact, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("DPoP", compact)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		t.Fatalf("%s status=%d want=%d", method, res.StatusCode, want)
	}
	var envelope struct {
		Data identity.PlatformSession `json:"data"`
	}
	if err = json.NewDecoder(res.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Data
}
