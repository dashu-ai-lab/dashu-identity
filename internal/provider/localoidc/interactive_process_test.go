package localoidc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestInteractiveIdentityProcess(t *testing.T) {
	dir, bin, dsn := os.Getenv("IDENTITY_TEST_LOGIN_SOURCE_DIR"), os.Getenv("IDENTITY_TEST_BINARY"),
		os.Getenv("IDENTITY_TEST_LOCAL_ROLE_DSN")
	if dir == "" || bin == "" || dsn == "" {
		t.Skip("requires local login component, built Identity and disposable role database")
	}
	addr := reserveProcessAddress(t)
	identityOrigin := "https://" + addr
	upstream, browser, password := startInteractiveUpstream(t, dir, identityOrigin)
	control := newControlProcess(t)
	admin := os.Getenv("IDENTITY_TEST_LOCAL_ORIGIN_ADMIN_DSN")
	if admin != "" && control == nil {
		t.Fatal("local origin process test requires the Control Plane binary")
	}
	if control != nil {
		control.taskVerifier = newTaskVerifier(t)
		control.taskOrigins = admin != ""
	}
	origin, client := startIdentityProcess(t, bin, dsn, addr, upstream, control)
	controlOrigin := control.start(t, origin)
	device := newFixtureDevice(t)
	auth := launchProcessLogin(t, client, origin, device)
	form := navigateInteractive(t, browser, auth.String(), upstream.issuer, "/interaction/")
	if processGET(t, browser, form).StatusCode != http.StatusOK {
		t.Fatal("interactive login form unavailable")
	}
	submission := submitLocalTester(t, browser, form, upstream.issuer, password)
	callback := navigateInteractive(t, browser, submission, origin, "/api/v1/identity/callbacks/")
	res := processGET(t, client, callback)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("platform callback status=%d, want 303", res.StatusCode)
	}
	params := verifyProcessRedirect(t, res.Header.Get("Location"))
	session := verifyProcessExchange(t, client, origin, device, params)
	if controlOrigin != "" {
		verifyControlPrincipal(t, controlOrigin, session.AccessToken)
		verifyTaskPeerSeparation(t, origin, session.AccessToken, control, client)
	}
	if admin != "" {
		verifyInteractiveTaskOrigin(t, admin, origin, session.AccessToken, control)
	}
}

func verifyInteractiveTaskOrigin(t *testing.T, admin, origin, token string, p *controlProcess) {
	t.Helper()
	db, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal("invalid isolated database fixture")
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var isolated bool
	const scope = `SELECT current_database()='identity_local_managed'
		AND to_regprocedure('identity_auth.guard_local_task_origin_policy()') IS NOT NULL`
	if err := db.QueryRowContext(ctx, scope).Scan(&isolated); err != nil || !isolated {
		t.Fatal("requires a migrated disposable local identity database")
	}
	control := taskProcessClient(t, p.serverCA, p.cert, p.key)
	gov := taskProcessClient(t, p.serverCA, p.taskVerifier.cert, p.taskVerifier.key)
	issued := taskPeerPost(t, control, origin+identity.Internal+"/task-bff-credentials",
		map[string]string{"audience": identity.TaskBFFAudience, "access_token": token}, http.StatusOK)
	endpoint := origin + identity.Internal + "/task-login-origins"
	taskID := "task-" + identity.NewLoginSecret()
	request := map[string]string{"audience": identity.TaskBFFAudience, "service_token": issued.Service,
		"delegation": issued.Delegation, "task_id": taskID, "tenant_id": "fixture-platform",
		"environment_ref": "local-managed", "employee_id": "fixture-employee"}
	for _, tc := range []struct {
		name, employee string
		peer           *http.Client
		status         int
	}{
		{"wrong peer", "fixture-employee", control, http.StatusForbidden},
		{"wrong employee", "different-employee", gov, http.StatusForbidden},
		{"register", "fixture-employee", gov, http.StatusOK},
		{"same task replay", "fixture-employee", gov, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request["employee_id"] = tc.employee
			out := taskPeerPost(t, tc.peer, endpoint, request, tc.status)
			if tc.status == http.StatusOK && out.TaskID != request["task_id"] {
				t.Fatal("task origin receipt does not match the registered task")
			}
		})
	}
	assertInteractiveOrigin(t, ctx, db, taskID, false)
	seedOriginDelegation(t, ctx, db, taskID)
	for _, enabled := range []bool{false, true} {
		const toggle = `UPDATE identity_auth.identity_auth_policy_method SET enabled=$1
			WHERE tenant_id='fixture-platform' AND method='local-test' AND connection_id='test-connection'`
		res, err := db.ExecContext(ctx, toggle, enabled)
		if err != nil {
			t.Fatalf("toggle isolated source: %v", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatal("isolated fixture source not found")
		}
		taskPeerPost(t, gov, endpoint, request, http.StatusForbidden)
		assertInteractiveOrigin(t, ctx, db, taskID, true)
	}
	const revocation = `SELECT count(*) FROM identity_auth.runtime_revocation WHERE tenant_id='fixture-platform'
		AND environment_ref='local-managed' AND delegation_ref=$1 AND credential_id IS NULL`
	var count int
	if err := db.QueryRowContext(ctx, revocation, taskID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("delegation revocation readback: count=%d err=%v", count, err)
	}
}

// 只验证持久撤权记录；夹具不代表已经接通 Worker 签发。
func seedOriginDelegation(t *testing.T, ctx context.Context, db *sql.DB, taskID string) {
	t.Helper()
	const seed = `INSERT INTO identity_auth.runtime_delegation
		(tenant_id,environment_ref,delegation_ref,execution_subject_ref,holder_ref,employee_id,context_kind,
		execution_context,effective_runtime_config_ref,audience,target_kind,target_scope,policy_revision,expires_at)
		VALUES ('fixture-platform','local-managed',$1,'worker','holder','fixture-employee','TASK',
		jsonb_build_object('kind','TASK','task_id',$1::text,'attempt_id','a','claim_id','c','epoch',1),
		jsonb_build_object('id','cfg','version_id','v','digest','sha256:' || repeat('0',64)),
		'model','MODEL_GATEWAY','{"model":"fixture"}','rev',clock_timestamp()+interval '1 minute')`
	if _, err := db.ExecContext(ctx, seed, taskID); err != nil {
		t.Fatalf("seed runtime fact: %v", err)
	}
}

func assertInteractiveOrigin(t *testing.T, ctx context.Context, db *sql.DB, taskID string, withdrawn bool) {
	t.Helper()
	const read = `SELECT count(*),COALESCE(bool_and((o.withdrawn_at IS NOT NULL)=$1
		AND (s.revoked_at IS NOT NULL)=$1),false) FROM identity_auth.runtime_task_login_origin o
		JOIN identity_auth.identity_platform_session s ON s.id=o.session_id
		WHERE (o.tenant_id,o.environment_ref,o.task_id,o.employee_id,o.method,o.connection_id)=
		('fixture-platform','local-managed',$2,'fixture-employee','local-test','test-connection')`
	var count int
	var matches bool
	err := db.QueryRowContext(ctx, read, withdrawn, taskID).Scan(&count, &matches)
	if err != nil || count != 1 || !matches {
		t.Fatalf("source/session readback: count=%d matches=%t withdrawn=%t err=%v", count, matches, withdrawn, err)
	}
}

func startInteractiveUpstream(t *testing.T, dir, identityOrigin string) (processUpstream, *http.Client, string) {
	t.Helper()
	privateDir := t.TempDir()
	if err := os.Chmod(privateDir, 0o700); err != nil {
		t.Fatal("cannot secure fixture secret directory")
	}
	prepare := exec.Command("node", filepath.Join(dir, "provision.mjs"), privateDir)
	prepare.Stderr = os.Stderr
	if err := prepare.Run(); err != nil {
		t.Fatalf("cannot provision isolated interactive account: %v", err)
	}
	password, err := os.ReadFile(filepath.Join(privateDir, "local-tester.password"))
	if err != nil {
		t.Fatal("cannot read isolated credential file")
	}
	defer clear(password)
	cert, key := processTLS(t, x509.ExtKeyUsageServerAuth)
	upstream := processUpstream{issuer: "https://" + reserveProcessAddress(t),
		caFile:     writeProcessFile(t, "upstream-cert.pem", cert),
		secretFile: filepath.Join(privateDir, "local-oidc-client.secret")}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "node", filepath.Join(dir, "server.mjs"))
	cmd.Env = append(os.Environ(), "IDENTITY_ENVIRONMENT_REF=local-managed", "LOCAL_OIDC_ISSUER="+upstream.issuer,
		"IDENTITY_PUBLIC_ORIGIN="+identityOrigin, "IDENTITY_LOCAL_OIDC_CONNECTION_ID=test-connection",
		"IDENTITY_LOCAL_OIDC_CLIENT_ID="+testClient, "LOCAL_OIDC_CLIENT_SECRET_FILE="+upstream.secretFile,
		"LOCAL_OIDC_ACCOUNT_FILE="+filepath.Join(privateDir, "local-oidc-account.json"),
		"LOCAL_OIDC_TLS_CERT_FILE="+upstream.caFile, "LOCAL_OIDC_TLS_KEY_FILE="+writeProcessFile(t, "upstream-key.pem", key))
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal("cannot start interactive upstream")
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("cannot load interactive upstream trust root")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	browser := &http.Client{Transport: transport, Timeout: 2 * time.Second, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	waitForProcessHTTP(t, browser, upstream.issuer+"/.well-known/openid-configuration")
	return upstream, browser, strings.TrimSpace(string(password))
}

func navigateInteractive(t *testing.T, client *http.Client, start, origin, prefix string) string {
	t.Helper()
	next, err := url.Parse(start)
	if err != nil || !next.IsAbs() {
		t.Fatal("invalid interactive destination")
	}
	firstOrigin := next.Scheme + "://" + next.Host
	for i := 0; i < 10; i++ {
		current := next.Scheme + "://" + next.Host
		if current == origin && strings.HasPrefix(next.Path, prefix) {
			return next.String()
		}
		if current != firstOrigin || next.User != nil || next.Scheme != "https" {
			t.Fatal("interactive redirect escaped the trusted scope")
		}
		res := processGET(t, client, next.String())
		if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
			t.Fatalf("unexpected interactive redirect status=%d", res.StatusCode)
		}
		next, err = next.Parse(res.Header.Get("Location"))
		if err != nil {
			t.Fatal("invalid interactive redirect")
		}
	}
	t.Fatal("too many interactive redirects")
	return ""
}

func submitLocalTester(t *testing.T, browser *http.Client, form, origin, password string) string {
	t.Helper()
	fields := url.Values{"username": {"local-tester"}, "password": {password}}
	req, err := http.NewRequest(http.MethodPost, form, strings.NewReader(fields.Encode()))
	if err != nil {
		t.Fatal("cannot build local login form request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	res, err := browser.Do(req)
	if err != nil {
		t.Fatal("cannot submit local login form")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" {
		t.Fatalf("local form submission did not end at its own page; status=%d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 8192))
	if err != nil {
		t.Fatal("cannot read local login continuation")
	}
	path := "/auth/" + strings.TrimPrefix(req.URL.Path, "/interaction/")
	if !strings.Contains(string(body), `id="continue-login" href="`+path+`"`) {
		t.Fatal("local login did not provide a continuation for the same interaction")
	}
	// Model the page starting a separate top-level GET after the form POST ends.
	return origin + path
}
