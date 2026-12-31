package pgstore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

const pgDebugWorkflow = "10000000-0000-4000-8000-000000000001"
const pgDebugVersion = "10000000-0000-4000-8000-000000000002"

func pgDebugClient(t *testing.T, server *httptest.Server, der []byte, key *ecdsa.PrivateKey) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func pgDebugServer(t *testing.T, store *PasswordSessions) (string, *http.Client, *http.Client, *http.Client) {
	t.Helper()
	bff, err := identity.NewTaskBFF(store, digest("workflow-debug-pg-bff"))
	if err != nil {
		t.Fatal(err)
	}
	debug, err := identity.NewWorkflowDebugCredentials(bff, digest("workflow-debug-pg-key"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	controlDER, controlKey, controlPin := testPeerCertificate(t, 71, pool)
	govDER, govKey, govPin := testPeerCertificate(t, 72, pool)
	defDER, defKey, defPin := testPeerCertificate(t, 73, pool)
	issue, err := identity.PinnedServicePeer(controlPin, identity.TaskBFFIssue)
	if err != nil {
		t.Fatal(err)
	}
	opts := identity.Options{Operations: map[string]http.Handler{identity.TaskBFFIssue: bff.Handler(true)},
		Internal: issue}
	if err = debug.Attach(&opts, govPin, defPin); err != nil {
		t.Fatal(err)
	}
	object, err := identity.NewWorkflowDebugObjectCredentials(debug, digest("workflow-debug-object-pg-key"))
	if err != nil {
		t.Fatal(err)
	}
	if err = object.Attach(&opts, defPin, govPin); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(identity.NewHandler(opts))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL, pgDebugClient(t, server, controlDER, controlKey), pgDebugClient(t, server, govDER, govKey),
		pgDebugClient(t, server, defDER, defKey)
}

func pgDebugPost(t *testing.T, c *http.Client, origin, path string, data map[string]string,
	want int) map[string]string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(origin+identity.Internal+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var envelope struct{ Data map[string]string }
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil || resp.StatusCode != want ||
		(want != 200 && envelope.Data != nil) {
		t.Fatalf("debug authority status=%d want=%d decode=%v", resp.StatusCode, want, err)
	}
	return envelope.Data
}

func pgDebugExchange(t *testing.T, origin, access string, bff, gov *http.Client) (
	map[string]string, map[string]string) {
	t.Helper()
	original := pgDebugPost(t, bff, origin, "/task-bff-credentials",
		map[string]string{"audience": identity.TaskBFFAudience, "access_token": access}, 200)
	issue := map[string]string{"audience": identity.WorkflowDebugAudience, "workflow_id": pgDebugWorkflow,
		"version_id": pgDebugVersion, "service_token": original["service_token"], "delegation": original["delegation"]}
	token := pgDebugPost(t, gov, origin, "/workflow-debug-credentials", issue, 200)["credential"]
	verify := map[string]string{"audience": identity.WorkflowDebugAudience, "workflow_id": pgDebugWorkflow,
		"version_id": pgDebugVersion, "credential": token}
	return issue, verify
}

const pgObjectIssuePath = "/workflow-debug-object-credentials"
const pgObjectVerifyPath = "/workflow-debug-object-credential-verifications"

func pgObjectExchange(t *testing.T, origin, original string, def, gov *http.Client) (map[string]string, map[string]string) {
	t.Helper()
	issue := map[string]string{"audience": identity.WorkflowDebugObjectAudience, "credential": original,
		"workflow_id": pgDebugWorkflow, "version_id": pgDebugVersion}
	token := pgDebugPost(t, def, origin, pgObjectIssuePath, issue, 200)["credential"]
	verify := map[string]string{"audience": identity.WorkflowDebugObjectAudience, "credential": token}
	actor := pgDebugPost(t, gov, origin, pgObjectVerifyPath, verify, 200)
	if actor["employee_id"] != "employee3" || actor["tenant_id"] != "tenant" || actor["version_id"] != pgDebugVersion ||
		actor["action"] != "DEBUG_VERSION_READ" || actor["service"] != "workflow-definition" || token == original {
		t.Fatal("wrong object authorization identity")
	}
	return issue, verify
}

// 真实数据库、内部员工权威及 TLS 证书均由隔离夹具创建。
// 核验刷新或登出失效的既有委托，不用直接插入已授权的凭据替代登录及交换流程。
func TestPostgresDebugCredentialSessionRevocation(t *testing.T) {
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
		"DEBUG test enrollment", password); err != nil {
		t.Fatal(err)
	}
	login := passwordInput("carol", fixturePlatformPassword)
	first, err := store.AuthenticatePassword(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	origin, bff, gov, def := pgDebugServer(t, store)
	issue, verify := pgDebugExchange(t, origin, first.AccessToken, bff, gov)
	const verifyPath = "/workflow-debug-credential-verifications"
	const issuePath = "/workflow-debug-credentials"
	actor := pgDebugPost(t, def, origin, verifyPath, verify, 200)
	if actor["employee_id"] != "employee3" || actor["tenant_id"] != "tenant" || actor["version_id"] != pgDebugVersion {
		t.Fatal("wrong verified actor or version")
	}
	for _, tc := range []struct {
		name, path string
		client     *http.Client
		body       map[string]string
	}{
		{"控制面不能签发", issuePath, bff, issue},
		{"治理不能验真", verifyPath, gov, verify},
		{"定义服务不能签发", issuePath, def, issue},
	} {
		t.Run(tc.name, func(t *testing.T) { pgDebugPost(t, tc.client, origin, tc.path, tc.body, 403) })
	}
	verify["version_id"] = pgDebugWorkflow
	pgDebugPost(t, def, origin, verifyPath, verify, 401)
	verify["version_id"] = pgDebugVersion
	objectIssue, objectVerify := pgObjectExchange(t, origin, verify["credential"], def, gov)
	pgDebugPost(t, gov, origin, pgObjectIssuePath, objectIssue, 403)
	pgDebugPost(t, def, origin, pgObjectVerifyPath, objectVerify, 403)
	pgDebugPost(t, bff, origin, pgObjectIssuePath, objectIssue, 403)
	objectIssue["version_id"] = pgDebugWorkflow
	pgDebugPost(t, def, origin, pgObjectIssuePath, objectIssue, 401)
	objectIssue["version_id"] = pgDebugVersion
	renewed, err := store.RenewSession(ctx, identity.SessionRenewalInput{SessionID: first.SessionID,
		RefreshToken: first.RefreshToken, IdempotencyKey: identity.NewLoginSecret(), Proof: retryPassword(login).Proof})
	if err != nil {
		t.Fatal(err)
	}
	pgDebugPost(t, def, origin, verifyPath, verify, 403)
	pgDebugPost(t, gov, origin, issuePath, issue, 403)
	pgDebugPost(t, def, origin, pgObjectIssuePath, objectIssue, 403)
	pgDebugPost(t, gov, origin, pgObjectVerifyPath, objectVerify, 403)
	issue, verify = pgDebugExchange(t, origin, renewed.AccessToken, bff, gov)
	pgDebugPost(t, def, origin, verifyPath, verify, 200)
	objectIssue, objectVerify = pgObjectExchange(t, origin, verify["credential"], def, gov)
	if _, err := store.RevokeSession(ctx, renewed.SessionID, renewed.AccessToken, identity.NewLoginSecret(),
		retryPassword(login).Proof); err != nil {
		t.Fatal(err)
	}
	pgDebugPost(t, def, origin, verifyPath, verify, 403)
	pgDebugPost(t, gov, origin, issuePath, issue, 403)
	pgDebugPost(t, def, origin, pgObjectIssuePath, objectIssue, 403)
	pgDebugPost(t, gov, origin, pgObjectVerifyPath, objectVerify, 403)
}
