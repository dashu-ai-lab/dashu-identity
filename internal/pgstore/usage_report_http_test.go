package pgstore

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

const reportIssuePath = "/usage-report-credentials"
const reportVerifyPath = "/usage-report-credential-verifications"

// 由真实会话库和 TLS 对端完成全套签发、验签与撤销，不需要预置账号或手持凭据。
func TestPostgresUsageReportCredentialsHTTPS(t *testing.T) {
	ctx, db, store := passwordFixture(t, "candidate/015_internal_employee_directory.sql",
		"candidate/016_internal_account_provisioning.sql")
	const enroll = `SELECT identity_auth.put_internal_employee('tenant','usage-employee',0,true,'admin','test')`
	if _, err := db.ExecContext(ctx, enroll); err != nil {
		t.Fatal(err)
	}
	store.employee = InternalEmployeeAuthority
	password := []byte(fixturePlatformPassword)
	defer clear(password)
	if err := ProvisionInternalAccount(ctx, db, "tenant", "usage-employee", "usage-account", "reporter", "admin",
		"isolated report account", password); err != nil {
		t.Fatal(err)
	}
	server, control, governance := reportSessionServer(t, store)
	signer := passwordHTTPSProofSigner(t)
	body := map[string]string{"tenant_id": "tenant", "account": "reporter", "password": fixturePlatformPassword}
	session := callPasswordHTTPS(t, server, signer, http.MethodPost, identity.Public+"/password-sessions",
		identity.NewLoginSecret(), "", body, http.StatusOK)
	issue := map[string]string{"access_token": session.AccessToken, "audience": identity.UsageReportAudience}
	postReportProof(t, server, governance, reportIssuePath, issue, 403)
	grant := postReportProof(t, server, control, reportIssuePath, issue, 200)
	proof := map[string]string{"audience": identity.UsageReportAudience,
		"service_token": grant["service_token"], "delegation": grant["delegation"]}
	postReportProof(t, server, control, reportVerifyPath, proof, 403)
	result := postReportProof(t, server, governance, reportVerifyPath, proof, 200)
	if len(result) != 4 || result["employee_id"] != "usage-employee" || result["tenant_id"] != "tenant" ||
		result["environment_ref"] != "test" || result["audience"] != identity.UsageReportAudience {
		t.Fatal("unexpected report verification projection")
	}
	proof["audience"] = identity.TaskBFFAudience
	postReportProof(t, server, governance, reportVerifyPath, proof, 403)
	proof["audience"] = identity.UsageReportAudience
	callPasswordHTTPS(t, server, signer, http.MethodDelete, identity.Public+"/sessions/"+session.SessionID,
		identity.NewLoginSecret(), session.AccessToken, nil, http.StatusOK)
	postReportProof(t, server, governance, reportVerifyPath, proof, 403)
}

func reportSessionServer(t *testing.T, store *PasswordSessions) (*httptest.Server, *http.Client, *http.Client) {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	origin := "https://" + s.Listener.Addr().String()
	ops, err := identity.SessionOperations(store, origin)
	if err != nil {
		t.Fatal(err)
	}
	ops[identity.PasswordSessionOperation], err = identity.NewPasswordSessionHandler(store, identity.DPoPVerifier{}, origin)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	cDER, cKey, cPin := testPeerCertificate(t, 101, pool)
	gDER, gKey, gPin := testPeerCertificate(t, 102, pool)
	opts, err := identity.WithUsageReportCredentials(identity.Options{Operations: ops}, store,
		digest("isolated-usage-report-key"), cPin, gPin)
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Handler = identity.NewHandler(opts)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	s.StartTLS()
	t.Cleanup(s.Close)
	client := func(cert tls.Certificate) *http.Client {
		roots := x509.NewCertPool()
		roots.AddCert(s.Certificate())
		tx := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13,
			RootCAs: roots, Certificates: []tls.Certificate{cert}}}
		t.Cleanup(tx.CloseIdleConnections)
		return &http.Client{Transport: tx, Timeout: 5 * time.Second}
	}
	return s, client(tls.Certificate{Certificate: [][]byte{cDER}, PrivateKey: cKey}),
		client(tls.Certificate{Certificate: [][]byte{gDER}, PrivateKey: gKey})
}

func postReportProof(t *testing.T, srv *httptest.Server, client *http.Client, path string,
	input map[string]string, want int) map[string]string {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Post(srv.URL+identity.Internal+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var response struct{ Data map[string]string }
	if res.StatusCode != want || json.NewDecoder(res.Body).Decode(&response) != nil ||
		res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("report credential route %s: status=%d want=%d", path, res.StatusCode, want)
	}
	return response.Data
}
