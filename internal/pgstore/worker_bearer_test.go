package pgstore

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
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

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func assertWorkerBearerFault(t *testing.T, err error, code identity.WorkerRuntimeFault) {
	t.Helper()
	var got identity.WorkerRuntimeFault
	if !errors.As(err, &got) || got != code {
		t.Fatalf("expected worker bearer fault %d: %v", code, err)
	}
}

func TestWorkerBearerInputValidation(t *testing.T) {
	v := WorkerBearerAuthority{}
	for _, token := range []string{"", strings.Repeat("x", 42), strings.Repeat("x", 42) + "=", strings.Repeat("a", 42) + "B"} {
		_, e := v.VerifyWorkerBearer(context.Background(), token, "task-recovery")
		assertWorkerBearerFault(t, e, 401001)
	}
	valid := identity.NewLoginSecret()
	_, e := v.VerifyWorkerBearer(context.Background(), valid, "invalid audience")
	assertWorkerBearerFault(t, e, 401001)
	_, e = v.VerifyWorkerBearer(context.Background(), valid, "task-recovery")
	assertWorkerBearerFault(t, e, 503002)
}

func TestPostgresWorkerBearerAuthority(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "candidate/009_worker_bearer.sql")
	ctx, owner, cfg := openTestPostgres(t, migrations...)
	role := "worker_reader_" + identity.NewLoginSecret()
	quoted := pgx.Identifier{role}.Sanitize()
	if _, e := owner.ExecContext(ctx, "CREATE ROLE "+quoted+" NOLOGIN"); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := owner.ExecContext(ctx, "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); e != nil {
			t.Error(e)
		}
	})
	grant, e := os.ReadFile("../../schema/candidate/grant_worker_bearer.sql")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = owner.ExecContext(ctx, strings.ReplaceAll(string(grant), `:"verifier_role"`, quoted)); e != nil {
		t.Fatal(e)
	}
	cfg.RuntimeParams["role"] = role
	reader := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = reader.Close() })
	var current string
	if e := reader.QueryRowContext(ctx, "SELECT current_user").Scan(&current); e != nil || current != role {
		t.Fatal("not running under restricted verifier role", e)
	}
	v := WorkerBearerAuthority{DB: reader}
	proof := strings.Repeat("A", 43)
	if _, e := owner.ExecContext(ctx, `INSERT INTO identity_auth.worker_holder(certificate_thumbprint,tenant_id,environment_ref,lane_key,worker_ref,not_before,expires_at)
 VALUES($1,'tenant','env','lane','instance',statement_timestamp()-interval '3 minutes',statement_timestamp()+interval '3 minutes')`, proof); e != nil {
		t.Fatal(e)
	}
	provision := func(from, to int) (string, [32]byte) {
		t.Helper()
		token := identity.NewLoginSecret()
		digest, ok := workerBearerDigest(token)
		if !ok {
			t.Fatal("fixture token encoding")
		}
		_, e := owner.ExecContext(ctx, `INSERT INTO identity_auth.worker_bearer(token_digest,audience,certificate_thumbprint,not_before,expires_at)
  VALUES ($1,'worker-delegate',$2,statement_timestamp()+$3::int*interval '1 second',statement_timestamp()+$4::int*interval '1 second')`, digest[:], proof, from, to)
		if e != nil {
			t.Fatal(e)
		}
		return token, digest
	}
	token, digest := provision(-1, 60)
	f, e := v.VerifyWorkerBearer(ctx, token, "worker-delegate")
	if e != nil || !f.Active || f.Subject != "WORKER" || f.Audience != "worker-delegate" || f.Holder != (identity.WorkerHolder{Tenant: "tenant", Environment: "env", Lane: "lane", Instance: "instance", Proof: strings.Repeat("A", 43)}) {
		t.Fatalf("unexpected authority fact: %+v %v", f, e)
	}
	_, e = v.VerifyWorkerBearer(ctx, token, "worker-exchange")
	assertWorkerBearerFault(t, e, 401001)
	_, e = v.VerifyWorkerBearer(ctx, identity.NewLoginSecret(), "worker-delegate")
	assertWorkerBearerFault(t, e, 401001)
	expired, _ := provision(-100, -60)
	_, e = v.VerifyWorkerBearer(ctx, expired, "worker-delegate")
	assertWorkerBearerFault(t, e, 401002)
	future, _ := provision(20, 60)
	_, e = v.VerifyWorkerBearer(ctx, future, "worker-delegate")
	assertWorkerBearerFault(t, e, 401001)
	if _, e := reader.ExecContext(ctx, "UPDATE identity_auth.worker_bearer SET revoked_at=clock_timestamp() WHERE token_digest=$1", digest[:]); e == nil {
		t.Fatal("verifier may not change credential state")
	}
	if _, e := owner.ExecContext(ctx, "UPDATE identity_auth.worker_bearer SET revoked_at=clock_timestamp() WHERE token_digest=$1", digest[:]); e != nil {
		t.Fatal(e)
	}
	_, e = v.VerifyWorkerBearer(ctx, token, "worker-delegate")
	assertWorkerBearerFault(t, e, 401001)
	gateway, e := NewGatewayWorkerHolderAuthority(reader, "model-gateway", "mcp-gateway")
	if e != nil {
		t.Fatal(e)
	}
	if got, e := gateway.ResolveGatewayWorker(ctx, "model-gateway", proof); e != nil || got != f.Holder {
		t.Fatalf("individual bearer withdrawal invalidated holder: %v", e)
	}
	for _, args := range [][2]string{{"worker-delegate", proof}, {"model-gateway", "bad-proof"}, {"mcp-gateway", identity.NewLoginSecret()}} {
		_, e := gateway.ResolveGatewayWorker(ctx, args[0], args[1])
		assertWorkerBearerFault(t, e, 403001)
	}
	if _, e := reader.ExecContext(ctx, "UPDATE identity_auth.worker_holder SET revoked_at=clock_timestamp() WHERE certificate_thumbprint=$1", proof); e == nil {
		t.Fatal("reader could revoke holder")
	}
	active, _ := provision(-1, 60)
	coordination := testWorkerCoordinationRead(t, ctx, owner, v, proof, active)
	verifyWire := testWorkerCoordinationWirePG(t, v, coordination, proof)
	verifyWire(0)
	if _, e := owner.ExecContext(ctx, "UPDATE identity_auth.worker_holder SET revoked_at=clock_timestamp() WHERE certificate_thumbprint=$1", proof); e != nil {
		t.Fatal(e)
	}
	_, e = gateway.ResolveGatewayWorker(ctx, "mcp-gateway", proof)
	assertWorkerBearerFault(t, e, 403001)
	_, e = v.VerifyWorkerBearer(ctx, active, "worker-delegate")
	assertWorkerBearerFault(t, e, 401001)
	_, e = v.VerifyWorkerRuntime(ctx, coordination, proof)
	assertWorkerBearerFault(t, e, 401001)
	verifyWire(401001)
	if _, e := owner.ExecContext(ctx, "UPDATE identity_auth.worker_holder SET revoked_at=NULL WHERE certificate_thumbprint=$1", proof); e == nil {
		t.Fatal("holder resurrected")
	}
	if _, e := owner.ExecContext(ctx, "UPDATE identity_auth.worker_holder SET worker_ref='other' WHERE certificate_thumbprint=$1", proof); e == nil {
		t.Fatal("holder rebound")
	}
	if _, e := owner.ExecContext(ctx, "UPDATE identity_auth.worker_bearer SET revoked_at=NULL WHERE token_digest=$1", digest[:]); e == nil {
		t.Fatal("bearer resurrected")
	}
	for _, tc := range []struct {
		from, to int
		code     identity.WorkerRuntimeFault
	}{{-100, -60, 401002}, {60, 120, 401001}} {
		badProof := identity.NewLoginSecret()
		badToken := identity.NewLoginSecret()
		d, _ := workerBearerDigest(badToken)
		if _, e := owner.ExecContext(ctx, `INSERT INTO identity_auth.worker_holder(certificate_thumbprint,tenant_id,environment_ref,lane_key,worker_ref,not_before,expires_at)
 VALUES($1,'tenant','env','lane','instance',statement_timestamp()+$2::int*interval '1 second',statement_timestamp()+$3::int*interval '1 second')`, badProof, tc.from, tc.to); e != nil {
			t.Fatal(e)
		}
		// Even an incorrectly provisioned currently active bearer cannot extend
		// the holder's validity window; both reads use the actual holder facts.
		if _, e := owner.ExecContext(ctx, `INSERT INTO identity_auth.worker_bearer(token_digest,certificate_thumbprint,audience,not_before,expires_at)
 VALUES($1,$2,'worker-delegate',statement_timestamp()-interval '1 second',statement_timestamp()+interval '1 minute')`, d[:], badProof); e != nil {
			t.Fatal(e)
		}
		_, e := gateway.ResolveGatewayWorker(ctx, "model-gateway", badProof)
		assertWorkerBearerFault(t, e, 403001)
		_, e = v.VerifyWorkerBearer(ctx, badToken, "worker-delegate")
		assertWorkerBearerFault(t, e, tc.code)
	}
	if e := reader.Close(); e != nil {
		t.Fatal(e)
	}
	_, e = gateway.ResolveGatewayWorker(ctx, "model-gateway", proof)
	assertWorkerBearerFault(t, e, 503002)
}

func TestPostgresWorkerCoordinationPilotProcess(t *testing.T) {
	if os.Getenv("IDENTITY_TEST_WORKER_PILOT") != "1" {
		t.Skip("requires an isolated local PostgreSQL cluster with fixture LOGIN roles")
	}
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "candidate/009_worker_bearer.sql")
	ctx, owner, cfg := openTestPostgres(t, migrations...)
	role := "worker_pilot_" + identity.NewLoginSecret()
	quoted := pgx.Identifier{role}.Sanitize()
	if !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("process test requires an isolated trust-authenticated Unix socket")
	}
	if _, err := owner.ExecContext(ctx, "CREATE ROLE "+quoted+" LOGIN"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := owner.ExecContext(ctx, "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
			t.Error(err)
		}
	})
	grant, err := os.ReadFile("../../schema/candidate/grant_worker_bearer.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ExecContext(ctx, strings.ReplaceAll(string(grant), `:"verifier_role"`, quoted)); err != nil {
		t.Fatal(err)
	}
	bearer, proof := identity.NewLoginSecret(), identity.NewLoginSecret()
	digest, _ := workerBearerDigest(bearer)
	seedWorkerPilotFact(t, ctx, owner, digest, proof)
	cfgDSN := func(user string) string {
		u := url.URL{Scheme: "postgres", User: url.User(user), Path: "/" + cfg.Database}
		u.RawQuery = url.Values{
			"host": {cfg.Host}, "port": {strconv.Itoa(int(cfg.Port))}, "sslmode": {"disable"},
		}.Encode()
		return u.String()
	}
	verify := startIdentityCoordinationPilot(t, cfgDSN(role), cfgDSN(cfg.User), bearer, proof)
	verify(0)
	const revoke = `UPDATE identity_auth.worker_holder SET revoked_at=statement_timestamp()
	 WHERE certificate_thumbprint=$1`
	if _, err := owner.ExecContext(ctx, revoke, proof); err != nil {
		t.Fatal(err)
	}
	verify(401001)
}

func seedWorkerPilotFact(t *testing.T, ctx context.Context, db *sql.DB, digest [32]byte, proof string) {
	t.Helper()
	const holder = `INSERT INTO identity_auth.worker_holder
	 (certificate_thumbprint,tenant_id,environment_ref,lane_key,worker_ref,not_before,expires_at)
	 VALUES($1,'tenant','env','lane','instance',statement_timestamp()-interval '1 minute',
	 statement_timestamp()+interval '4 minutes')`
	if _, err := db.ExecContext(ctx, holder, proof); err != nil {
		t.Fatal(err)
	}
	const token = `INSERT INTO identity_auth.worker_bearer
	 (token_digest,audience,certificate_thumbprint,not_before,expires_at)
	 VALUES($1,$2,$3,statement_timestamp()-interval '30 seconds',statement_timestamp()+interval '3 minutes')`
	if _, err := db.ExecContext(ctx, token, digest[:], coordinationAudience, proof); err != nil {
		t.Fatal(err)
	}
}

func startIdentityCoordinationPilot(t *testing.T, dsn, ownerDSN, bearer, proof string) func(int) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "identity-api")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "./cmd/identity-api")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Identity pilot: %v\n%s", err, out)
	}
	client, leaf := testWorkloadCertificate(t, 11)
	// Reuse Go's loopback test server certificate, never a machine or deployment credential.
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	server := certSource.TLS.Certificates[0]
	certSource.Close()
	pin := sha256.Sum256(leaf.Raw)
	serverPEM := pilotPEM("CERTIFICATE", server.Certificate[0])
	clientPEM := pilotPEM("CERTIFICATE", leaf.Raw)
	clientKey := pilotPrivateKey(t, client)
	env := []string{
		"IDENTITY_WORKER_PILOT_TLS_CERT_FILE=" + writePilotFixture(t, dir, "server.pem", serverPEM),
		"IDENTITY_WORKER_PILOT_TLS_KEY_FILE=" +
			writePilotFixture(t, dir, "server-key.pem", pilotPrivateKey(t, server)),
		"IDENTITY_WORKER_PILOT_CLIENT_CA_FILE=" + writePilotFixture(t, dir, "governance.pem", clientPEM),
		"IDENTITY_WORKER_PILOT_CLIENT_CERT_SHA256=" + hex.EncodeToString(pin[:]),
	}
	// This regression must exercise the original mode regardless of the caller environment.
	env = append(env, "IDENTITY_WORKER_EXECUTION_READ_POSTGRES_DSN=")
	args := []string{"-worker-coordination-pilot", "-listen", "127.0.0.1:0"}
	denied := exec.CommandContext(ctx, bin, args...)
	denied.Env = append(append(os.Environ(), env...), "IDENTITY_WORKER_PILOT_POSTGRES_DSN="+ownerDSN)
	out, err := denied.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "dedicated read-only role") {
		t.Fatalf("owner role was not rejected by startup: %v\n%s", err, out)
	}
	origin := listenIdentityPilot(t, bin, args, append(env, "IDENTITY_WORKER_PILOT_POSTGRES_DSN="+dsn))
	assertOnlyWorkerPilotRoutes(t, origin, serverPEM, client)
	return func(code int) {
		t.Helper()
		fixture := struct {
			Origin, CA, Certificate, Key, Bearer, Proof string
			Expected                                    int
		}{origin, serverPEM, clientPEM, clientKey, bearer, proof, code}
		raw, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		path := writePilotFixture(t, t.TempDir(), "coordination.json", string(raw))
		runCoordinationProbes(t, path, code)
	}
}

func assertOnlyWorkerPilotRoutes(t *testing.T, origin, serverPEM string, cert tls.Certificate) {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(serverPEM)) {
		t.Fatal("invalid fixture server CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	for _, path := range []string{"/api/v1/identity/login-providers", "/internal/v1/identity/runtime-delegations"} {
		res, err := client.Get(origin + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("pilot exposed unrelated Identity route %s: HTTP %d", path, res.StatusCode)
		}
	}
}

func pilotPEM(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func pilotPrivateKey(t *testing.T, c tls.Certificate) string {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pilotPEM("PRIVATE KEY", b)
}

func writePilotFixture(t *testing.T, dir, name, value string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func listenIdentityPilot(t *testing.T, bin string, args, env []string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		const prefix = "worker coordination verification pilot listening on "
		scan := bufio.NewScanner(stderr)
		for scan.Scan() {
			_, line, ok := strings.Cut(scan.Text(), prefix)
			if addr, _, separated := strings.Cut(line, ";"); ok && separated {
				ready <- "https://" + addr
			}
		}
		done <- cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("Identity pilot did not stop gracefully")
		}
	})
	select {
	case origin := <-ready:
		return origin
	case err := <-done:
		done <- err
		t.Fatal("Identity pilot exited before listening", err)
	case <-time.After(8 * time.Second):
		t.Fatal("Identity pilot did not start")
	}
	return ""
}

// Exercise the candidate Identity endpoint against the restricted primary DB reader.
// Governance's verified service certificate is distinct from the attested Worker proof.
func testWorkerCoordinationWirePG(t *testing.T, v WorkerBearerAuthority, bearer, proof string) func(int) {
	t.Helper()
	governance, leaf := testWorkloadCertificate(t, 10)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	fingerprint := sha256.Sum256(leaf.Raw)
	h, err := identity.NewWorkerCoordinationVerification(hex.EncodeToString(fingerprint[:]), v)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	key, err := x509.MarshalPKCS8PrivateKey(governance.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	// Pass ephemeral test credentials in a private fixture, never in subprocess arguments or output.
	fixture := struct {
		Origin, CA, Certificate, Key, Bearer, Proof string
		Expected                                    int
	}{
		Origin: s.URL, Bearer: bearer, Proof: proof,
		CA:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})),
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
		Key:         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
	}
	return func(code int) {
		t.Helper()
		fixture.Expected = code
		raw, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "worker-coordination-fixture.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		runCoordinationProbes(t, path, code)
	}
}

func runCoordinationProbes(t *testing.T, path string, code int) {
	t.Helper()
	// 同一套验真事实覆盖历史消费者和目标任务中心，避免把协议迁移误判为已部署。
	for _, tc := range []struct{ name, dir string }{
		{"legacy", "../../../../governance/dashu-governance"},
		{"task", "../../../../task/dashu-task"},
	} {
		t.Run(tc.name+"/"+strconv.Itoa(code), func(t *testing.T) {
			runCoordinationProbe(t, tc.dir, path)
		})
	}
}

func runCoordinationProbe(t *testing.T, dir, path string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-v",
		"-run", "^TestIdentityWorkerRuntimeAgainstIdentityFixture$", "./internal/task-coordinator")
	cmd.Dir = dir
	// 消费方仅使用 HTTPS 测试身份，不获得 Identity 数据库连接配置。
	cmd.Env = append(os.Environ(), "WORKER_COORDINATION_WIRE_FIXTURE="+path, "IDENTITY_TEST_POSTGRES_DSN=")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestIdentityWorkerRuntimeAgainstIdentityFixture") {
		t.Fatalf("cross-process coordination probe failed: %v\n%s", err, out)
	}
}

func testWorkerCoordinationRead(
	t *testing.T, ctx context.Context, owner *sql.DB, v WorkerBearerAuthority, proof, otherAudience string,
) string {
	t.Helper()
	// Seed historical rows explicitly so the cases do not depend on sleeping until expiry.
	provision := func(from, to int) (string, [32]byte) {
		t.Helper()
		token := identity.NewLoginSecret()
		digest, ok := workerBearerDigest(token)
		if !ok {
			t.Fatal("invalid fixture token encoding")
		}
		const insert = `INSERT INTO identity_auth.worker_bearer
		 (token_digest,audience,certificate_thumbprint,not_before,expires_at)
		 VALUES ($1,$2,$3,statement_timestamp()+$4::int*interval '1 second',
		 statement_timestamp()+$5::int*interval '1 second')`
		_, err := owner.ExecContext(ctx, insert, digest[:], coordinationAudience, proof, from, to)
		if err != nil {
			t.Fatal(err)
		}
		return token, digest
	}
	active, _ := provision(-1, 60)
	expired, _ := provision(-100, -60)
	future, _ := provision(30, 60)
	revoked, digest := provision(-1, 60)
	const revoke = `UPDATE identity_auth.worker_bearer SET revoked_at=statement_timestamp() WHERE token_digest=$1`
	if _, err := owner.ExecContext(ctx, revoke, digest[:]); err != nil {
		t.Fatal(err)
	}
	otherProof := identity.NewLoginSecret()
	for _, tc := range []struct {
		name, token, proof string
		want               identity.WorkerRuntimeFault
	}{
		{"active bound credential", active, proof, 0},
		{"wrong certificate", active, otherProof, 401001},
		{"other audience", otherAudience, proof, 401001},
		{"missing certificate", active, "", 401001},
		{"noncanonical certificate", active, strings.Repeat("a", 42) + "B", 401001},
		{"expired bound credential", expired, proof, 401002},
		{"wrong certificate cannot observe expiry", expired, otherProof, 401001},
		{"future credential", future, proof, 401001},
		{"revoked credential", revoked, proof, 401001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fact, err := v.VerifyWorkerRuntime(ctx, tc.token, tc.proof)
			if tc.want != 0 {
				assertWorkerBearerFault(t, err, tc.want)
				if fact != (identity.WorkerBearerFact{}) {
					t.Fatal("denied lookup returned an identity fact")
				}
				return
			}
			want := identity.WorkerHolder{
				Tenant: "tenant", Environment: "env", Lane: "lane", Instance: "instance", Proof: proof,
			}
			if err != nil || !fact.Active || fact.Holder != want || fact.Subject != "WORKER" ||
				fact.Audience != coordinationAudience {
				t.Fatal("active lookup did not return its bound authority fact", err)
			}
		})
	}
	// An existing generic caller cannot skip the proof requirement for a coordination token.
	_, err := v.VerifyWorkerBearer(ctx, active, coordinationAudience)
	assertWorkerBearerFault(t, err, 401001)
	return active
}

func testWorkloadCertificate(t *testing.T, serial int64) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed
}

// Uses a real chain-verified TLS 1.3 request and the actual PostgreSQL readers,
// with separately restricted deployment provisioning and verifier identities.
func TestPostgresWorkerWorkloadLifecycle(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "candidate/009_worker_bearer.sql")
	ctx, owner, cfg := openTestPostgres(t, migrations...)
	newRole := func(prefix, grantFile, variable string) *pgx.ConnConfig {
		t.Helper()
		role := prefix + identity.NewLoginSecret()
		quoted := pgx.Identifier{role}.Sanitize()
		if _, e := owner.ExecContext(ctx, "CREATE ROLE "+quoted+" NOLOGIN"); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if _, e := owner.ExecContext(ctx, "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); e != nil {
				t.Error(e)
			}
		})
		grant, e := os.ReadFile("../../schema/candidate/" + grantFile)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = owner.ExecContext(ctx, strings.ReplaceAll(string(grant), variable, quoted)); e != nil {
			t.Fatal(e)
		}
		c := cfg.Copy()
		c.RuntimeParams["role"] = role
		return c
	}
	provisionDB := stdlib.OpenDB(*newRole("workload_provision_", "grant_worker_provisioner.sql", `:"provisioner_role"`))
	t.Cleanup(func() { _ = provisionDB.Close() })
	readDB := stdlib.OpenDB(*newRole("workload_read_", "grant_worker_bearer.sql", `:"verifier_role"`))
	t.Cleanup(func() { _ = readDB.Close() })
	cert, leaf := testWorkloadCertificate(t, 1)
	other, otherLeaf := testWorkloadCertificate(t, 2)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	roots.AddCert(otherLeaf)
	p, e := NewWorkerWorkloadProvisioner(provisionDB, roots, []string{"issue", "exchange"})
	if e != nil {
		t.Fatal(e)
	}
	scope := identity.WorkerHolder{Tenant: "tenant", Environment: "env", Lane: "lane", Instance: "worker"}
	h, e := p.RegisterHolder(ctx, scope, []*x509.Certificate{leaf})
	if e != nil {
		t.Fatal(e)
	}
	if same, e := p.RegisterHolder(ctx, scope, []*x509.Certificate{leaf}); e != nil || same != h {
		t.Fatalf("registration replay mismatch: %v", e)
	}
	wrong := scope
	wrong.Instance = "other"
	_, e = p.RegisterHolder(ctx, wrong, []*x509.Certificate{leaf})
	assertWorkerBearerFault(t, e, 409001)
	_, foreign := testWorkloadCertificate(t, 3)
	_, e = p.RegisterHolder(ctx, scope, []*x509.Certificate{foreign})
	assertWorkerBearerFault(t, e, 403001)
	from, until := time.Now().Add(-time.Second), time.Now().Add(time.Minute)
	issue, e := NewWorkerServiceBearer()
	if e != nil {
		t.Fatal(e)
	}
	exchange, e := NewWorkerServiceBearer()
	if e != nil {
		t.Fatal(e)
	}
	if e := p.RegisterBearer(ctx, h, "issue", issue, from, until); e != nil {
		t.Fatal(e)
	}
	if e := p.RegisterBearer(ctx, h, "issue", issue, from, until); e != nil {
		t.Fatalf("original bearer replay failed: %v", e)
	}
	assertWorkerBearerFault(t, p.RegisterBearer(ctx, h, "exchange", issue, from, until), 409002)
	assertWorkerBearerFault(t, p.RegisterBearer(ctx, h, "issue", issue, from, until.Add(time.Second)), 409002)
	assertWorkerBearerFault(t, p.RegisterBearer(ctx, h, "unknown", exchange, from, until), 400003)
	if e := p.RegisterBearer(ctx, h, "exchange", exchange, from, until); e != nil {
		t.Fatal(e)
	}
	v := WorkerBearerAuthority{DB: readDB}
	gateway, e := NewGatewayWorkerHolderAuthority(readDB, "models", "tools")
	if e != nil {
		t.Fatal(e)
	}
	mtls, e := identity.NewMTLSWorkerHolderVerifier(v, "issue", "exchange")
	if e != nil {
		t.Fatal(e)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := identity.WorkerIssueOperation
		if r.URL.Path == "/exchange" {
			op = identity.WorkerExchangeOperation
		}
		got, e := mtls.AuthenticateWorker(r.Context(), r, op)
		if e != nil {
			var code identity.WorkerRuntimeFault
			if !errors.As(e, &code) {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(int(code) / 1000)
			return
		}
		if got != h {
			t.Error("unexpected authenticated scope")
		}
		w.WriteHeader(204)
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	request := func(clientCert tls.Certificate, path, token string, want int) {
		t.Helper()
		tr := s.Client().Transport.(*http.Transport).Clone()
		defer tr.CloseIdleConnections()
		tr.TLSClientConfig.Certificates = []tls.Certificate{clientCert}
		r, e := http.NewRequestWithContext(ctx, "POST", s.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Worker-ID", "forged")
		r.Header.Set("X-Forwarded-Client-Cert", h.Proof)
		res, e := (&http.Client{Transport: tr}).Do(r)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("HTTP %d expected %d", res.StatusCode, want)
		}
	}
	request(cert, "/issue", issue, 204)
	request(cert, "/exchange", exchange, 204)
	request(cert, "/issue", exchange, 401)
	request(other, "/issue", issue, 401)
	for _, aud := range []string{"models", "tools"} {
		if got, e := gateway.ResolveGatewayWorker(ctx, aud, h.Proof); e != nil || got != h {
			t.Fatalf("gateway holder read failed: %v", e)
		}
	}
	issueDigest, _ := workerBearerDigest(issue)
	if e := p.RevokeBearer(ctx, issueDigest); e != nil {
		t.Fatal(e)
	}
	if e := p.RevokeBearer(ctx, issueDigest); e != nil {
		t.Fatal(e)
	}
	request(cert, "/issue", issue, 401)
	request(cert, "/exchange", exchange, 204)
	if got, e := gateway.ResolveGatewayWorker(ctx, "models", h.Proof); e != nil || got != h {
		t.Fatalf("bearer-specific withdrawal affected holder: %v", e)
	}
	assertWorkerBearerFault(t, p.RegisterBearer(ctx, h, "issue", issue, from, until), 409002)
	// The provisioner can revoke but cannot mutate assignment or erase history.
	if _, e := provisionDB.ExecContext(ctx, "UPDATE identity_auth.worker_holder SET worker_ref='other' WHERE certificate_thumbprint=$1", h.Proof); e == nil {
		t.Fatal("provisioner may rebind scope")
	}
	if _, e := provisionDB.ExecContext(ctx, "DELETE FROM identity_auth.worker_bearer WHERE certificate_thumbprint=$1", h.Proof); e == nil {
		t.Fatal("provisioner may erase bearer facts")
	}
	if e := p.RevokeHolder(ctx, h.Proof); e != nil {
		t.Fatal(e)
	}
	if e := p.RevokeHolder(ctx, h.Proof); e != nil {
		t.Fatal(e)
	}
	request(cert, "/issue", issue, 401)
	request(cert, "/exchange", exchange, 401)
	_, e = gateway.ResolveGatewayWorker(ctx, "models", h.Proof)
	assertWorkerBearerFault(t, e, 403001)
	_, e = p.RegisterHolder(ctx, scope, []*x509.Certificate{leaf})
	assertWorkerBearerFault(t, e, 409001)
	newToken, e := NewWorkerServiceBearer()
	if e != nil {
		t.Fatal(e)
	}
	assertWorkerBearerFault(t, p.RegisterBearer(ctx, h, "issue", newToken, from, until), 403001)
	if _, e := provisionDB.ExecContext(ctx, "UPDATE identity_auth.worker_holder SET revoked_at=NULL WHERE certificate_thumbprint=$1", h.Proof); e == nil {
		t.Fatal("revoked holder revived")
	}
	// Certificate rotation establishes a new binding; old proof remains revoked.
	rotated, e := p.RegisterHolder(ctx, scope, []*x509.Certificate{otherLeaf})
	if e != nil || rotated.Proof == h.Proof {
		t.Fatalf("rotation failed: %v", e)
	}
	if e := p.RegisterBearer(ctx, rotated, "issue", newToken, from, until); e != nil {
		t.Fatal(e)
	}
	if got, e := gateway.ResolveGatewayWorker(ctx, "models", rotated.Proof); e != nil || got != rotated {
		t.Fatalf("rotated holder read failed: %v", e)
	}
	_, e = gateway.ResolveGatewayWorker(ctx, "models", h.Proof)
	assertWorkerBearerFault(t, e, 403001)
	// Independent database connections race a new service bearer registration
	// against terminal holder withdrawal. Either commit order must reject all
	// subsequent authentication and any re-registration of the old proof.
	racingToken, e := NewWorkerServiceBearer()
	if e != nil {
		t.Fatal(e)
	}
	start := make(chan struct{})
	registered, revoked := make(chan error, 1), make(chan error, 1)
	go func() { <-start; registered <- p.RegisterBearer(ctx, rotated, "exchange", racingToken, from, until) }()
	go func() { <-start; revoked <- p.RevokeHolder(ctx, rotated.Proof) }()
	close(start)
	if e := <-revoked; e != nil {
		t.Fatal(e)
	}
	if e := <-registered; e != nil && e != identity.WorkerRuntimeFault(403001) {
		t.Fatalf("unexpected registration race result: %v", e)
	}
	_, e = gateway.ResolveGatewayWorker(ctx, "models", rotated.Proof)
	assertWorkerBearerFault(t, e, 403001)
	_, e = v.VerifyWorkerBearer(ctx, newToken, "issue")
	assertWorkerBearerFault(t, e, 401001)
	_, e = v.VerifyWorkerBearer(ctx, racingToken, "exchange")
	assertWorkerBearerFault(t, e, 401001)
}
