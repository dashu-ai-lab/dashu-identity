package pgstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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

func TestPostgresWorkerExecutionRead(t *testing.T) {
	var probe, identityBin string
	issueWire := os.Getenv("IDENTITY_TEST_WORKER_ISSUE_WIRE") == "1"
	taskWire := issueWire || os.Getenv("IDENTITY_TEST_WORKER_TASK_READ_WIRE") == "1"
	if taskWire || os.Getenv("IDENTITY_TEST_WORKER_READ_WIRE") == "1" {
		probe = filepath.Join(t.TempDir(), "worker-read-probe")
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "test", "-c", "-o", probe, "./internal/task-coordinator")
		cmd.Dir = "../../../../governance/dashu-governance"
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build Governance probe: %v\n%s", err, out)
		}
		identityBin = filepath.Join(t.TempDir(), "identity-api")
		build := exec.CommandContext(ctx, "go", "build", "-o", identityBin, "./cmd/identity-api")
		build.Dir = "../.."
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build Identity pilot: %v\n%s", err, out)
		}
	}
	migrations := append(append([]string(nil), pilotSchemaMigrations...),
		"candidate/009_worker_bearer.sql", "candidate/020_worker_execution_read.sql")
	if issueWire {
		migrations = append(migrations, "008_internal_accounts.sql", "candidate/008_runtime_facts.sql",
			"candidate/011_task_login_origin.sql", "candidate/019_worker_delegation_issue.sql")
	}
	ctx, owner, cfg := openTestPostgres(t, migrations...)
	if probe != "" && (!filepath.IsAbs(cfg.Host) || cfg.Password != "") {
		t.Fatal("process test requires an isolated trust-authenticated Unix socket")
	}
	writer, reader, legacyReader := executionReadRoles(t, ctx, owner, cfg, probe != "")
	readerCert, readerLeaf := testWorkloadCertificate(t, 201)
	_, holderLeaf := testWorkloadCertificate(t, 202)
	proof := func(cert *x509.Certificate) string {
		d := sha256.Sum256(cert.Raw)
		return base64.RawURLEncoding.EncodeToString(d[:])
	}
	h := identity.WorkerHolder{Tenant: "tenant", Environment: "env", Lane: "lane", Instance: "worker", Proof: proof(holderLeaf)}
	c := identity.WorkerClaim{Task: "task", Attempt: "attempt", Claim: "claim", Epoch: 4}
	if _, err := owner.ExecContext(ctx, `INSERT INTO identity_auth.worker_holder VALUES
 ($1,$2,$3,$4,$5,now()-interval '1 minute',now()+interval '25 seconds',NULL)`,
		h.Proof, h.Tenant, h.Environment, h.Lane, h.Instance); err != nil {
		t.Fatal(err)
	}
	issuer, err := NewWorkerExecutionReadIssuer(writer, readerCert)
	if err != nil {
		t.Fatal(err)
	}
	verifier := WorkerExecutionReadVerifier{DB: reader}
	a := identity.WorkerTaskRecovery
	token, err := issuer.WorkerReadBearer(ctx, a, h, c)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := verifier.VerifyWorkerExecutionRead(ctx, token, proof(readerLeaf), a, c); err != nil || got != h {
		t.Fatal(got, err)
	}
	wrong := c
	wrong.Epoch++
	for _, tc := range []struct {
		a     identity.WorkerReadAudience
		c     identity.WorkerClaim
		proof string
	}{
		{identity.WorkerRuntimeRead, c, proof(readerLeaf)}, {a, wrong, proof(readerLeaf)},
		{a, c, h.Proof}, {"workerRuntime", c, proof(readerLeaf)},
	} {
		got, err := verifier.VerifyWorkerExecutionRead(ctx, token, tc.proof, tc.a, tc.c)
		assertWorkerBearerFault(t, err, 401001)
		if got != (identity.WorkerHolder{}) {
			t.Fatal("invalid read returned a holder")
		}
	}
	wrongHolder := h
	wrongHolder.Instance = "other"
	if got, err := issuer.WorkerReadBearer(ctx, a, wrongHolder, c); got != "" || err != identity.WorkerRuntimeFault(403001) {
		t.Fatal("mismatched scope issued a credential", err)
	}
	digest, _ := workerBearerDigest(token)
	var bounded bool
	if err := reader.QueryRowContext(ctx, `SELECT r.expires_at<=h.expires_at AND
 r.expires_at<=r.issued_at+interval '30 seconds' AND r.token_digest=$1
 FROM identity_auth.worker_execution_read r JOIN identity_auth.worker_holder h
 ON r.holder_proof=h.certificate_thumbprint`, digest[:]).Scan(&bounded); err != nil || !bounded {
		t.Fatal("credential exceeded holder deadline or did not store only digest", err)
	}
	for _, op := range []struct {
		db *sql.DB
		q  string
	}{
		{writer, `SELECT token_digest FROM identity_auth.worker_execution_read`},
		{writer, `DELETE FROM identity_auth.worker_execution_read`},
		{reader, `UPDATE identity_auth.worker_execution_read SET epoch=2`},
		{reader, `DELETE FROM identity_auth.worker_execution_read`},
		{reader, `INSERT INTO identity_auth.worker_execution_read SELECT * FROM identity_auth.worker_execution_read`},
	} {
		if _, err := op.db.ExecContext(ctx, op.q); err == nil {
			t.Fatal("unexpected runtime permission", op.q)
		}
	}
	_, err = (WorkerBearerAuthority{DB: owner}).VerifyWorkerBearer(ctx, token, string(a))
	assertWorkerBearerFault(t, err, 401001)
	testExecutionReadTransport(t, ctx, writer, verifier, readerCert, readerLeaf, h, c)
	if probe != "" {
		origin, ca, peer, wrongPeer := startExecutionReadPilot(t, ctx, identityBin, cfg, writer, reader, legacyReader)
		testExecutionReadOnline(t, ctx, probe, issuer, origin, ca, peer, wrongPeer, readerCert, h, c)
		if taskWire {
			var delegation *executionDelegationFixture
			claimHolder := h
			if issueWire {
				// Separate immutable holder and target-authority TLS identities in the managed session scope.
				holderCert, holderLeaf := testWorkloadCertificate(t, 206)
				claimHolder.Environment, claimHolder.Proof = "test", proof(holderLeaf)
				_, err := owner.ExecContext(ctx, `INSERT INTO identity_auth.worker_holder VALUES
				 ($1,$2,$3,$4,$5,now()-interval '1 minute',now()+interval '2 minutes',NULL)`,
					claimHolder.Proof, claimHolder.Tenant, claimHolder.Environment, claimHolder.Lane, claimHolder.Instance)
				mustOrigin(t, err)
				targetCert, _ := testWorkloadCertificate(t, 205)
				delegation = &executionDelegationFixture{owner, legacyReader, holderCert, holderLeaf, targetCert}
			}
			testPersistentExecutionRead(t, ctx, probe, issuer, origin, ca, peer, readerCert, claimHolder, delegation)
		}
	}
	if _, err := owner.ExecContext(ctx, `UPDATE identity_auth.worker_execution_read
 SET issued_at=now()-interval '20 seconds',expires_at=now()-interval '1 second' WHERE token_digest=$1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	_, err = verifier.VerifyWorkerExecutionRead(ctx, token, proof(readerLeaf), a, c)
	assertWorkerBearerFault(t, err, 401001)
	token, err = issuer.WorkerReadBearer(ctx, a, h, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ExecContext(ctx, `UPDATE identity_auth.worker_holder SET revoked_at=now()`); err != nil {
		t.Fatal(err)
	}
	_, err = verifier.VerifyWorkerExecutionRead(ctx, token, proof(readerLeaf), a, c)
	assertWorkerBearerFault(t, err, 401001)
	_, err = issuer.WorkerReadBearer(ctx, a, h, c)
	assertWorkerBearerFault(t, err, 403001)
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = verifier.VerifyWorkerExecutionRead(ctx, token, proof(readerLeaf), a, c)
	assertWorkerBearerFault(t, err, 503002)
}

func startExecutionReadPilot(t *testing.T, ctx context.Context, bin string, cfg *pgx.ConnConfig,
	writer, reader, legacy *sql.DB,
) (string, string, tls.Certificate, tls.Certificate) {
	t.Helper()
	role := func(db *sql.DB) string {
		t.Helper()
		var name string
		if err := db.QueryRowContext(ctx, "SELECT current_user").Scan(&name); err != nil {
			t.Fatal(err)
		}
		return name
	}
	dsn := func(user string) string {
		u := url.URL{Scheme: "postgres", User: url.User(user), Path: "/" + cfg.Database}
		u.RawQuery = url.Values{"host": {cfg.Host}, "port": {strconv.Itoa(int(cfg.Port))}, "sslmode": {"disable"}}.Encode()
		return u.String()
	}
	dir := t.TempDir()
	peer, leaf := testWorkloadCertificate(t, 203)
	wrongPeer, other := testWorkloadCertificate(t, 204)
	source := httptest.NewTLSServer(http.NotFoundHandler())
	serverCert := source.TLS.Certificates[0]
	source.Close()
	ca := pilotPEM("CERTIFICATE", serverCert.Certificate[0])
	fp := sha256.Sum256(leaf.Raw)
	env := []string{
		"IDENTITY_WORKER_PILOT_TLS_CERT_FILE=" + writePilotFixture(t, dir, "server.pem", ca),
		"IDENTITY_WORKER_PILOT_TLS_KEY_FILE=" + writePilotFixture(t, dir, "server-key.pem", pilotPrivateKey(t, serverCert)),
		"IDENTITY_WORKER_PILOT_CLIENT_CA_FILE=" + writePilotFixture(t, dir, "peers.pem", pilotPEM("CERTIFICATE", leaf.Raw)+pilotPEM("CERTIFICATE", other.Raw)),
		"IDENTITY_WORKER_PILOT_CLIENT_CERT_SHA256=" + hex.EncodeToString(fp[:]),
		"IDENTITY_WORKER_PILOT_POSTGRES_DSN=" + dsn(role(legacy)),
	}
	args := []string{"-worker-coordination-pilot", "-listen", "127.0.0.1:0"}
	for _, user := range []string{cfg.User, role(writer)} {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = append(append(os.Environ(), env...), "IDENTITY_WORKER_EXECUTION_READ_POSTGRES_DSN="+dsn(user))
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "dedicated read-only role") {
			t.Fatalf("non-verifier role was not rejected: %v\n%s", err, out)
		}
	}
	origin := listenIdentityPilot(t, bin, args, append(env, "IDENTITY_WORKER_EXECUTION_READ_POSTGRES_DSN="+dsn(role(reader))))
	assertOnlyWorkerPilotRoutes(t, origin, ca, peer)
	return origin, ca, peer, wrongPeer
}

func testExecutionReadOnline(t *testing.T, ctx context.Context, probe string, issuer *WorkerExecutionReadIssuer,
	origin, ca string, peer, wrongPeer, reader tls.Certificate, h identity.WorkerHolder, claim identity.WorkerClaim,
) {
	t.Helper()
	mint := func(a identity.WorkerReadAudience) string {
		t.Helper()
		token, err := issuer.WorkerReadBearer(ctx, a, h, claim)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	fixture := struct {
		Origin, CA, Certificate, Key, Proof, Recovery, Runtime   string
		WrongCertificate, WrongKey, ReaderCertificate, ReaderKey string
		Binding                                                  identity.WorkerClaim
	}{origin, ca,
		pilotPEM("CERTIFICATE", peer.Certificate[0]), pilotPrivateKey(t, peer),
		issuer.proof, mint(identity.WorkerTaskRecovery), mint(identity.WorkerRuntimeRead),
		pilotPEM("CERTIFICATE", wrongPeer.Certificate[0]), pilotPrivateKey(t, wrongPeer),
		pilotPEM("CERTIFICATE", reader.Certificate[0]), pilotPrivateKey(t, reader), claim}
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "worker-read-fixture.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, probe, "-test.run=^TestWorkerExecutionReadAgainstIdentityFixture$", "-test.v")
	cmd.Env = append(os.Environ(), "WORKER_EXECUTION_READ_WIRE_FIXTURE="+path,
		"IDENTITY_TEST_POSTGRES_DSN=", "TASK_TEST_POSTGRES_DSN=")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestWorkerExecutionReadAgainstIdentityFixture") {
		t.Fatalf("Governance online read probe failed: %v\n%s", err, out)
	}
	t.Log("Governance test process verified both audiences against Identity PostgreSQL via mTLS")
}

func testPersistentExecutionRead(t *testing.T, ctx context.Context, probe string, issuer *WorkerExecutionReadIssuer,
	origin, ca string, peer, reader tls.Certificate, h identity.WorkerHolder, delegation *executionDelegationFixture,
) {
	t.Helper()
	fixture := struct {
		Origin, CA, Certificate, Key, ReaderCertificate string
		TargetCertificate, HolderProof                  string
	}{Origin: origin, CA: ca, Certificate: pilotPEM("CERTIFICATE", peer.Certificate[0]), Key: pilotPrivateKey(t, peer),
		ReaderCertificate: pilotPEM("CERTIFICATE", reader.Certificate[0]),
	}
	if delegation != nil {
		fixture.TargetCertificate = pilotPEM("CERTIFICATE", delegation.targetCert.Certificate[0])
		fixture.HolderProof = h.Proof
	}
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := writePilotFixture(t, t.TempDir(), "persistent-execution-read.json", string(raw))
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readPipe.Close()
	defer writePipe.Close()
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, probe, "-test.run=^TestPostgresExecutionReadAgainstIdentityProcess$", "-test.v")
	cmd.Dir = "../../../../governance/dashu-governance/internal/task-coordinator"
	cmd.Env = append(os.Environ(), "WORKER_TASK_EXECUTION_READ_FIXTURE="+path,
		"IDENTITY_TEST_POSTGRES_DSN=", "TASK_TEST_POSTGRES_DSN="+os.Getenv("IDENTITY_TEST_POSTGRES_DSN"))
	cmd.ExtraFiles = []*os.File{writePipe}
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	control, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = writePipe.Close()
	t.Cleanup(func() {
		cancel()
		_ = control.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	})
	dec, enc := json.NewDecoder(readPipe), json.NewEncoder(control)
	var ready struct {
		Origin, CA, Employee string
		Claim                struct {
			identity.WorkerClaim
			Expires   time.Time `json:"expires_at"`
			Bootstrap string    `json:"delegation_ref"`
		}
		Config identity.WorkerRef
	}
	if err := dec.Decode(&ready); err != nil {
		_ = cmd.Wait()
		t.Fatalf("Governance did not persist a claim: %v\n%s", err, logs.String())
	}
	tasks, err := NewPostgresGovernanceWorkerTasks(issuer.db, ready.Origin, []byte(ready.CA), reader)
	if err != nil {
		t.Fatal(err)
	}
	claim := ready.Claim.WorkerClaim
	got, err := tasks.ResolveWorkerTask(ctx, h, claim)
	if err != nil || got.Fence.WorkerClaim != claim || got.Fence.Config != ready.Config ||
		got.Bootstrap == "" || got.Bootstrap != ready.Claim.Bootstrap || !got.Expires.Equal(ready.Claim.Expires) ||
		got.Employee != ready.Employee || got.Mode != "BACKGROUND" || got.Model.ID != "model" ||
		len(got.MCPResources) != 0 {
		t.Fatalf("did not read back the persisted execution binding/config: %v", err)
	}
	command := func(send, want string) {
		t.Helper()
		mustOrigin(t, enc.Encode(send))
		var reply string
		if err := dec.Decode(&reply); err != nil || reply != want {
			t.Fatalf("Governance did not acknowledge %s: %v", send, err)
		}
	}
	var checkCancelled func()
	if delegation != nil {
		checkCancelled = delegation.exercise(t, ctx, h, got, tasks, ready.Origin, ready.CA, command)
	}
	command("cancel", "cancelled")
	_, err = tasks.ResolveWorkerTask(ctx, h, claim)
	assertWorkerBearerFault(t, err, 409001)
	if checkCancelled != nil {
		checkCancelled()
	}
	if err := enc.Encode("done"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil || !strings.Contains(logs.String(), "--- PASS: TestPostgresExecutionReadAgainstIdentityProcess") {
		t.Fatalf("persistent readback probe failed: %v\n%s", err, logs.String())
	}
	t.Log("actual Identity client read a persisted Governance claim and locked Harness configuration; cancellation prevented readback")
}

type executionDelegationFixture struct {
	owner, bearerReader *sql.DB
	holderCert          tls.Certificate
	holderLeaf          *x509.Certificate
	targetCert          tls.Certificate
}

func (f *executionDelegationFixture) exercise(t *testing.T, ctx context.Context, h identity.WorkerHolder,
	task identity.CurrentWorkerTask, tasks *identity.GovernanceWorkerTasks, origin, ca string, command func(string, string),
) func() {
	t.Helper()
	const (
		issueAud     = "worker-delegate"
		exchangeAud  = "worker-exchange"
		modelAud     = "model"
		issuePath    = identity.Internal + "/runtime-delegations"
		exchangePath = identity.Internal + "/gateway-token-exchanges"
		issueKey     = "persistent-issue-0001"
		exchangeKey  = "persistent-exchange-0001"
		renewKey     = "persistent-renew-0001"
	)
	if task.Employee != "employee" || task.Tenant != h.Tenant {
		t.Fatal("claim was not created in the managed session fixture scope")
	}
	method := identity.AuthMethod{Method: "wecom", ConnectionID: "corp"}
	mustOrigin(t, originPolicyWriter(t, ctx, f.owner)(h.Tenant, 0, method))
	sessionStore, session := newOriginSession(t, ctx, f.owner, h.Tenant, method.ConnectionID, "corp1")
	bearer := func(audience string) string {
		t.Helper()
		token := identity.NewLoginSecret()
		d, ok := workerBearerDigest(token)
		if !ok {
			t.Fatal("fixture bearer encoding is invalid")
		}
		_, err := f.owner.ExecContext(ctx, `INSERT INTO identity_auth.worker_bearer
		 (token_digest,audience,certificate_thumbprint,not_before,expires_at)
		 VALUES ($1,$2,$3,now()-interval '1 minute',now()+interval '1 minute')`, d[:], audience, h.Proof)
		mustOrigin(t, err)
		return token
	}
	issueBearer, exchangeBearer := bearer(issueAud), bearer(exchangeAud)
	holder, err := identity.NewMTLSWorkerHolderVerifier(WorkerBearerAuthority{DB: f.bearerReader}, issueAud, exchangeAud)
	mustOrigin(t, err)
	policy, err := identity.NewGovernanceWorkerExecutionPolicy(origin, []byte(ca), f.targetCert, modelAud)
	mustOrigin(t, err)
	// Isolated candidate store: these connections do not establish production role grants.
	issuer, err := NewWorkerDelegationIssuer(f.owner, modelAud, time.Minute)
	mustOrigin(t, err)
	resolver := WorkerRuntimeResolver{Facts: RuntimeFacts{DB: f.owner}, ModelAudience: modelAud, MCPAudience: "mcp-unused"}
	const ttl = 20 * time.Second
	credentials, err := NewWorkerCredentialIssuer(resolver, digest(identity.NewLoginSecret()), ttl)
	mustOrigin(t, err)
	handler, err := identity.NewWorkerRuntimeHandler(identity.WorkerAuthorityChain{Holder: holder, Tasks: tasks,
		Policy: policy, Delegations: issuer, Resolver: resolver, Credentials: credentials}, ttl)
	mustOrigin(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(f.holderLeaf)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{f.holderCert}
	post := func(path, key, token string, payload any, code int, dest any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		mustOrigin(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, bytes.NewReader(raw))
		mustOrigin(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("X-Request-ID", "persistent-delegation-wire")
		res, err := client.Do(req)
		mustOrigin(t, err)
		defer res.Body.Close()
		var reply struct {
			Code int             `json:"code"`
			Data json.RawMessage `json:"data"`
		}
		mustOrigin(t, json.NewDecoder(res.Body).Decode(&reply))
		status := http.StatusOK
		if code != 0 {
			status = code / 1000
		}
		if res.StatusCode != status || reply.Code != code || res.Header.Get("Cache-Control") != "no-store" ||
			res.Header.Get("X-Request-ID") != "persistent-delegation-wire" {
			t.Fatalf("%s: status=%d code=%d; want status=%d code=%d with response headers", path, res.StatusCode, reply.Code, status, code)
		}
		if code != 0 && string(reply.Data) != "null" {
			t.Fatal("rejected request returned private data")
		}
		if dest != nil {
			mustOrigin(t, json.Unmarshal(reply.Data, dest))
		}
	}
	target := identity.WorkerTarget{Kind: "MODEL_GATEWAY", Config: task.Fence.Config}
	binding := identity.WorkerContext{Kind: "TASK", WorkerClaim: task.Fence.WorkerClaim}
	issue := map[string]any{"execution_subject": "WORKER", "context": binding, "target": target}
	if decision, err := policy.AuthorizeWorkerTarget(ctx, h, task, identity.WorkerPolicyCheck{Target: target, Mode: "ISSUE"}); err != nil || decision.Revision != "revision-a" {
		t.Fatalf("online Governance target decision unavailable: %v", err)
	}
	wrongAudience, err := identity.NewGovernanceWorkerExecutionPolicy(origin, []byte(ca), f.targetCert, "other-model")
	mustOrigin(t, err)
	_, err = wrongAudience.AuthorizeWorkerTarget(ctx, h, task, identity.WorkerPolicyCheck{Target: target, Mode: "ISSUE"})
	assertWorkerBearerFault(t, err, 403001)
	post(issuePath, issueKey, issueBearer, issue, 403001, nil) // No task origin yet.
	mustOrigin(t, sessionStore.RecordTaskLoginOrigin(ctx, task.Fence.Task, task.Employee, session))
	post(issuePath, issueKey, exchangeBearer, issue, 401001, nil)
	var d, replay identity.WorkerDelegationReceipt
	post(issuePath, issueKey, issueBearer, issue, 0, &d)
	post(issuePath, issueKey, issueBearer, issue, 0, &replay)
	if !identity.SameWorkerDelegation(d, replay) || d.Ref == task.Bootstrap || d.Audience != modelAud ||
		d.Policy != "revision-a" || d.Context != binding || len(d.Models) != 1 || d.Models[0] != task.Model ||
		d.Expires.After(task.Expires) {
		t.Fatal("delegation did not preserve the original locked claim and policy")
	}
	x := identity.WorkerExchangeInput{Fence: task.Fence, Delegation: task.Bootstrap, Mode: "EXCHANGE"}
	post(exchangePath, exchangeKey, exchangeBearer, x, 409001, nil)
	x.Delegation = d.Ref
	post(exchangePath, exchangeKey, issueBearer, x, 401001, nil)
	var c, retry identity.WorkerCredentialReceipt
	post(exchangePath, exchangeKey, exchangeBearer, x, 0, &c)
	post(exchangePath, exchangeKey, exchangeBearer, x, 0, &retry)
	if c.ID == "" || c.ID != retry.ID || c.Token == "" || c.Token != retry.Token || !c.Expires.Equal(retry.Expires) ||
		c.Fence != task.Fence || c.Audience != modelAud || c.Expires.After(d.Expires) {
		t.Fatal("exchange did not replay the original bound credential")
	}
	renew := x
	renew.Mode, renew.Prior = "RENEW", &c.ID
	var renewed, renewReplay identity.WorkerCredentialReceipt
	post(exchangePath, exchangeKey, exchangeBearer, renew, 409002, nil)
	post(exchangePath, renewKey, exchangeBearer, renew, 0, &renewed)
	post(exchangePath, renewKey, exchangeBearer, renew, 0, &renewReplay)
	if renewed.ID == "" || renewed.ID == c.ID || renewed.Token == "" || renewed.Token == c.Token ||
		renewed.ID != renewReplay.ID || renewed.Token != renewReplay.Token || !renewed.Expires.Equal(renewReplay.Expires) ||
		renewed.Fence != c.Fence || renewed.Audience != c.Audience || renewed.Target.Kind != c.Target.Kind ||
		renewed.Target.Config != c.Target.Config || renewed.Expires.After(d.Expires) || renewed.Expires.After(task.Expires) {
		t.Fatal("renewal did not preserve the original claim, audience, target and expiry fences")
	}
	assertStored := func() {
		t.Helper()
		var delegations, credentials int
		var initial, successor bool
		mustOrigin(t, f.owner.QueryRowContext(ctx, `SELECT
		 (SELECT count(*) FROM identity_auth.runtime_delegation),
		 (SELECT count(*) FROM identity_auth.runtime_credential),
		 EXISTS (SELECT 1 FROM identity_auth.runtime_delegation d JOIN identity_auth.runtime_credential c
		  USING (tenant_id,environment_ref,delegation_ref) WHERE d.delegation_ref=$1 AND d.holder_ref=$2
		  AND d.policy_revision='revision-a' AND d.issue_authorization_ref='decision-a' AND c.credential_id=$3
		  AND c.prior_credential_id IS NULL AND d.expires_at=$4 AND c.expires_at=$5),
		 EXISTS (SELECT 1 FROM identity_auth.runtime_credential WHERE delegation_ref=$1 AND credential_id=$6
		  AND prior_credential_id=$3 AND expires_at=$7)`,
			d.Ref, h.Proof, c.ID, d.Expires, c.Expires, renewed.ID, renewed.Expires).Scan(&delegations, &credentials, &initial, &successor))
		if delegations != 1 || credentials != 2 || !initial || !successor {
			t.Fatalf("unexpected persisted issuance facts: delegations=%d credentials=%d initial=%v successor=%v", delegations, credentials, initial, successor)
		}
	}
	assertStored()
	command("rotate-policy", "policy-rotated")
	post(issuePath, issueKey, issueBearer, issue, 403001, nil)
	post(exchangePath, exchangeKey, exchangeBearer, x, 403001, nil)
	post(exchangePath, "persistent-exchange-0002", exchangeBearer, x, 403001, nil)
	post(exchangePath, renewKey, exchangeBearer, renew, 403001, nil)
	assertStored()
	return func() {
		post(issuePath, issueKey, issueBearer, issue, 409001, nil)
		post(exchangePath, exchangeKey, exchangeBearer, x, 409001, nil)
		post(exchangePath, renewKey, exchangeBearer, renew, 409001, nil)
		assertStored()
		t.Log("Identity mTLS test listener issued, exchanged, and renewed one persistent claim; policy rotation and cancellation denied replays")
	}
}

func executionReadRoles(t *testing.T, ctx context.Context, owner *sql.DB, cfg *pgx.ConnConfig, process bool) (*sql.DB, *sql.DB, *sql.DB) {
	t.Helper()
	grant, err := os.ReadFile("../../schema/candidate/grant_worker_execution_read.sql")
	if err != nil {
		t.Fatal(err)
	}
	q := string(grant)
	newRole := func(variable string) *sql.DB {
		role := "execution_read_" + identity.NewLoginSecret()
		quoted := pgx.Identifier{role}.Sanitize()
		attribute := " NOLOGIN"
		if process {
			attribute = " LOGIN"
		}
		if _, err := owner.ExecContext(ctx, "CREATE ROLE "+quoted+attribute); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.ExecContext(ctx, "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
				t.Error(err)
			}
		})
		q = strings.ReplaceAll(q, variable, quoted)
		c := cfg.Copy()
		c.RuntimeParams["role"] = role
		db := stdlib.OpenDB(*c)
		t.Cleanup(func() { _ = db.Close() })
		var current string
		if err := db.QueryRowContext(ctx, "SELECT current_user").Scan(&current); err != nil || current != role {
			t.Fatal("runtime role not active", err)
		}
		return db
	}
	writer, reader := newRole(`:"read_issuer_role"`), newRole(`:"read_verifier_role"`)
	if _, err := owner.ExecContext(ctx, q); err != nil {
		t.Fatal(err)
	}
	grantLegacy, err := os.ReadFile("../../schema/candidate/grant_worker_bearer.sql")
	if err != nil {
		t.Fatal(err)
	}
	q = string(grantLegacy)
	legacy := newRole(`:"verifier_role"`)
	if _, err := owner.ExecContext(ctx, q); err != nil {
		t.Fatal(err)
	}
	return writer, reader, legacy
}

func testExecutionReadTransport(t *testing.T, ctx context.Context, writer *sql.DB, verifier WorkerExecutionReadVerifier,
	cert tls.Certificate, leaf *x509.Certificate, h identity.WorkerHolder, c identity.WorkerClaim,
) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	config := identity.WorkerRef{ID: "config", Version: "v1", Digest: "sha256:" + strings.Repeat("a", 64)}
	model := identity.WorkerRef{ID: "model", Version: "v1", Digest: config.Digest}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload any
		a := identity.WorkerTaskRecovery
		switch r.URL.Path {
		case "/internal/v1/tasks/task/attempts/attempt/execution-binding":
			payload = map[string]any{"task_id": c.Task, "attempt_id": c.Attempt, "claim_id": c.Claim, "epoch": c.Epoch,
				"effective_runtime_config_ref": config, "tenant_ref": h.Tenant, "environment_ref": h.Environment,
				"lane_key": h.Lane, "worker_ref": h.Instance, "execution_mode": "BACKGROUND", "delegation_ref": "bootstrap",
				"employee_id": "employee", "project_ref": nil, "expires_at": time.Now().Add(time.Minute)}
		case "/internal/v1/runtime-configs/config/versions/v1":
			a = identity.WorkerRuntimeRead
			payload = map[string]any{"effective_runtime_config_ref": config, "base_runtime_config_ref": config,
				"model_resource_ref": model, "logical_model_id": "logical", "runtime_resources": []string{},
				"dependency_refs": []string{}, "binding_fences": []any{map[string]any{"resource_ref": model, "binding_id": "binding", "generation": 1}},
				"engine": "HARNESS", "execution_mode": "BACKGROUND", "project_ref": nil, "environment_ref": h.Environment,
				"lane_key": h.Lane, "binding_generation_ref": "gen", "preview_expires_at": time.Now().Add(-time.Minute)}
		default:
			t.Error("unexpected read path")
			w.WriteHeader(404)
			return
		}
		d := sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)
		transportProof := base64.RawURLEncoding.EncodeToString(d[:])
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		got, err := verifier.VerifyWorkerExecutionRead(r.Context(), token, transportProof, a, c)
		if err != nil || got != h {
			t.Error("transport credential invalid", err)
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success", "data": payload})
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	tasks, err := NewPostgresGovernanceWorkerTasks(writer, server.URL, ca, cert)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tasks.ResolveWorkerTask(ctx, h, c)
	if err != nil || got.Fence.WorkerClaim != c || got.Model != model || got.Fence.Config != config {
		t.Fatal(got, err)
	}
}
