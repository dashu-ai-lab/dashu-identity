package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testCoordinationRead func(context.Context, string, string) (WorkerBearerFact, error)

func (f testCoordinationRead) VerifyWorkerRuntime(
	ctx context.Context, bearer, proof string,
) (WorkerBearerFact, error) {
	return f(ctx, bearer, proof)
}

const coordinationFixturePath = "/internal/v1/identity/worker-runtime-verifications"
const coordinationFixtureBearer = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
const coordinationFixtureProof = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const coordinationFixtureBody = `{"worker_bearer":"` + coordinationFixtureBearer +
	`","certificate_thumbprint":"` + coordinationFixtureProof + `"}`
const coordinationFixtureSuccess = `{"code":0,"message":"success","data":{"subject_kind":"WORKER",` +
	`"audience":"workerRuntime","tenant_id":"tenant-a","environment_ref":"test","lane_key":"lane-a",` +
	`"worker_ref":"worker-1","certificate_thumbprint":"` + coordinationFixtureProof + `"}}`

func coordinationTLSClient(s *httptest.Server, cert tls.Certificate) *http.Client {
	transport := s.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{cert}
	return &http.Client{Transport: transport}
}

func coordinationTestServer(t *testing.T, authority WorkerCoordinationAuthority) (*http.Client, *http.Client, string) {
	t.Helper()
	governance, roots := workerReadTestCert(t)
	other, _ := workerReadTestCert(t)
	leaf, err := x509.ParseCertificate(other.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(leaf) // The second client is chain-verified but is not the pinned Governance service.
	pin := sha256.Sum256(governance.Certificate[0])
	handler, err := NewWorkerCoordinationVerification(hex.EncodeToString(pin[:]), authority)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	allowed, denied := coordinationTLSClient(s, governance), coordinationTLSClient(s, other)
	t.Cleanup(allowed.CloseIdleConnections)
	t.Cleanup(denied.CloseIdleConnections)
	return allowed, denied, s.URL
}

func coordinationReadFixture(t *testing.T, mode, calls *atomic.Int32) testCoordinationRead {
	t.Helper()
	return func(_ context.Context, bearer, proof string) (WorkerBearerFact, error) {
		calls.Add(1)
		if bearer != coordinationFixtureBearer || proof != coordinationFixtureProof {
			t.Error("authority received unexpected credential fields")
		}
		fact := WorkerBearerFact{
			Active: true, Subject: "WORKER", Audience: "workerRuntime",
			Holder: WorkerHolder{"tenant-a", "test", "lane-a", "worker-1", coordinationFixtureProof},
		}
		switch mode.Load() {
		case 401001:
			return WorkerBearerFact{}, WorkerRuntimeFault(401001)
		case 401002:
			return WorkerBearerFact{}, WorkerRuntimeFault(401002)
		case 503001:
			return WorkerBearerFact{}, errors.New("private authority diagnostic")
		case 503002:
			return WorkerBearerFact{}, context.DeadlineExceeded
		case 503003:
			fact.Audience = "taskRecovery"
		case 503004:
			fact.Holder.Proof = coordinationFixtureBearer
		}
		return fact, nil
	}
}

func TestWorkerCoordinationVerificationWire(t *testing.T) {
	var mode, calls atomic.Int32
	allowed, denied, origin := coordinationTestServer(t, coordinationReadFixture(t, &mode, &calls))
	for _, tc := range []struct {
		name, body, suffix, header string
		upstream, want             int32
		read, wrongPeer            bool
	}{
		{name: "active", read: true},
		{name: "credential now revoked", upstream: 401001, want: 401001, read: true},
		{name: "confirmed expiry", upstream: 401002, want: 401002, read: true},
		{name: "dependency down", upstream: 503001, want: 503002, read: true},
		{name: "dependency timeout", upstream: 503002, want: 503002, read: true},
		{name: "wrong returned audience", upstream: 503003, want: 503002, read: true},
		{name: "wrong returned binding", upstream: 503004, want: 503002, read: true},
		{name: "wrong verified service peer", wrongPeer: true, want: 403001, body: "not json"},
		{name: "missing body field", body: `{"worker_bearer":"x"}`, want: 400002},
		{name: "duplicate key", body: `{"worker_bearer":"x","worker_bearer":"y"}`, want: 400001},
		{name: "extra audience", body: `{"audience":"runtimeRead"}`, want: 400001},
		{name: "invalid encoding", body: `{"worker_bearer":"x","certificate_thumbprint":"y"}`, want: 401001},
		{name: "oversized body", body: coordinationFixtureBody + strings.Repeat(" ", 4096), want: 400001},
		{name: "query not allowed", suffix: "?audience=workerRuntime", want: 400001},
		{name: "auth alternatives denied", header: "Authorization", want: 400001},
		{name: "duplicate correlation", header: "X-Request-ID", want: 400003},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(tc.upstream)
			before := calls.Load()
			client, body := allowed, tc.body
			if tc.wrongPeer {
				client = denied
			}
			if body == "" {
				body = coordinationFixtureBody
			}
			path := origin + coordinationFixturePath + tc.suffix
			r, err := http.NewRequest("POST", path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Request-ID", "coordination-review-1")
			r.Header.Set("X-Forwarded-Client-Cert", "ignored-untrusted-proof")
			if tc.header != "" {
				r.Header.Add(tc.header, "ignored")
			}
			res, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			noEcho := tc.wrongPeer || tc.header == "X-Request-ID"
			checkCoordinationWire(t, res, int(tc.want), noEcho)
			got := calls.Load() - before
			if (tc.read && got != 1) || (!tc.read && got != 0) {
				t.Fatalf("authority calls = %d, expected read=%v", got, tc.read)
			}
		})
	}
}

func checkCoordinationWire(t *testing.T, res *http.Response, code int, noEcho bool) {
	t.Helper()
	wantStatus, wantBody := http.StatusOK, coordinationFixtureSuccess
	if code != 0 {
		wantStatus = code / 1000
		wantBody = `{"code":` + strconv.Itoa(code) +
			`,"message":"worker runtime authority rejected request","data":null}`
	}
	wantID := "coordination-review-1"
	if noEcho {
		wantID = ""
	}
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != wantStatus || strings.TrimSpace(string(body)) != wantBody ||
		res.Header.Get("X-Request-ID") != wantID || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("fixed response mismatch: status=%d want=%d; read=%v", res.StatusCode, wantStatus, err)
	}
}

func TestWorkerCoordinationVerificationNotMounted(t *testing.T) {
	r := httptest.NewRequest("POST", coordinationFixturePath, strings.NewReader(coordinationFixtureBody))
	w := httptest.NewRecorder()
	NewHandler(Options{}).ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatal("candidate route must not be available in the default Identity server")
	}
}

type testWorkerBearerAuthority func(context.Context, string, string) (WorkerBearerFact, error)

func (fn testWorkerBearerAuthority) VerifyWorkerBearer(ctx context.Context, t, a string) (WorkerBearerFact, error) {
	return fn(ctx, t, a)
}

func TestWorkerHolderVerifiedTLSAndLiveBearer(t *testing.T) {
	cert, pool := workerReadTestCert(t)
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	holder := WorkerHolder{"tenant", "environment", "lane", "worker-instance", workerPeerThumbprint(leaf)}
	var revoked atomic.Bool
	var lookups atomic.Int32
	v, e := NewMTLSWorkerHolderVerifier(testWorkerBearerAuthority(func(_ context.Context, token, audience string) (WorkerBearerFact, error) {
		lookups.Add(1)
		now := time.Now()
		fact := WorkerBearerFact{holder, "WORKER", "worker-delegate", true, now.Add(-time.Minute), now.Add(time.Minute)}
		switch token {
		case "issue-token":
			fact.Active = !revoked.Load()
		case "exchange-token":
			fact.Audience = "worker-exchange"
		case "employee-token":
			fact.Subject = "EMPLOYEE"
		case "wrong-peer":
			fact.Holder.Proof = "some-other-proof"
		case "expired-token":
			fact.Expires = now.Add(-time.Second)
		case "future-token":
			fact.NotBefore = now.Add(time.Second)
		case "authority-unavailable":
			return WorkerBearerFact{}, WorkerRuntimeFault(503002)
		default:
			return WorkerBearerFact{}, WorkerRuntimeFault(401001)
		}
		if audience != "worker-delegate" && audience != "worker-exchange" {
			t.Error("non-deployment audience used")
		}
		return fact, nil
	}), "worker-delegate", "worker-exchange")
	if e != nil {
		t.Fatal(e)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := WorkerIssueOperation
		if r.URL.Path == "/exchange" {
			op = WorkerExchangeOperation
		}
		got, err := v.AuthenticateWorker(r.Context(), r, op)
		if err != nil {
			workerRuntimeFailure(w, err)
			return
		}
		if got != holder {
			t.Error("holder came from unverified input")
		}
		w.WriteHeader(204)
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	defer s.Close()
	c := s.Client()
	c.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{cert}
	for _, tt := range []struct {
		path, token       string
		status, lookups   int
		duplicate, revoke bool
	}{
		{"/issue", "issue-token", 204, 1, false, false},
		{"/exchange", "exchange-token", 204, 1, false, false},
		{"/issue", "exchange-token", 401, 1, false, false},
		{"/exchange", "issue-token", 401, 1, false, false},
		{"/issue", "employee-token", 401, 1, false, false},
		{"/issue", "wrong-peer", 401, 1, false, false},
		{"/issue", "expired-token", 401, 1, false, false},
		{"/issue", "future-token", 401, 1, false, false},
		{"/issue", "authority-unavailable", 503, 1, false, false},
		{"/issue", "issue-token", 401, 0, true, false},
		{"/issue", "issue-token", 401, 1, false, true},
	} {
		revoked.Store(tt.revoke)
		before := lookups.Load()
		req, e := http.NewRequest("POST", s.URL+tt.path, nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+tt.token)
		req.Header.Set("X-Worker-ID", "forged-worker")
		req.Header.Set("X-Forwarded-Client-Cert", "forged-proof")
		if tt.duplicate {
			req.Header.Add("Authorization", "Bearer alternate")
		}
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != tt.status || lookups.Load()-before != int32(tt.lookups) {
			t.Fatalf("%s %s returned %d (%d authority reads), expected %d (%d)", tt.path, tt.token, res.StatusCode, lookups.Load()-before, tt.status, tt.lookups)
		}
	}
}

func TestWorkerHolderDoesNotTrustForwardedOrUnverifiedTLS(t *testing.T) {
	denied := testWorkerBearerAuthority(func(context.Context, string, string) (WorkerBearerFact, error) {
		t.Fatal("authority called for unproven peer")
		return WorkerBearerFact{}, nil
	})
	v, e := NewMTLSWorkerHolderVerifier(denied, "issuer", "exchange")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewMTLSWorkerHolderVerifier(denied, "same", "same"); e == nil {
		t.Fatal("shared audiences accepted")
	}
	r := httptest.NewRequest("POST", "http://identity.test/", nil)
	r.Header.Set("X-Forwarded-Client-Cert", "cannot-create-trusted-chain")
	r.Header.Set("Authorization", "Bearer example")
	var code WorkerRuntimeFault
	for _, state := range []*tls.ConnectionState{nil, {Version: tls.VersionTLS13, HandshakeComplete: true}} {
		r.TLS = state
		if _, e := v.AuthenticateWorker(context.Background(), r, WorkerIssueOperation); !errors.As(e, &code) || code != 401001 {
			t.Fatal("unproven peer accepted", e)
		}
	}
}
