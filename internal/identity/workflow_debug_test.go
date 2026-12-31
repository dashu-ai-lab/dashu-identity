package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const debugFixtureWorkflow = "10000000-0000-4000-8000-000000000001"
const debugFixtureVersion = "10000000-0000-4000-8000-000000000002"
const debugFixtureToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type debugSessionStore struct {
	p       TaskSession
	revoked atomic.Bool
}

func (s *debugSessionStore) TaskSessionByToken(context.Context, string) (TaskSession, error) {
	return s.TaskSessionByID(context.Background(), s.p.SessionID)
}
func (s *debugSessionStore) TaskSessionByID(_ context.Context, id string) (TaskSession, error) {
	if s.revoked.Load() || id != s.p.SessionID {
		return TaskSession{}, ErrIdentityDenied
	}
	return s.p, nil
}

func debugFixture(t *testing.T) (*WorkflowDebugCredentials, *debugSessionStore, taskCredentials) {
	t.Helper()
	store := &debugSessionStore{p: TaskSession{PlatformPrincipal: PlatformPrincipal{
		SessionID: "session", EmployeeID: "employee", TenantID: "tenant", EnvironmentRef: "test",
		Audience: PlatformAudience, AccessExpiresAt: time.Now().Add(time.Minute),
	}, Device: debugFixtureToken}}
	bff, err := NewTaskBFF(store, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	debug, err := NewWorkflowDebugCredentials(bff, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	original, err := bff.issue(context.Background(), debugFixtureToken)
	if err != nil {
		t.Fatal(err)
	}
	return debug, store, original
}

func TestWorkflowDebugCredentialBinding(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		want         error
	}{
		{"有效委托", "", nil},
		{"错版本", "version", ErrCredentialInvalid},
		{"错工作流", "workflow", ErrCredentialInvalid},
		{"错动作", "action", ErrCredentialInvalid},
		{"原 BFF 不能直接读取", "bff", ErrCredentialInvalid},
		{"签名篡改", "signature", ErrCredentialInvalid},
		{"登出撤权", "revoked", ErrIdentityDenied},
		{"员工范围变化", "tenant", ErrIdentityDenied},
		{"过期", "expired", ErrCredentialExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, store, original := debugFixture(t)
			ctx := context.Background()
			op := debugOperation(debugFixtureWorkflow, debugFixtureVersion)
			token, err := s.issue(ctx, original.Bearer, original.Delegation, op)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.change {
			case "version":
				op = debugOperation(debugFixtureWorkflow, debugFixtureWorkflow)
			case "workflow":
				op = debugOperation(debugFixtureVersion, debugFixtureVersion)
			case "action":
				op = "publish:" + debugFixtureWorkflow + ":" + debugFixtureVersion
			case "bff":
				token = original.Bearer + "." + original.Delegation
			case "signature":
				token = token[:len(token)-1] + "!"
			case "revoked":
				store.revoked.Store(true)
			case "tenant":
				store.p.TenantID = "other"
			case "expired":
				token, err = s.sign(store.p, time.Now().Add(-time.Second), op)
				if err != nil {
					t.Fatal(err)
				}
			}
			p, err := s.verify(ctx, token, op)
			if !errors.Is(err, tc.want) {
				t.Fatalf("verification error: %v", err)
			}
			if err == nil && (p.EmployeeID != original.Employee || p.Audience != WorkflowDebugAudience) {
				t.Fatal("wrong authenticated scope")
			}
		})
	}
}

func TestWorkflowDebugExchangeDoesNotExtendLifetime(t *testing.T) {
	s, _, original := debugFixture(t)
	op := debugOperation(debugFixtureWorkflow, debugFixtureVersion)
	token, err := s.issue(context.Background(), original.Bearer, original.Delegation, op)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	var claims taskClaims
	if err != nil || json.Unmarshal(raw, &claims) != nil || !claims.Expires.Equal(original.Expires) {
		t.Fatal("credential extended beyond original deadline")
	}
	if _, err = s.source.verify(context.Background(), parts[0], strings.Join(parts[1:], ".")); err == nil {
		t.Fatal("debug credential accepted as task BFF")
	}
}

func debugPin(cert tls.Certificate) string {
	digest := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(digest[:])
}

func debugWireServer(t *testing.T, s *WorkflowDebugCredentials) (string, *http.Client, *http.Client) {
	t.Helper()
	gov, roots := workerReadTestCert(t)
	def, _ := workerReadTestCert(t)
	leaf, err := x509.ParseCertificate(def.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(leaf)
	opts := Options{Operations: map[string]http.Handler{}, Internal: func(*http.Request, string) bool { return false }}
	if err := s.Attach(&opts, debugPin(gov), debugPin(def)); err != nil {
		t.Fatal(err)
	}
	host := httptest.NewUnstartedServer(NewHandler(opts))
	host.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	host.StartTLS()
	t.Cleanup(host.Close)
	g, d := coordinationTLSClient(host, gov), coordinationTLSClient(host, def)
	t.Cleanup(g.CloseIdleConnections)
	t.Cleanup(d.CloseIdleConnections)
	return host.URL, g, d
}

func debugPost(t *testing.T, c *http.Client, base, path string, body map[string]string, want int) map[string]string {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(base+Internal+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct {
		Code int               `json:"code"`
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || resp.StatusCode != want {
		t.Fatalf("unexpected response: status=%d code=%d error=%v", resp.StatusCode, result.Code, err)
	}
	if (want == 200) != (result.Code == 0) || (want != 200 && result.Data != nil) {
		t.Fatal("unexpected response envelope")
	}
	return result.Data
}

func TestWorkflowDebugCredentialWire(t *testing.T) {
	s, store, original := debugFixture(t)
	base, gov, def := debugWireServer(t, s)
	issue := map[string]string{"audience": WorkflowDebugAudience, "workflow_id": debugFixtureWorkflow,
		"version_id": debugFixtureVersion, "service_token": original.Bearer, "delegation": original.Delegation}
	token := debugPost(t, gov, base, "/workflow-debug-credentials", issue, 200)["credential"]
	verify := map[string]string{"audience": WorkflowDebugAudience, "workflow_id": debugFixtureWorkflow,
		"version_id": debugFixtureVersion, "credential": token}
	for _, tc := range []struct {
		name, path string
		client     *http.Client
		body       map[string]string
		want       int
	}{
		{"正确接收方", "/workflow-debug-credential-verifications", def, verify, 200},
		{"错误签发方", "/workflow-debug-credentials", def, issue, 403},
		{"错误验证方", "/workflow-debug-credential-verifications", gov, verify, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := debugPost(t, tc.client, base, tc.path, tc.body, tc.want)
			if tc.want == 200 && (data["service"] != "governance" || data["employee_id"] != original.Employee ||
				data["version_id"] != debugFixtureVersion || len(data) != 7) {
				t.Fatal("wrong identity projection")
			}
		})
	}
	store.revoked.Store(true)
	debugPost(t, def, base, "/workflow-debug-credential-verifications", verify, 403)
	debugPost(t, gov, base, "/workflow-debug-credentials", issue, 403)
}
