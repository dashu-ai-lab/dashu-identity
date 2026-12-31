package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/pgstore"
)

func TestWorkflowDebugPilotConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		password, peer, bff, enabled bool
		deny                         bool
	}{
		{"默认关闭", false, false, false, false, false},
		{"完整试点", true, true, true, true, false},
		{"缺密码模式", false, true, true, true, true},
		{"缺 TLS", true, false, true, true, true},
		{"缺 BFF", true, true, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCredentialPilots(tc.password, tc.peer, tc.bff, false, false, tc.enabled)
			if (err != nil) != tc.deny {
				t.Fatalf("unexpected validation outcome: %v", err)
			}
		})
	}
}

func debugKeyFixture(t *testing.T, name string, value byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, bytes.Repeat([]byte{value}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWorkflowDebugHandlerAssembly(t *testing.T) {
	for _, tc := range []struct {
		name, mode   string
		enable, deny bool
	}{
		{"默认不注册", "missing", false, false},
		{"完整装配", "valid", true, false},
		{"缺专用密钥", "missing", true, true},
		{"同原 BFF 密钥", "same", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bff := debugKeyFixture(t, "bff", 1)
			key := debugKeyFixture(t, "debug", 2)
			if tc.mode == "same" {
				key = bff
			} else if tc.mode == "missing" {
				key = ""
			}
			t.Setenv("IDENTITY_TASK_BFF_KEY_FILE", bff)
			t.Setenv("IDENTITY_WORKFLOW_DEBUG_KEY_FILE", key)
			t.Setenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256", strings.Repeat("a", 64))
			t.Setenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256", strings.Repeat("b", 64))
			t.Setenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256", strings.Repeat("c", 64))
			t.Setenv("IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256", "")
			t.Setenv("IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", "")
			opts := identity.Options{Operations: map[string]http.Handler{},
				Internal: func(*http.Request, string) bool { return false }}
			err := attachTaskBFFWithDebug(opts, &pgstore.SessionExchange{}, false, tc.enable)
			if (err != nil) != tc.deny {
				t.Fatalf("unexpected handler assembly outcome: %v", err)
			}
			active := tc.enable && !tc.deny
			if (opts.Operations[identity.WorkflowDebugIssue] != nil) != active ||
				(opts.Operations[identity.WorkflowDebugVerify] != nil) != active {
				t.Fatal("partial or unexpected debug handler assembly")
			}
			if active {
				configureDebugCAFixture(t, &opts)
			}
		})
	}
}

func configureDebugCAFixture(t *testing.T, opts *identity.Options) {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	path := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(path, cert, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CA_FILE", path)
	if err := configureWorkflowDebugPeers(opts, x509.NewCertPool(), true); err != nil {
		t.Fatalf("valid peer assembly failed: %v", err)
	}
}

func TestWorkflowDebugPeerConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, mode         string
		issue, verify, bff bool
		deny               bool
	}{
		{"默认关闭不需 CA", "", false, false, false, false},
		{"缺处理器", "", true, false, true, true},
		{"缺 BFF", "", true, true, false, true},
		{"证书复用", "shared", true, true, true, true},
		{"冒用控制面证书", "control", true, true, true, true},
		{"缺 CA", "", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256", strings.Repeat("a", 64))
			t.Setenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256", strings.Repeat("b", 64))
			t.Setenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256", strings.Repeat("c", 64))
			t.Setenv("IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256", "")
			t.Setenv("IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", "")
			t.Setenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CA_FILE", "")
			if tc.mode == "shared" {
				t.Setenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256", strings.Repeat("a", 64))
			} else if tc.mode == "control" {
				t.Setenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256", strings.Repeat("c", 64))
			}
			opts := identity.Options{Operations: map[string]http.Handler{},
				Internal: func(*http.Request, string) bool { return false }}
			h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
			if tc.issue {
				opts.Operations[identity.WorkflowDebugIssue] = h
			}
			if tc.verify {
				opts.Operations[identity.WorkflowDebugVerify] = h
			}
			if err := configureWorkflowDebugPeers(&opts, x509.NewCertPool(), tc.bff); (err != nil) != tc.deny {
				t.Fatalf("unexpected peer configuration outcome: %v", err)
			}
		})
	}
}
