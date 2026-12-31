package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type verifyScopeStub struct{ scope WorkflowNodeScope }

func (s verifyScopeStub) ResolveWorkflowVerifyScope(context.Context, *http.Request, string) (WorkflowNodeScope, error) {
	return s.scope, nil
}

type verifyDelegationStub struct{ d WorkflowDelegation }

func (s verifyDelegationStub) ReadWorkflowDelegation(context.Context, WorkflowNodeScope, string) (WorkflowDelegation, error) {
	return s.d, nil
}

type verifyCredentialStub struct{ c WorkflowCredentialFact }

func (s verifyCredentialStub) ReadWorkflowCredential(context.Context, WorkflowDelegation, string, string) (WorkflowCredentialFact, error) {
	return s.c, nil
}

type verifyAuthorityStub struct{ e WorkflowNodeEvidence }

func (s verifyAuthorityStub) AuthorizeWorkflowNode(context.Context, WorkflowNodeScope, WorkflowNodeRequest) (WorkflowNodeEvidence, error) {
	return s.e, nil
}

func workflowGatewayTLS(raw []byte) *tls.ConnectionState {
	peer := &x509.Certificate{Raw: raw, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}
	return &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
}

func TestWorkflowVerificationEndpointFailsClosed(t *testing.T) {
	sum := sha256.Sum256([]byte("gateway-cert"))
	pin := hex.EncodeToString(sum[:])
	resolver := verifyScopeStub{}
	delegations := verifyDelegationStub{}
	credentials := verifyCredentialStub{}
	authority := verifyAuthorityStub{}
	verify, err := NewWorkflowCredentialVerification(delegations, credentials, authority)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewWorkflowVerificationEndpoint("bad", resolver, verify); err != ErrWorkflowNodeInput {
		t.Fatalf("bad pin: %v", err)
	}
	if _, err := NewWorkflowVerificationEndpoint(pin, nil, verify); err != ErrWorkflowNodeInput {
		t.Fatalf("nil resolver: %v", err)
	}
	if _, err := NewWorkflowVerificationEndpoint(pin, resolver, nil); err != ErrWorkflowNodeInput {
		t.Fatalf("nil verify: %v", err)
	}
}

func TestWorkflowVerificationEndpointPeerAndWire(t *testing.T) {
	raw := []byte("gateway-cert")
	sum := sha256.Sum256(raw)
	pin := hex.EncodeToString(sum[:])
	resolver := verifyScopeStub{}
	verify, err := NewWorkflowCredentialVerification(
		verifyDelegationStub{}, verifyCredentialStub{}, verifyAuthorityStub{})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := NewWorkflowVerificationEndpoint(pin, resolver, verify)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Options{WorkflowVerification: endpoint})
	body := `{"execution_subject":"WORKFLOW","binding":{"task_id":"t1"},"target":{"kind":"MCP"},"delegation_ref":"dlg_01","credential_id":"crd_01"}`
	call := func(state *tls.ConnectionState, payload string) int {
		r := httptest.NewRequest(http.MethodPost, workflowVerificationPath, strings.NewReader(payload))
		r.TLS = state
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// unmounted Worker path with no GatewayVerification returns 503, not panic
	if got := call(workflowGatewayTLS([]byte("other-cert")), body); got != 503 {
		t.Fatalf("unmounted peer = %d, want 503", got)
	}
	// wrong execution subject rejected by endpoint wire parsing
	if got := call(workflowGatewayTLS(raw), strings.Replace(body, "WORKFLOW", "WORKER", 1)); got != 400 {
		t.Fatalf("wrong subject = %d, want 400", got)
	}
	// valid peer and wire reaches the Verify component and fails closed on stub facts
	if got := call(workflowGatewayTLS(raw), body); got == 200 {
		t.Fatal("stub facts must not yield a successful verification")
	}
}
