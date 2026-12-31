package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDTA-02 的表驱动反例：企业租户来源锁定、expected_revision 与策略写前置条件。

type policyScopeStore struct {
	enterprise bool
	putCalls   int
	writeErr   error
}

func (s *policyScopeStore) GetAuthPolicy(context.Context, string) (AuthPolicy, error) {
	return AuthPolicy{}, nil
}

func (s *policyScopeStore) PutAuthPolicy(_ context.Context, tenant, _, _ string,
	c AuthPolicyChange) (AuthPolicy, error) {
	s.putCalls++
	if s.writeErr != nil {
		return AuthPolicy{}, s.writeErr
	}
	return AuthPolicy{Tenant: tenant, Revision: *c.ExpectedRevision + 1}, nil
}

func (s *policyScopeStore) EnterpriseTenant(context.Context, string) (bool, error) {
	return s.enterprise, nil
}

func policyTLSState() *tls.ConnectionState {
	peer := &x509.Certificate{Raw: []byte{1},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}
	return &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
}

const (
	policyPersonalBody = `{"expected_revision":1,"methods":[{"method":"localaccount"}],` +
		`"allow_multi_source":false,"directory_source":"internal",` +
		`"enrollment_mode":"admin","reason":"个人租户启用密码"}`
	policyEnterpriseBody = `{"expected_revision":1,"methods":` +
		`[{"method":"wecom","connection_id":"conn-a"}],` +
		`"allow_multi_source":false,"directory_source":"wecom",` +
		`"enrollment_mode":"directory","reason":"企业租户启用企业来源"}`
)

// policyChange 构造显式内嵌设置，兼容 go1.24 语言模式的提升字段限制。
func policyChange(directory, enrollment string, methods ...string) AuthPolicyChange {
	items := make([]AuthMethod, 0, len(methods))
	for _, method := range methods {
		items = append(items, AuthMethod{Method: method})
	}
	return AuthPolicyChange{AuthPolicySettings: AuthPolicySettings{
		DirectorySource: directory, EnrollmentMode: enrollment, Methods: items}}
}

// TestValidatePolicyMethodScope 验证企业/个人租户的认证来源与目录来源锁定。
func TestValidatePolicyMethodScope(t *testing.T) {
	cases := []struct {
		name       string
		enterprise bool
		change     AuthPolicyChange
		want       int
	}{
		{"企业租户企业来源", true, policyChange("wecom", "directory", "wecom"),
			specconst.CodeSuccess},
		{"企业租户平台密码", true, policyChange("wecom", "directory", "localaccount"),
			specconst.CodeStateConflict},
		{"企业租户个人微信", true, policyChange("wecom", "directory", "wechat"),
			specconst.CodeStateConflict},
		{"企业租户内部目录", true, policyChange("internal", "directory", "wecom"),
			specconst.CodeStateConflict},
		{"企业租户逐人审批", true, policyChange("wecom", "admin", "wecom"),
			specconst.CodeStateConflict},
		{"个人租户平台密码", false, policyChange("internal", "admin", "localaccount"),
			specconst.CodeSuccess},
		{"个人租户企业目录", false, policyChange("wecom", "admin", "localaccount"),
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidatePolicyMethodScope(tc.enterprise, tc.change); got != tc.want {
				t.Fatalf("来源锁定返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestPolicyWritePreconditions 验证 409001 业务冲突与 412001 版本前置条件分离。
func TestPolicyWritePreconditions(t *testing.T) {
	cases := []struct {
		name, body string
		enterprise bool
		writeErr   error
		wantStatus int
		wantCode   int
		wantWrites int
	}{
		{"企业租户启用平台密码", strings.Replace(policyEnterpriseBody,
			`"method":"wecom","connection_id":"conn-a"`, `"method":"localaccount"`, 1),
			true, nil, 409, specconst.CodeStateConflict, 0},
		{"企业租户启用个人微信", strings.Replace(policyEnterpriseBody,
			`"method":"wecom","connection_id":"conn-a"`, `"method":"wechat","connection_id":"conn-a"`, 1),
			true, nil, 409, specconst.CodeStateConflict, 0},
		{"企业租户企业来源", policyEnterpriseBody, true, nil, 200, specconst.CodeSuccess, 1},
		{"个人租户平台密码", policyPersonalBody, false, nil, 200, specconst.CodeSuccess, 1},
		{"版本前置条件不匹配", policyPersonalBody, false,
			ErrPolicyPrecondition, 412, specconst.CodePreconditionFailed, 1},
		{"业务状态冲突", policyPersonalBody, false,
			ErrPolicyConflict, 409, specconst.CodeStateConflict, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &policyScopeStore{enterprise: tc.enterprise, writeErr: tc.writeErr}
			handlers, err := NewAuthPolicyHandlers(store,
				func(*http.Request, string, string) (string, error) { return "admin-a", nil })
			if err != nil {
				t.Fatal(err)
			}
			handler := NewHandler(Options{Operations: handlers,
				Internal: func(*http.Request, string) bool { return true }})
			request := httptest.NewRequest(http.MethodPut, Internal+"/auth-policies/tenant-a",
				strings.NewReader(tc.body))
			request.TLS = policyTLSState()
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", "policy-scope-key-0001")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			var response struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if recorder.Code != tc.wantStatus || response.Code != tc.wantCode ||
				store.putCalls != tc.wantWrites {
				t.Fatalf("策略写不符：HTTP %d code=%d writes=%d body=%s",
					recorder.Code, response.Code, store.putCalls, recorder.Body.String())
			}
		})
	}
}

// TestPolicyTransitionWiring 静态断言策略变更在同一事务内先失效在途事实再提交。
// 真实联库失效效果仍依赖已登记阻塞的外部 DSN 夹具，静态断言不冒充联验证据。
func TestPolicyTransitionWiring(t *testing.T) {
	content, err := os.ReadFile(filepath.Join("..", "pgstore", "auth_policy.go"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(content)
	cases := []struct {
		name, fragment string
		want           bool
	}{
		{"事务内调用权威过渡", "s.transition(ctx, tx, current, next)", true},
		{"过渡失败即返回", "if err = s.transition(ctx, tx, current, next); err != nil", true},
		{"提交发生在过渡之后", "tx.Commit()", true},
		{"不直接写员工绑定", "INSERT INTO identity_auth.identity_external_binding", false},
		{"不改写策略版本为兼容旧码", "412001", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(source, tc.fragment) != tc.want {
				t.Fatalf("策略事务接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
	if strings.Index(source, "s.transition(") >= strings.Index(source, "tx.Commit()") {
		t.Fatal("权威过渡未发生在提交之前")
	}
}
