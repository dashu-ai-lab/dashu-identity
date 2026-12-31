package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.5 的静态接线断言：已确认撤权与权威不可用分离、两个独立指标、
// 四类注入与既有失败关闭／脱敏口径的只读一致性。

// TestRevocationFailureSeparationWiring 断言机制层与既有装配共用同一口径。
func TestRevocationFailureSeparationWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "revocation_failure_separation.go")
	store := passwordSource(t, "..", "internal", "pgstore", "revocation.go")
	handler := passwordSource(t, "..", "internal", "identity", "revocation.go")
	boundary := passwordSource(t, "..", "internal", "identity", "revocation_commit_boundary.go")
	state := passwordSource(t, "..", "internal", "identity", "platform_session_state.go")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"结论分离", domain, "func ValidateRevocationDecisionOutcome", true},
		{"独立指标", domain, "func ValidateRevocationLatencyMetrics", true},
		{"注入判定", domain, "func ValidateRevocationInjection", true},
		{"日志脱敏", domain, "func ValidateRevocationLogRedaction", true},
		{"并发协调器", domain, "type RevocationCommitCoordinator struct", true},
		{"提交至拒绝指标", domain,
			`RevocationDenyLatencyMetric   = "identity.revocation_commit_to_deny"`, true},
		{"源变化至确认指标", domain,
			`DirectoryConfirmLatencyMetric = "enterprise_source_change_to_platform_confirm"`, true},
		{"注入类别数", domain, "RevocationInjectionCount      = 4", true},
		{"已确认结论码", domain, "ConfirmedRevocationCode       = specconst.CodeForbidden", true},
		{"权威不可用码", domain, "AuthorityDownCode             = specconst.CodeAuthorizationDown", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有权威不可用、同键异参与边界证据。
		{"结果未知映射", store, "identity.ErrPolicyUnavailable", true},
		{"同键异参映射", store, "identity.ErrRequestMismatch", true},
		{"权威不可用失败关闭", handler, `"revocation authority unavailable"`, true},
		{"跨域边界判定", boundary, "func ValidateRevocationBoundary", true},
		{"会话诊断字段", state, "func validateDiagnosticFields", true},
		{"台账 GATE_PENDING", ledger, "GATE_PENDING", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestRevocationFailureSeparationWiringCodes 核对登记码与门禁状态不提级。
func TestRevocationFailureSeparationWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"已确认撤权", specconst.CodeForbidden, 403001},
		{"指标或注入冲突", specconst.CodeStateConflict, 409001},
		{"权威不可用", specconst.CodeAuthorizationDown, 503002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || len(CandidateRoutes()) != 0 {
		t.Fatal("7.5 实现不得提级候选门禁或注册候选路由")
	}
}
