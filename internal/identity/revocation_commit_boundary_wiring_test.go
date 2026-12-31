package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.2 的静态接线断言：原子提交与发件箱、四点在线消费、
// REV-03 边界与既有仓储／台账／评审稿的只读一致性。

// TestRevocationCommitBoundaryWiring 断言机制层与既有装配共用同一口径。
func TestRevocationCommitBoundaryWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "revocation_commit_boundary.go")
	store := passwordSource(t, "..", "internal", "pgstore", "revocation.go")
	handler := passwordSource(t, "..", "internal", "identity", "revocation.go")
	session := passwordSource(t, "..", "internal", "identity", "platform_session_state.go")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	conflicts := passwordSource(t, "..", "docs", "conflict-register.md")
	review := passwordSource(t, "..", "openapi.admission-revocation-target.yaml")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"原子提交判定", domain, "func ValidateRevocationAtomicCommit", true},
		{"四点在线判定", domain, "func ValidateRevocationAdmissionPoint", true},
		{"REV-03 边界判定", domain, "func ValidateRevocationBoundary", true},
		{"四点登记", domain, "OnlinePointCount        = 4", true},
		{"提交时刻", domain, `RevocationCommitTime    = "t0"`, true},
		{"封闭时刻", domain, `RevocationCloseTime     = "t2"`, true},
		{"恰一事实", domain, "RevocationFactCount     = 1", true},
		{"恰一发件箱", domain, "RevocationOutboxCount   = 1", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有仓储与入口的候选原子提交、同键异参与结果未知。
		{"候选原子提交", store, "identity_auth.submit_identity_revocation", true},
		{"同键异参映射", store, "identity.ErrRequestMismatch", true},
		{"结果未知映射", store, "identity.ErrPolicyUnavailable", true},
		{"成功不表示通知已送达", handler, "成功不表示通知已送达", true},
		{"重放先重新授权", handler, "重放先重新授权", true},
		{"会话终态不复活", session, "func ValidateSessionStateTransition", true},
		// 台账与冲突登记的 REV-03 边界。
		{"台账未代签 REV-03", ledger, "REV-03", false},
		{"台账 GATE_PENDING", ledger, "GATE_PENDING", true},
		{"冲突登记 REV-03", conflicts, "REV-03", true},
		{"评审稿撤权操作", review, "submitIdentityRevocation", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestRevocationCommitBoundaryWiringCodes 核对登记码与门禁状态不提级。
func TestRevocationCommitBoundaryWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"撤权后新准入", specconst.CodeForbidden, 403001},
		{"原子提交或边界冲突", specconst.CodeStateConflict, 409001},
		{"同键异参", specconst.CodeIdempotencyConflict, 409002},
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
		t.Fatal("7.2 实现不得提级 REV-03 或注册候选路由")
	}
}
