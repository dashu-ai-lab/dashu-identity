package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 4.5 的静态接线断言：原子事务、代次感知会话核验与来源撤权目标类型。
// 真实联库的原子提交、审计与四类在线消费点仍按外部 DSN 阻塞登记。

// TestAccountLifecycleWiring 断言事务适配器与既有代次核验共用同一口径。
func TestAccountLifecycleWiring(t *testing.T) {
	adapter := passwordSource(t, "pgstore", "account_lifecycle.go")
	lifecycle := passwordSource(t, "pgstore", "password_session_lifecycle.go")
	management := passwordSource(t, "pgstore", "account_management.go")
	revocation := passwordSource(t, "pgstore", "revocation.go")
	domain := passwordSource(t, "..", "internal", "identity", "account_lifecycle.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"领域窄端口", adapter, "var _ identity.AccountMutationStore", true},
		{"账号行锁", adapter, "FOR UPDATE", true},
		{"统一事务提交", adapter, "tx.Commit()", true},
		{"提交未知失败关闭", adapter, "specconst.Wrap(specconst.CodeAuthorizationDown, err)", true},
		{"改名条件写", adapter, "update_internal_account", true},
		{"状态变更条件写", adapter, "change_internal_account", true},
		{"来源撤权函数", adapter, "submit_identity_revocation", true},
		{"来源撤权目标", adapter, "identity.AccountSourceRevocationKind", true},
		{"账号会话撤销", adapter, "revokeAccountSessions", true},
		{"恢复材料清除", adapter, "recovery_ciphertext=NULL", true},
		{"仅本地账号来源", adapter, "source_kind='localaccount'", true},
		{"四类消费点登记", domain, "AccountConsumerGateCount", true},
		{"不写员工全局撤权", adapter, "AccountEmployeeRevocationKind", false},
		{"不写 employee 目标", adapter, `"employee"`, false},
		{"不写普通日志", domain, "log.Print", false},
		{"既有账号代次核验", lifecycle, "a.password_generation=$4", true},
		{"既有账号停用核验", lifecycle, "a.status<>'disabled'", true},
		{"既有会话凭证材料核验", lifecycle, "c.generation=a.password_generation", true},
		{"既有改名回执", management, "update_internal_account", true},
		{"既有状态变更回执", management, "ChangeInternalAccount", true},
		{"既有统一撤权回执", revocation, "submit_identity_revocation", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("生命周期接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestAccountLifecycleGateConstants 核对四类消费点与登记码口径。
func TestAccountLifecycleGateConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"消费点数量", AccountConsumerGateCount, 4},
		{"状态冲突状态", specconst.StatusOf(specconst.CodeStateConflict), 409},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
}
