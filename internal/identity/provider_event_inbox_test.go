package identity

import (
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.4 的领域用例只覆盖机制层不变量与厂商事件反例，不联库、不注册候选路由。

func providerEventFixture(now time.Time) ProviderEventIngress {
	return ProviderEventIngress{SourceScope: "provider-connection", EventID: "event-0001",
		DedupKey: "provider-connection+event-0001", ConnectionOwnershipVerified: true,
		SignatureVerified: true, Persisted: true, Acknowledged: true,
		Watermark: 1, AuthorityRevision: 2, CurrentRevision: 2,
		AcceptedAt: now, CheckedAt: now.Add(time.Second)}
}

// TestValidateProviderEventIngress 覆盖验签、持久化失败与迟到事件。
func TestValidateProviderEventIngress(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		change func(*ProviderEventIngress)
		want   int
	}{
		{"验真持久后确认", nil, specconst.CodeSuccess},
		{"未验来源与连接归属", func(e *ProviderEventIngress) {
			e.ConnectionOwnershipVerified = false
		}, specconst.CodeForbidden},
		{"去重键按正文猜重", func(e *ProviderEventIngress) { e.DedupKey = "payload-digest" },
			specconst.CodeForbidden},
		{"验签失败仍确认", func(e *ProviderEventIngress) { e.SignatureVerified = false },
			specconst.CodeDependencyUnavailable},
		{"持久化失败仍确认", func(e *ProviderEventIngress) { e.Persisted = false },
			specconst.CodeDependencyUnavailable},
		{"未确认即回成功", func(e *ProviderEventIngress) { e.Acknowledged = false },
			specconst.CodeDependencyUnavailable},
		{"失败却触发审批", func(e *ProviderEventIngress) { e.ApprovalTriggered = true },
			specconst.CodeDependencyUnavailable},
		{"失败却发消息事件", func(e *ProviderEventIngress) { e.MessageEventEmitted = true },
			specconst.CodeDependencyUnavailable},
		{"权威版本回退", func(e *ProviderEventIngress) { e.AuthorityRevision-- },
			specconst.CodeStateConflict},
		{"迟到事件回退终态", func(e *ProviderEventIngress) { e.TerminalStateReverted = true },
			specconst.CodeStateConflict},
		{"水位非单调", func(e *ProviderEventIngress) { e.Watermark = -1 },
			specconst.CodeStateConflict},
		{"超新鲜度", func(e *ProviderEventIngress) { e.FreshnessExceeded = true },
			specconst.CodeAuthorizationDown},
		{"检查时刻早于接受时刻", func(e *ProviderEventIngress) {
			e.CheckedAt = now.Add(-time.Second)
		}, specconst.CodeAuthorizationDown},
		{"超过新鲜度预算", func(e *ProviderEventIngress) {
			e.CheckedAt = now.Add(ProviderFreshnessBudget + time.Second)
		}, specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := providerEventFixture(now)
			if tc.change != nil {
				tc.change(&e)
			}
			if got := ValidateProviderEventIngress(e); got != tc.want {
				t.Fatalf("收件箱判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateProviderDirectoryRecovery 覆盖漏送补偿与目录不可核验。
func TestValidateProviderDirectoryRecovery(t *testing.T) {
	cases := []struct {
		name   string
		change func(*ProviderDirectoryRecovery)
		want   int
	}{
		{"常规增量对账", nil, specconst.CodeSuccess},
		{"漏送后全量对账", func(r *ProviderDirectoryRecovery) {
			r.Mode, r.MissedOrLateEvent = ProviderFullReconciliation, true
			r.WatermarkRestored, r.CompensationQueued, r.AffectedSubjectsCovered = true, true, true
		}, specconst.CodeSuccess},
		{"版本回退后增量恢复", func(r *ProviderDirectoryRecovery) {
			r.AuthorityVersionRollback = true
			r.WatermarkRestored, r.CompensationQueued, r.AffectedSubjectsCovered = true, true, true
		}, specconst.CodeSuccess},
		{"未登记对账模式", func(r *ProviderDirectoryRecovery) { r.Mode = "AD_HOC" },
			specconst.CodeInvalidParameter},
		{"目录不可核验", func(r *ProviderDirectoryRecovery) { r.AuthorityReadbackAvailable = false },
			specconst.CodeAuthorizationDown},
		{"不可核验推定为正常", func(r *ProviderDirectoryRecovery) {
			r.AssumedNormalWhenUnverifiable = true
		}, specconst.CodeAuthorizationDown},
		{"漏送未恢复水位", func(r *ProviderDirectoryRecovery) {
			r.MissedOrLateEvent, r.CompensationQueued, r.AffectedSubjectsCovered = true, true, true
		}, specconst.CodeStateConflict},
		{"漏送未登记补偿", func(r *ProviderDirectoryRecovery) {
			r.MissedOrLateEvent, r.WatermarkRestored, r.AffectedSubjectsCovered = true, true, true
		}, specconst.CodeStateConflict},
		{"漏送仍放行敏感调用", func(r *ProviderDirectoryRecovery) {
			r.MissedOrLateEvent = true
			r.WatermarkRestored, r.CompensationQueued, r.AffectedSubjectsCovered = true, true, true
			r.SensitiveCallAllowed = true
		}, specconst.CodeStateConflict},
		{"补偿未覆盖受影响主体", func(r *ProviderDirectoryRecovery) {
			r.AuthorityVersionRollback = true
			r.WatermarkRestored, r.CompensationQueued = true, true
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := ProviderDirectoryRecovery{Mode: ProviderIncrementalRecovery,
				AuthorityReadbackAvailable: true}
			if tc.change != nil {
				tc.change(&r)
			}
			if got := ValidateProviderDirectoryRecovery(r); got != tc.want {
				t.Fatalf("对账判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}
