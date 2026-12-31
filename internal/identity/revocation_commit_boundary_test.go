package identity

import (
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.2 的领域用例只覆盖机制层不变量与在线验权点反例，不联库、不注册候选路由。

func revocationCommitFixture(now time.Time) RevocationAtomicCommit {
	return RevocationAtomicCommit{FactCommitted: true, AuditCommitted: true,
		OutboxCommitted: true, SameTransaction: true,
		FactCount: RevocationFactCount, OutboxCount: RevocationOutboxCount,
		OriginalID: "revocation-0001", ReturnedID: "revocation-0001",
		OriginalAt: now, ReturnedAt: now}
}

// TestValidateRevocationAtomicCommit 覆盖原子提交、回执幂等与候选仓储。
func TestValidateRevocationAtomicCommit(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		change func(*RevocationAtomicCommit)
		want   int
	}{
		{"同事务恰一事实与发件箱", nil, specconst.CodeSuccess},
		{"结果未知", func(c *RevocationAtomicCommit) { c.ResultUnknown = true },
			specconst.CodeAuthorizationDown},
		{"同键异参", func(c *RevocationAtomicCommit) { c.SameKeyDifferentParams = true },
			specconst.CodeIdempotencyConflict},
		{"候选仓储冒充正式入口", func(c *RevocationAtomicCommit) { c.CandidateStoreOnly = true },
			specconst.CodeStateConflict},
		{"审计未同事务", func(c *RevocationAtomicCommit) { c.SameTransaction = false },
			specconst.CodeStateConflict},
		{"两条撤权事实", func(c *RevocationAtomicCommit) { c.FactCount++ },
			specconst.CodeStateConflict},
		{"两条发件箱", func(c *RevocationAtomicCommit) { c.OutboxCount++ },
			specconst.CodeStateConflict},
		{"依赖批量更新令牌", func(c *RevocationAtomicCommit) { c.BulkTokenUpdateRequired = true },
			specconst.CodeStateConflict},
		{"重放改写引用", func(c *RevocationAtomicCommit) { c.ReturnedID = "other" },
			specconst.CodeStateConflict},
		{"重放改写时间", func(c *RevocationAtomicCommit) {
			c.ReturnedAt = c.OriginalAt.Add(time.Second)
		}, specconst.CodeStateConflict},
		{"缺发件箱提交", func(c *RevocationAtomicCommit) { c.OutboxCommitted = false },
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := revocationCommitFixture(now)
			if tc.change != nil {
				tc.change(&c)
			}
			if got := ValidateRevocationAtomicCommit(c); got != tc.want {
				t.Fatalf("原子提交判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationAdmissionPoint 覆盖提交后新准入四点拒绝。
func TestValidateRevocationAdmissionPoint(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		point  string
		change func(*RevocationAdmissionPoint)
		want   int
	}{
		{"桌面 Web 签发续期", OnlinePointDesktopWeb, nil, specconst.CodeForbidden},
		{"控制面会话核验", OnlinePointControlPlane, nil, specconst.CodeForbidden},
		{"后台委托兑换", OnlinePointBackground, nil, specconst.CodeForbidden},
		{"Higress 新准入", OnlinePointHigress, nil, specconst.CodeForbidden},
		{"未登记验权点", "other", nil, specconst.CodeInvalidParameter},
		{"权威不可用", OnlinePointHigress,
			func(p *RevocationAdmissionPoint) { p.AuthorityAvailable = false },
			specconst.CodeAuthorizationDown},
		{"未消费撤权事实", OnlinePointHigress,
			func(p *RevocationAdmissionPoint) { p.ConsumesRevocationFact = false },
			specconst.CodeStateConflict},
		{"复用缓存许可", OnlinePointHigress,
			func(p *RevocationAdmissionPoint) { p.CachedPermitReused = true },
			specconst.CodeStateConflict},
		{"复用历史回执", OnlinePointHigress,
			func(p *RevocationAdmissionPoint) { p.HistoricalReceiptReused = true },
			specconst.CodeStateConflict},
		{"提交前准入不属新准入", OnlinePointHigress,
			func(p *RevocationAdmissionPoint) { p.RequestedAt = now.Add(-time.Minute) },
			specconst.CodeSuccess},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := RevocationAdmissionPoint{Point: tc.point, RevocationCommittedAt: now,
				RequestedAt: now.Add(time.Second), AuthorityAvailable: true,
				ConsumesRevocationFact: true}
			if tc.change != nil {
				tc.change(&p)
			}
			if got := ValidateRevocationAdmissionPoint(p); got != tc.want {
				t.Fatalf("在线验权判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationBoundary 覆盖 REV-03 窗口只记录边界证据。
func TestValidateRevocationBoundary(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		change func(*RevocationBoundary)
		want   int
	}{
		{"窗口竞争只尝试取消", nil, specconst.CodeSuccess},
		{"宣称跨域原子封闭", func(b *RevocationBoundary) { b.ClaimsAtomicClosure = true },
			specconst.CodeStateConflict},
		{"宣称零竞态", func(b *RevocationBoundary) { b.ClaimsZeroRace = true },
			specconst.CodeStateConflict},
		{"宣称已回收已发送数据", func(b *RevocationBoundary) { b.ClaimsRecoveredSentData = true },
			specconst.CodeStateConflict},
		{"无取消尝试", func(b *RevocationBoundary) { b.CancellationAttempted = false },
			specconst.CodeStateConflict},
		{"无边界证据", func(b *RevocationBoundary) { b.BoundaryEvidenceRecorded = false },
			specconst.CodeStateConflict},
		{"未逐次独立在线验权", func(b *RevocationBoundary) { b.IndependentOnlineChecks = false },
			specconst.CodeStateConflict},
		{"窗口顺序颠倒", func(b *RevocationBoundary) { b.ClosedAt = now.Add(-time.Second) },
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := RevocationBoundary{CommittedAt: now, ClosedAt: now.Add(time.Minute),
				RequestedAt: now.Add(time.Second), CancellationAttempted: true,
				BoundaryEvidenceRecorded: true, IndependentOnlineChecks: true}
			if tc.change != nil {
				tc.change(&b)
			}
			if got := ValidateRevocationBoundary(b); got != tc.want {
				t.Fatalf("边界判定 %d，期望 %d", got, tc.want)
			}
		})
	}
	if RevocationCommitTime != "t0" || RevocationCloseTime != "t2" ||
		len(RegisteredOnlineRevocationPoints()) != OnlinePointCount {
		t.Fatal("t0／t2 边界与四点登记不得改写")
	}
}
