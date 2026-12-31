package identity

import (
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.5 的领域用例只覆盖机制层不变量与四类注入反例，不联库、不注册候选路由。

// TestValidateRevocationDecisionOutcome 覆盖权威不可用与已确认撤权分离。
func TestValidateRevocationDecisionOutcome(t *testing.T) {
	cases := []struct {
		name string
		out  RevocationDecisionOutcome
		want int
	}{
		{"权威不可用失败关闭", RevocationDecisionOutcome{Code: AuthorityDownCode,
			DependencyMetricRecorded: true}, specconst.CodeSuccess},
		{"已确认撤权", RevocationDecisionOutcome{Code: ConfirmedRevocationCode, AuthorityAvailable: true,
			RevocationConfirmed: true, ConfirmedMetricRecorded: true}, specconst.CodeSuccess},
		{"不可用误按 403001", RevocationDecisionOutcome{Code: ConfirmedRevocationCode}, AuthorityDownCode},
		{"不可用误记已确认指标", RevocationDecisionOutcome{Code: AuthorityDownCode,
			ConfirmedMetricRecorded: true}, AuthorityDownCode},
		{"不可用返回成功空列表", RevocationDecisionOutcome{Code: AuthorityDownCode,
			EmptySuccessList: true}, AuthorityDownCode},
		{"不可用宣称新准入已拒绝", RevocationDecisionOutcome{Code: AuthorityDownCode,
			DeniedNewAdmission: true}, AuthorityDownCode},
		{"已确认却记依赖指标", RevocationDecisionOutcome{Code: ConfirmedRevocationCode,
			AuthorityAvailable: true, RevocationConfirmed: true, ConfirmedMetricRecorded: true,
			DependencyMetricRecorded: true}, specconst.CodeSuccess},
		{"已确认缺指标登记", RevocationDecisionOutcome{Code: ConfirmedRevocationCode,
			AuthorityAvailable: true, RevocationConfirmed: true}, specconst.CodeStateConflict},
		{"已确认复用缓存许可", RevocationDecisionOutcome{Code: ConfirmedRevocationCode,
			AuthorityAvailable: true, RevocationConfirmed: true, ConfirmedMetricRecorded: true,
			CachedPermitReused: true}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateRevocationDecisionOutcome(tc.out); got != tc.want {
				t.Fatalf("结论判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationLatencyMetrics 覆盖两个独立时延指标。
func TestValidateRevocationLatencyMetrics(t *testing.T) {
	cases := []struct {
		name   string
		change func(*RevocationLatencyMetrics)
		want   int
	}{
		{"两指标分别测量", nil, specconst.CodeSuccess},
		{"指标合并", func(m *RevocationLatencyMetrics) { m.MetricsMerged = true },
			specconst.CodeStateConflict},
		{"未按目标类型测量", func(m *RevocationLatencyMetrics) { m.MeasuredByTargetType = false },
			specconst.CodeStateConflict},
		{"未按入口测量", func(m *RevocationLatencyMetrics) { m.MeasuredByEntry = false },
			specconst.CodeStateConflict},
		{"提交至拒绝指标缺失", func(m *RevocationLatencyMetrics) { m.CommitToDeny = 0 },
			specconst.CodeStateConflict},
		{"源变化至确认指标缺失", func(m *RevocationLatencyMetrics) {
			m.SourceChangeToConfirm = 0
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := RevocationLatencyMetrics{CommitToDeny: time.Second,
				SourceChangeToConfirm: 2 * time.Second,
				MeasuredByTargetType:  true, MeasuredByEntry: true}
			if tc.change != nil {
				tc.change(&m)
			}
			if got := ValidateRevocationLatencyMetrics(m); got != tc.want {
				t.Fatalf("指标判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationInjection 覆盖四类注入的状态与副作用。
func TestValidateRevocationInjection(t *testing.T) {
	cases := []struct {
		name string
		in   RevocationInjection
		want int
	}{
		{"旧凭据", RevocationInjection{Case: "old_credential", Code: ConfirmedRevocationCode,
			ExpectedCode: ConfirmedRevocationCode, FactCommitted: true}, specconst.CodeSuccess},
		{"通知延迟", RevocationInjection{Case: "notification_delay", Code: specconst.CodeSuccess,
			ExpectedCode: specconst.CodeSuccess, FactCommitted: true}, specconst.CodeSuccess},
		{"权威不可用", RevocationInjection{Case: "authority_unavailable", Code: AuthorityDownCode,
			ExpectedCode: AuthorityDownCode, FactCommitted: true}, specconst.CodeSuccess},
		{"最终准入竞争", RevocationInjection{Case: "final_admission_race",
			Code: specconst.CodeStateConflict, ExpectedCode: specconst.CodeStateConflict,
			CancellationAttempted: true, BoundaryEvidenceRecorded: true}, specconst.CodeSuccess},
		{"旧凭据仍放行新准入", RevocationInjection{Case: "old_credential",
			Code: ConfirmedRevocationCode, ExpectedCode: ConfirmedRevocationCode,
			FactCommitted: true, NewAdmissionAllowed: true}, specconst.CodeStateConflict},
		{"通知延迟改写事实", RevocationInjection{Case: "notification_delay",
			Code: specconst.CodeSuccess, ExpectedCode: specconst.CodeSuccess},
			specconst.CodeStateConflict},
		{"不可用伪装成已撤销", RevocationInjection{Case: "authority_unavailable",
			Code: ConfirmedRevocationCode, ExpectedCode: AuthorityDownCode,
			FactCommitted: true}, specconst.CodeStateConflict},
		{"竞争宣称原子封闭", RevocationInjection{Case: "final_admission_race",
			Code: specconst.CodeStateConflict, ExpectedCode: specconst.CodeStateConflict,
			CancellationAttempted: true, BoundaryEvidenceRecorded: true,
			ClaimsAtomicClosure: true}, specconst.CodeStateConflict},
		{"未登记注入类别", RevocationInjection{Case: "unknown", Code: specconst.CodeSuccess,
			ExpectedCode: specconst.CodeSuccess}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateRevocationInjection(tc.in); got != tc.want {
				t.Fatalf("注入判定 %d，期望 %d", got, tc.want)
			}
		})
	}
	if len(RegisteredRevocationInjections()) != RevocationInjectionCount {
		t.Fatal("四类注入口径登记数量不符")
	}
}

// TestValidateRevocationLogRedaction 覆盖撤权链路日志脱敏。
func TestValidateRevocationLogRedaction(t *testing.T) {
	cases := []struct {
		name string
		log  WorkloadDiagnosticLog
		want int
	}{
		{"仅登记关联字段", WorkloadDiagnosticLog{
			OrdinaryLogFields: []string{"request_id", "revocation_id"}}, specconst.CodeSuccess},
		{"令牌进日志", WorkloadDiagnosticLog{
			OrdinaryLogFields: []string{"access_token"}}, specconst.CodeInvalidStructure},
		{"证明原文进审计", WorkloadDiagnosticLog{
			AuditFullText: []string{"proof_jwt"}}, specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateRevocationLogRedaction(tc.log); got != tc.want {
				t.Fatalf("脱敏判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestConcurrentRevocationCommitUnderRace 以 8 并发同键覆盖撤权竞争。
func TestConcurrentRevocationCommitUnderRace(t *testing.T) {
	var coordinator RevocationCommitCoordinator
	now := time.Now()
	const workers = 8
	results := make([]RevocationAtomicCommit, workers)
	var wg sync.WaitGroup
	for index := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = coordinator.Commit("revocation-0001", now)
		}(index)
	}
	wg.Wait()
	for index, got := range results {
		if ValidateRevocationAtomicCommit(got) != specconst.CodeSuccess ||
			got.ReturnedID != "revocation-0001" || !got.ReturnedAt.Equal(now) ||
			got.FactCount != RevocationFactCount || got.OutboxCount != RevocationOutboxCount {
			t.Fatalf("并发结果 %d 未保持恰一事实与同一原回执", index)
		}
	}
}
