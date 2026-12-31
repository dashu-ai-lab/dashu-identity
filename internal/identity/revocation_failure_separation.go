package identity

import (
	"sync"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDRE-06 承接已确认撤权与权威不可用分离的机制层不变量。
// 权威基准为 API 分册 §2.2 与身份认证服务技术方案 §6。
// 已确认撤权与权威依赖不可用的结论、码与指标分开记录。
// 权威不可用一律返回 503/503002 并失败关闭。
// 权威不可用不得按 403001 处理，也不记入已确认撤权指标。
// 不伪装成已撤销，不返回成功空列表或部分撤权结论。
// 「身份撤权提交至拒绝」与「企业源变化至平台确认」为两个独立时延指标。
// 两指标不合并、不互相顶替，也不因通知延迟改写权威结论。
// 验收按目标类型和入口分别注入旧凭据、通知延迟、权威不可用与最终准入竞争。
// 旧凭据注入时新准入必须拒绝，不复用缓存许可或历史回执。
// 通知延迟只影响通知链路，不改变已提交的权威拒绝事实。
// 最终准入竞争只尝试取消并记录边界证据，不宣称原子封闭。
// 撤权与事件链路的结构化日志与审计索引不含令牌、验证码、证明原文、
// 回跳查询串或秘密，只保留脱敏诊断与业务安全审计关联字段。
// 并发同键只落一条事实与一条发件箱，回执保持原引用与原来时间。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 候选撤权生产授权器仍默认关闭、不注册路由、不提级 GATE_PENDING。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部 DSN 与消息通道时真实通知延迟、权威不可用与容量注入未实测。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 失败一律失败关闭，不返回部分事件结论或成功空回执。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 本期收敛只改变启用范围，不改变上述目标设计边界。
// 每类拒绝都由登记码表达，传输层不从文案猜测失败类别。

// 两类独立时延指标、四类注入口径与结论码的登记值集中声明。
const (
	RevocationDenyLatencyMetric   = "identity.revocation_commit_to_deny"
	DirectoryConfirmLatencyMetric = "enterprise_source_change_to_platform_confirm"
	RevocationInjectionCount      = 4
	ConfirmedRevocationCode       = specconst.CodeForbidden
	AuthorityDownCode             = specconst.CodeAuthorizationDown
)

var revocationInjectionCases = [...]string{
	"old_credential", "notification_delay", "authority_unavailable", "final_admission_race",
}

// RegisteredRevocationInjections 返回四类注入口径的登记副本。
func RegisteredRevocationInjections() []string {
	out := make([]string, len(revocationInjectionCases))
	copy(out, revocationInjectionCases[:])
	return out
}

// RevocationDecisionOutcome 登记一次结论的权威状态、码与指标副作用。
type RevocationDecisionOutcome struct {
	Code                                              int
	AuthorityAvailable, RevocationConfirmed           bool
	ConfirmedMetricRecorded, DependencyMetricRecorded bool
	EmptySuccessList, CachedPermitReused              bool
	DeniedNewAdmission                                bool
}

// ValidateRevocationDecisionOutcome 断言权威不可用失败关闭且不记入已确认指标。
func ValidateRevocationDecisionOutcome(o RevocationDecisionOutcome) int {
	if !o.AuthorityAvailable {
		// 权威不可用时只有 503002 失败关闭一类结论。
		if o.Code != AuthorityDownCode || o.RevocationConfirmed || o.ConfirmedMetricRecorded ||
			o.EmptySuccessList || o.DeniedNewAdmission || o.CachedPermitReused {
			return AuthorityDownCode
		}
		return specconst.CodeSuccess
	}
	if !o.RevocationConfirmed || o.Code != ConfirmedRevocationCode ||
		!o.ConfirmedMetricRecorded || o.EmptySuccessList || o.CachedPermitReused {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// RevocationLatencyMetrics 登记两个独立时延指标。
type RevocationLatencyMetrics struct {
	CommitToDeny, SourceChangeToConfirm   time.Duration
	MeasuredByTargetType, MeasuredByEntry bool
	MetricsMerged                         bool
}

// ValidateRevocationLatencyMetrics 断言两指标独立且按目标类型和入口分别测量。
func ValidateRevocationLatencyMetrics(m RevocationLatencyMetrics) int {
	if m.CommitToDeny <= 0 || m.SourceChangeToConfirm <= 0 ||
		!m.MeasuredByTargetType || !m.MeasuredByEntry || m.MetricsMerged {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// RevocationInjection 登记一类注入用例的状态与副作用。
type RevocationInjection struct {
	Case                            string
	Code                            int
	ExpectedCode                    int
	FactCommitted, NotificationSent bool
	CancellationAttempted           bool
	BoundaryEvidenceRecorded        bool
	ClaimsAtomicClosure             bool
	NewAdmissionAllowed             bool
}

// ValidateRevocationInjection 断言四类注入的状态与副作用分别成立。
func ValidateRevocationInjection(in RevocationInjection) int {
	if in.Code != in.ExpectedCode || in.ClaimsAtomicClosure {
		return specconst.CodeStateConflict
	}
	switch in.Case {
	case "old_credential":
		// 旧凭据注入只用于断言新准入被拒，不改变权威事实。
		if !in.FactCommitted || in.NewAdmissionAllowed {
			return specconst.CodeStateConflict
		}
	case "notification_delay":
		// 通知延迟不得改写已提交的权威拒绝事实。
		if !in.FactCommitted || in.NotificationSent {
			return specconst.CodeStateConflict
		}
	case "authority_unavailable":
		// 权威不可用失败关闭，不伪装成已撤销或成功空回执。
		if in.Code != AuthorityDownCode || in.NewAdmissionAllowed || !in.FactCommitted {
			return AuthorityDownCode
		}
	case "final_admission_race":
		// 最终准入竞争只尝试取消并记录边界证据。
		if !in.CancellationAttempted || !in.BoundaryEvidenceRecorded || in.NewAdmissionAllowed {
			return specconst.CodeStateConflict
		}
	default:
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidateRevocationLogRedaction 断言撤权日志与审计字段脱敏。
func ValidateRevocationLogRedaction(log WorkloadDiagnosticLog) int {
	return ValidateWorkloadDiagnosticLog(log)
}

// RevocationCommitCoordinator 以互斥条件写模拟同键原子提交，供并发复验。
type RevocationCommitCoordinator struct {
	mu            sync.Mutex
	facts, outbox int
	id            string
	at            time.Time
}

// Commit 并发同键只提交一次事实与一条发件箱，重放返回同一原回执。
func (c *RevocationCommitCoordinator) Commit(id string, at time.Time) RevocationAtomicCommit {
	if c == nil {
		return RevocationAtomicCommit{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.id == "" {
		c.id, c.at = id, at
		c.facts, c.outbox = RevocationFactCount, RevocationOutboxCount
	}
	return RevocationAtomicCommit{
		FactCommitted: true, AuditCommitted: true, OutboxCommitted: true, SameTransaction: true,
		FactCount: c.facts, OutboxCount: c.outbox,
		OriginalID: id, ReturnedID: c.id, OriginalAt: at, ReturnedAt: c.at,
	}
}
