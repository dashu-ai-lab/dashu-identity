package identity

import (
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDRE-02／IDRE-03 承接原子撤权事实、发件箱与在线验权点边界。
// 权威基准为 API 分册 §2.2／§2.9 与身份认证服务技术方案 §6。
// 受理 200 以权威拒绝状态或单调修订、身份审计与发件箱同事务原子提交为准。
// 撤权事务不得依赖批量更新全部令牌。
// 同范围同键同参并发仅产生一条撤权事实和一条发件箱记录。
// 重放只返回原 revocation_id 与原 revoked_at，不改写或续期。
// 同键异参按 409002 拒绝，并发结果无法确认按 503002 失败关闭。
// 候选 SQL 已持久化撤权记录和发件箱不等于生产授权器已装配。
// 候选仓储写入不向正式环境注册，也不宣称下游已在线消费。
// 四类在线验权点分别为桌面/Web 新签发与续期、控制面/任务中心会话核验、
// 后台来源登记与 Worker 委托签发/兑换/续签、Higress 每次新准入及出站前复核。
// 四点须消费提交后的撤权事实，在新准入时立即拒绝。
// 「平台身份撤权提交之后开始的新准入必须拒绝」与跨域 t0→t2 边界分开陈述。
// IDRE-03 的 t0 是权威提交时刻，t2 是围栏内封闭生效时刻。
// 跨域窗口只承诺边界可证明与逐次独立在线验权。
// MUST NOT 写成跨域原子顺序、零竞态或已回收已发送数据。
// t0 之后已越过最终准入检查的外部节点请求只尝试向上游取消。
// 取消尝试与边界证据登记不影响「新准入立即拒绝」的 Identity 侧承诺。
// 新准入拒绝返回 403001，不复用历史回执或缓存正向许可。
// 权威不可用返回 503002，不按 403001 记入已确认撤权。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// REV-03 保持 GATE_PENDING，不提级、不代签、不解除门禁。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部 DSN 与 Higress／计量联验时真实四点消费与窗口竞争未实测。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 失败一律失败关闭，不返回部分撤权结论或成功空回执。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 本期收敛只改变启用范围，不改变上述目标设计边界。

// 在线验权点、REV-03 时刻与原子提交数量集中登记。
const (
	OnlinePointDesktopWeb   = "DESKTOP_WEB_ISSUE_RENEW"
	OnlinePointControlPlane = "CONTROL_PLANE_SESSION_VERIFY"
	OnlinePointBackground   = "BACKGROUND_DELEGATION_EXCHANGE"
	OnlinePointHigress      = "HIGRESS_ADMISSION_PRE_UPSTREAM"
	OnlinePointCount        = 4
	RevocationCommitTime    = "t0"
	RevocationCloseTime     = "t2"
	RevocationFactCount     = 1
	RevocationOutboxCount   = 1
)

var onlineRevocationPoints = [...]string{
	OnlinePointDesktopWeb, OnlinePointControlPlane, OnlinePointBackground, OnlinePointHigress,
}

// RegisteredOnlineRevocationPoints 返回四点登记副本，供测试与目录核对。
func RegisteredOnlineRevocationPoints() []string {
	out := make([]string, len(onlineRevocationPoints))
	copy(out, onlineRevocationPoints[:])
	return out
}

// RevocationAtomicCommit 登记同事务提交与回执幂等的状态与副作用。
type RevocationAtomicCommit struct {
	FactCommitted, AuditCommitted, OutboxCommitted bool
	SameTransaction                                bool
	FactCount, OutboxCount                         int
	BulkTokenUpdateRequired                        bool
	SameKeyDifferentParams                         bool
	ResultUnknown                                  bool
	OriginalID, ReturnedID                         string
	OriginalAt, ReturnedAt                         time.Time
	CandidateStoreOnly                             bool
}

// ValidateRevocationAtomicCommit 断言同事务恰一事实与恰一发件箱。
func ValidateRevocationAtomicCommit(c RevocationAtomicCommit) int {
	// 结果未知与同键异参优先于任何成功结论，不伪造受理回执。
	if c.ResultUnknown {
		return specconst.CodeAuthorizationDown
	}
	if c.SameKeyDifferentParams {
		return specconst.CodeIdempotencyConflict
	}
	if c.CandidateStoreOnly {
		return specconst.CodeStateConflict
	}
	if !c.FactCommitted || !c.AuditCommitted || !c.OutboxCommitted || !c.SameTransaction ||
		c.BulkTokenUpdateRequired || c.FactCount != RevocationFactCount ||
		c.OutboxCount != RevocationOutboxCount {
		return specconst.CodeStateConflict
	}
	// 重放只返回原 revocation_id 与原 revoked_at。
	if c.OriginalID == "" || c.ReturnedID != c.OriginalID ||
		!c.ReturnedAt.Equal(c.OriginalAt) {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// RevocationAdmissionPoint 是撤权提交后新准入的在线判定。
type RevocationAdmissionPoint struct {
	Point                   string
	RevocationCommittedAt   time.Time
	RequestedAt             time.Time
	AuthorityAvailable      bool
	ConsumesRevocationFact  bool
	CachedPermitReused      bool
	HistoricalReceiptReused bool
}

// ValidateRevocationAdmissionPoint 断言提交后的新准入按 403001 拒绝。
func ValidateRevocationAdmissionPoint(p RevocationAdmissionPoint) int {
	if !onlinePoint(p.Point) {
		return specconst.CodeInvalidParameter
	}
	// 权威不可用失败关闭，不伪装成已撤销结论。
	if !p.AuthorityAvailable {
		return specconst.CodeAuthorizationDown
	}
	if !p.ConsumesRevocationFact || p.CachedPermitReused || p.HistoricalReceiptReused {
		return specconst.CodeStateConflict
	}
	// 权威提交之后开始的新准入必须拒绝，不复用历史回执。
	if !p.RequestedAt.Before(p.RevocationCommittedAt) || p.RevocationCommittedAt.IsZero() {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// onlinePoint 只认四类登记验权点，不扩写候选入口。
func onlinePoint(point string) bool {
	for _, registered := range onlineRevocationPoints {
		if point == registered {
			return true
		}
	}
	return false
}

// RevocationBoundary 登记 REV-03 跨域窗口的状态与边界证据。
type RevocationBoundary struct {
	CommittedAt, ClosedAt, RequestedAt time.Time
	CancellationAttempted              bool
	BoundaryEvidenceRecorded           bool
	ClaimsAtomicClosure                bool
	ClaimsZeroRace                     bool
	ClaimsRecoveredSentData            bool
	IndependentOnlineChecks            bool
}

// ValidateRevocationBoundary 断言 t0→t2 只记录边界证据、不宣称原子封闭。
func ValidateRevocationBoundary(b RevocationBoundary) int {
	// 窗口顺序与边界证据是「可证明」的最低条件。
	if b.CommittedAt.IsZero() || b.ClosedAt.Before(b.CommittedAt) ||
		!b.RequestedAt.Before(b.ClosedAt) || !b.CancellationAttempted ||
		!b.BoundaryEvidenceRecorded || !b.IndependentOnlineChecks {
		return specconst.CodeStateConflict
	}
	// 跨域原子顺序、零竞态与已发送数据回收都不能由 Identity 侧宣称。
	if b.ClaimsAtomicClosure || b.ClaimsZeroRace || b.ClaimsRecoveredSentData {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}
