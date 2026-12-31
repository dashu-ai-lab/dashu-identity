package identity

import (
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDRE-05 承接厂商事件收件箱与目录对账的机制层不变量。
// 权威基准为 API 分册 §2.9 与身份认证服务技术方案 §6。
// receiveProviderIdentityEvent 先验来源与连接归属。
// 厂商原生协议的确认只能在可靠持久接收之后发出。
// 验签或收件箱持久化失败按厂商重试契约返回失败。
// 失败不得写成平台写入成功，也不触发审批或消息事件。
// 收件箱按来源作用域与事件 ID 去重，不按正文或抵达顺序猜重。
// 重复或迟到事件不回退权威终态。
// 目录状态以权威读回及适用版本防乱序，不用本地时间戳排序。
// 权威版本回退、漏送与迟到通过全量／增量对账与水位恢复。
// 补偿队列只登记待恢复事项，不冒充已完成对账。
// 漏送、迟到或超新鲜度时受影响敏感操作失败关闭。
// 目录不可核验不得推定为正常，也不回落试点适配器。
// 原始字节受控最短留存且不存秘密，摘要只用于对账。
// 水位为接收侧单调事实，不由客户端自报推进。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 正式 SQL 基线保持只读，不新增别名或第二套收件箱。
// 候选目录对账入口仍默认关闭、不注册路由、不提级 GATE_PENDING。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部 DSN 与厂商回调夹具时真实验签、持久化与对账未实测。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 失败一律失败关闭，不返回部分事件结论或成功空回执。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 本期收敛只改变启用范围，不改变上述目标设计边界。
// 每类拒绝都由登记码表达，传输层不从文案猜测失败类别。

// 收件箱去重、水位与新鲜度分档的登记值集中声明。
const (
	ProviderEventMinRevision    = 1
	ProviderEventMinWatermark   = 0
	ProviderEventDedupKeyCount  = 2
	ProviderFreshnessBudget     = 5 * time.Minute
	ProviderFullReconciliation  = "FULL"
	ProviderIncrementalRecovery = "INCREMENTAL"
)

// ProviderEventIngress 登记厂商事件的验真、持久接收与确认顺序。
type ProviderEventIngress struct {
	SourceScope, EventID, DedupKey           string
	ConnectionOwnershipVerified              bool
	SignatureVerified                        bool
	Persisted, Acknowledged                  bool
	Watermark                                int64
	AuthorityRevision, CurrentRevision       int64
	AcceptedAt, CheckedAt                    time.Time
	FreshnessExceeded, TerminalStateReverted bool
	ApprovalTriggered, MessageEventEmitted   bool
}

// ValidateProviderEventIngress 断言先验来源与连接归属、持久后确认。
func ValidateProviderEventIngress(e ProviderEventIngress) int {
	// 来源、连接归属与去重键在进入持久化之前精确核对。
	if e.SourceScope == "" || e.EventID == "" ||
		e.DedupKey != e.SourceScope+"+"+e.EventID || !e.ConnectionOwnershipVerified {
		return specconst.CodeForbidden
	}
	// 验签或持久化失败按厂商重试契约返回失败，不发确认、不触发下游。
	if !e.SignatureVerified || !e.Persisted {
		return specconst.CodeDependencyUnavailable
	}
	if !e.Acknowledged || e.ApprovalTriggered || e.MessageEventEmitted {
		return specconst.CodeDependencyUnavailable
	}
	if e.Watermark < ProviderEventMinWatermark || e.AuthorityRevision < ProviderEventMinRevision ||
		e.AuthorityRevision < e.CurrentRevision || e.TerminalStateReverted {
		return specconst.CodeStateConflict
	}
	// 超新鲜度时受影响敏感操作失败关闭，不按正常状态放行。
	if e.FreshnessExceeded || e.AcceptedAt.IsZero() || e.CheckedAt.Before(e.AcceptedAt) ||
		e.CheckedAt.Sub(e.AcceptedAt) > ProviderFreshnessBudget {
		return specconst.CodeAuthorizationDown
	}
	return specconst.CodeSuccess
}

// ProviderDirectoryRecovery 登记漏送／迟到／版本回退的对账与补偿状态。
type ProviderDirectoryRecovery struct {
	Mode                                        string
	MissedOrLateEvent, AuthorityVersionRollback bool
	WatermarkRestored                           bool
	CompensationQueued                          bool
	AuthorityReadbackAvailable                  bool
	SensitiveCallAllowed                        bool
	AssumedNormalWhenUnverifiable               bool
	AffectedSubjectsCovered                     bool
}

// ValidateProviderDirectoryRecovery 断言对账恢复且受影响敏感调用拒绝。
func ValidateProviderDirectoryRecovery(r ProviderDirectoryRecovery) int {
	if r.Mode != ProviderFullReconciliation && r.Mode != ProviderIncrementalRecovery {
		return specconst.CodeInvalidParameter
	}
	// 目录不可核验不推定为正常，失败关闭不给正向结论。
	if !r.AuthorityReadbackAvailable || r.AssumedNormalWhenUnverifiable {
		return specconst.CodeAuthorizationDown
	}
	if !r.MissedOrLateEvent && !r.AuthorityVersionRollback {
		return specconst.CodeSuccess
	}
	// 漏送、迟到或版本回退须恢复水位、登记补偿并拒绝受影响敏感调用。
	if !r.WatermarkRestored || !r.CompensationQueued || !r.AffectedSubjectsCovered ||
		r.SensitiveCallAllowed {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}
