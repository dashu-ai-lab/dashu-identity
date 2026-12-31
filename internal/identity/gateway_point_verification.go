package identity

import (
	"context"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCD-03 承接网关令牌双次时点核验的机制层不变量。
// 权威基准为 API 分册 §3.4 与 §3.4.1 P0-BG 双次核验目标门禁。
// verifyGatewayToken 以实际网关 mTLS 证书决定 audience。
// 按 admission 与 pre_upstream 两阶段对同一物理 invocation_id 作只读判定。
// 两次均以 valid_until=checked_at 作时点判定，不产生未来有效的物理发送许可。
// 第一次核验发生在额度预占之前，第二次在首次发送权之后、实际出站之前。
// 两次必须关联同一调用绑定与各自不同的 Identity 请求号。
// 第二次必须查当前权威、比对原绑定，不复用首次许可或正向结论。
// 不得缓存正向许可，不写计量，不产生额度预占或首次发送权。
// 不两次消费原始网关请求的证明，也不凭凭据标识推定持有者。
// 失败、错绑或结果未知均不出站，按失败关闭给出正式依赖错误。
// 撤权已提交后复用先前核验成功结论按 403001 拒绝。
// 权威不可用按 503002 失败关闭，不回落到旧会话缓存或试点适配器。
// invocation_id、阶段与结果只进入受信审计，不从外部自报认定。
// 回执字段固定包含归因、策略版本与任务或项目引用。
// 员工标识键必须有，仅获准无人归因应用可空。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 在线核验只经窄端口读回当前事实，不直接更新账本。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改现行 WORKER 报文，不把 invocation_id 或 stage 加进严格对象。
// 不注册候选路由、不生成生产客户端、不提级 GATE_PENDING。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺 Higress／计量联合联验时双次关联与出站证据未实测。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。

// 两阶段、时点判定等式与回执字段的登记值集中声明。
const (
	GatewayStageAdmission   = "admission"
	GatewayStagePreUpstream = "pre_upstream"
	GatewayStageCount       = 2
)

var (
	gatewayVerificationStages = [...]string{GatewayStageAdmission, GatewayStagePreUpstream}
	// 时点回执的固定字段，employee_id 键必须有但可为空。
	gatewayPointResultFields = [...]string{
		"delegation_ref", "tenant_id", "employee_id", "policy_revision", "task_ref", "project_ref",
	}
)

// GatewayPointResultFields 返回时点回执固定字段的登记副本。
func GatewayPointResultFields() []string {
	out := make([]string, len(gatewayPointResultFields))
	copy(out, gatewayPointResultFields[:])
	return out
}

// GatewayPointDecision 是一次只读时点核验的权威结论与副作用断言。
type GatewayPointDecision struct {
	InvocationID, Stage, RequestID string
	BindingDigest                  string
	CheckedAt, ValidUntil          time.Time
	AuthorityAvailable             bool
	RevocationCommitted            bool
	PositiveCached                 bool
	QuotaReserved, FirstSendPermit bool
	ProofConsumedTwice             bool
	MeteringWritten                bool
	EmployeeKeyPresent             bool
	Fields                         []string
}

// ValidateGatewayPointDecision 断言时点判定、无缓存与无写入副作用。
func ValidateGatewayPointDecision(d GatewayPointDecision) int {
	// 阶段、调用标识、请求号与绑定摘要都由受信入口登记，不从外部自报认定。
	if !runtimeIDs(d.InvocationID, d.Stage, d.RequestID, d.BindingDigest) ||
		len(d.Stage) == 0 || !gatewayStage(d.Stage) {
		return specconst.CodeInvalidParameter
	}
	// 权威不可用与已确认撤权优先于任何成功结论，不回落缓存。
	if !d.AuthorityAvailable {
		return specconst.CodeAuthorizationDown
	}
	if d.RevocationCommitted {
		return specconst.CodeForbidden
	}
	// valid_until 必须等于 checked_at，不给未来有效的物理发送许可。
	if d.CheckedAt.IsZero() || !d.ValidUntil.Equal(d.CheckedAt) {
		return specconst.CodeStateConflict
	}
	// 额度预占、首次发送权、计量写入、证明二次消费与正向许可缓存均禁止。
	if d.PositiveCached || d.QuotaReserved || d.FirstSendPermit ||
		d.ProofConsumedTwice || d.MeteringWritten {
		return specconst.CodeStateConflict
	}
	if !d.EmployeeKeyPresent || len(d.Fields) != len(gatewayPointResultFields) {
		return specconst.CodeInvalidStructure
	}
	return specconst.CodeSuccess
}

// gatewayStage 只认两个登记阶段，不扩写候选阶段。
func gatewayStage(stage string) bool {
	for _, registered := range gatewayVerificationStages {
		if stage == registered {
			return true
		}
	}
	return false
}

// ValidateGatewayStageLink 断言两次核验关联同一物理调用且第二次独立在线判定。
func ValidateGatewayStageLink(first, second GatewayPointDecision) int {
	for _, d := range [GatewayStageCount]GatewayPointDecision{first, second} {
		if code := ValidateGatewayPointDecision(d); code != specconst.CodeSuccess {
			return code
		}
	}
	// 同一 invocation_id、同一原绑定、两次不同请求号、阶段顺序固定。
	if first.InvocationID != second.InvocationID || first.BindingDigest != second.BindingDigest ||
		first.RequestID == second.RequestID || first.Stage != GatewayStageAdmission ||
		second.Stage != GatewayStagePreUpstream {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// GatewayPointAuthority 是每次独立在线核验的窄端口，不缓存正向许可。
type GatewayPointAuthority interface {
	VerifyGatewayPoint(context.Context, string, string) (GatewayPointDecision, error)
}

// GatewayPointAdmission 协调时点核验，缺权威即失败关闭。
type GatewayPointAdmission struct {
	Authority GatewayPointAuthority
}

// Verify 按阶段读取当前权威结论；失败时返回零值结论，不据此放行。
func (a *GatewayPointAdmission) Verify(
	ctx context.Context, stage, invocationID string,
) (GatewayPointDecision, int) {
	var empty GatewayPointDecision
	if a == nil || a.Authority == nil || !gatewayStage(stage) || !runtimeIDs(invocationID) {
		return empty, specconst.CodeAuthorizationDown
	}
	decision, err := a.Authority.VerifyGatewayPoint(ctx, stage, invocationID)
	if err != nil {
		return empty, gatewayPointFailureCode(err)
	}
	if decision.Stage != stage || decision.InvocationID != invocationID {
		return empty, specconst.CodeStateConflict
	}
	if code := ValidateGatewayPointDecision(decision); code != specconst.CodeSuccess {
		return empty, code
	}
	return decision, specconst.CodeSuccess
}

// gatewayPointFailureCode 把哨兵与带码错误统一映射为登记码。
func gatewayPointFailureCode(err error) int {
	if errors.Is(err, ErrRequestMismatch) {
		return specconst.CodeIdempotencyConflict
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}
