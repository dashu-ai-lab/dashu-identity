package identity

import (
	"context"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCD-02 承接网关凭证兑换与续签的机制层不变量。
// 权威基准为 API 分册 §3.3 与身份认证服务技术方案 §5 的短期凭据分档。
// 兑换与续签均在线核对原委托绑定及当前权限，不使用缓存正向许可。
// 凭证上界取委托、当前会话或租约、任务截止与配置上限的最早值。
// 领取窗口另作上界校验，四者取最早值之后仍不晚于领取窗口。
// 不以签名 TTL 或本地时钟推算代替在线权威判定。
// 各类凭据上界按类别登记具名常量，不合并为单一 TTL。
// 网关令牌 2 分钟、适配器最大 5 分钟、恢复窗 30 秒分属不同档位。
// TaskBFF 服务令牌 30 秒与执行读回凭据 30 秒也不共用常量。
// 幂等记录 24 小时只作非秘密记录保留期，不是凭据有效期。
// 正式网关令牌必须具备发送方约束：原生 DPoP 或可信工作负载证书绑定。
// 普通 Bearer 降级、自报设备号与自报受众一律按 403001 拒绝。
// audience 请求字段只作与服务端登记受众的一致性校验。
// 等值校验不构成对自报受众值的采信，不扩大授权范围。
// delegation_ref 只是持久事实引用，不能当作授权凭据使用。
// 续签只替换凭证，不重放结果未知的模型请求。
// 首次结果未知时保留原键查证，不换键、不伪造成功。
// 续签不得延长原委托截止，也不得越过当前租约或任务截止。
// 证书绑定与执行尝试同时成立，租约续期独立判定。
// 权威不可用按 503002 失败关闭，不返回部分凭据或成功空回执。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 在线核对只经窄端口读回当前事实，不直接更新账本。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 候选受众迁移与执行读回签发仍默认关闭、不注册路由。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部 DSN 时真实联库上界、并发续签与证书绑定实测未验证。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。

// 各类短期凭据上界与保留期的具名分档，互不合并。
const (
	GatewayTokenTTL             = 2 * time.Minute
	GatewayAdapterMaxTTL        = 5 * time.Minute
	GatewayRecoveryWindow       = 30 * time.Second
	GatewayIdempotencyRetention = 24 * time.Hour
	TaskBFFServiceTokenTTL      = 30 * time.Second
	WorkerExecutionReadTTL      = 30 * time.Second
	GatewayBoundCount           = 4
)

// GatewayCredentialBounds 是四类在线上界与领取窗口的读回事实。
type GatewayCredentialBounds struct {
	DelegationExpires, SessionOrLeaseExpires, TaskDeadline, ConfigLimit time.Time
	ClaimWindow                                                         time.Time
	Now                                                                 time.Time
}

// EarliestGatewayCredentialDeadline 返回四类上界的最早值。
// 零值上界即权威事实缺失，按零时间返回，由校验层拒绝。
func EarliestGatewayCredentialDeadline(b GatewayCredentialBounds) time.Time {
	limits := [GatewayBoundCount]time.Time{
		b.DelegationExpires, b.SessionOrLeaseExpires, b.TaskDeadline, b.ConfigLimit,
	}
	earliest := limits[0]
	for _, limit := range limits[1:] {
		// 任一上界缺失都不补造，交由校验层按结构不合法拒绝。
		if limit.IsZero() {
			return time.Time{}
		}
		if limit.Before(earliest) {
			earliest = limit
		}
	}
	if earliest.IsZero() {
		return time.Time{}
	}
	return earliest
}

// ValidateGatewayCredentialDeadline 断言签发截止恰为最早值且不晚于领取窗口。
func ValidateGatewayCredentialDeadline(b GatewayCredentialBounds, issued time.Time) int {
	earliest := EarliestGatewayCredentialDeadline(b)
	// 任一权威上界缺失或截止已过都不签发，不用本地 TTL 折算。
	if earliest.IsZero() || !earliest.After(b.Now) || b.ClaimWindow.IsZero() {
		return specconst.CodeInvalidStructure
	}
	if !issued.Equal(earliest) || issued.After(b.ClaimWindow) {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// GatewaySenderEvidence 是发送方约束与受众解析的读回事实。
type GatewaySenderEvidence struct {
	CertificateBound, DPoPProofBound           bool
	PlainBearerDowngrade, SelfReportedDeviceID bool
	RequestedAudience, ServerResolvedAudience  string
	DelegationRefUsedAsCredential              bool
}

// ValidateGatewaySenderConstraint 拒绝降级纯 Bearer、自报受众与自报设备号。
func ValidateGatewaySenderConstraint(e GatewaySenderEvidence) int {
	// 证书绑定或 DPoP 持有证明至少一类成立，普通 Bearer 不构成发送方约束。
	if !e.CertificateBound && !e.DPoPProofBound {
		return specconst.CodeForbidden
	}
	if e.PlainBearerDowngrade || e.SelfReportedDeviceID || e.DelegationRefUsedAsCredential {
		return specconst.CodeForbidden
	}
	// 受众由网关证书决定，正文只作一致性校验，不据此扩大范围。
	if e.ServerResolvedAudience == "" ||
		!runtimeIDs(e.ServerResolvedAudience, e.RequestedAudience) ||
		e.RequestedAudience != e.ServerResolvedAudience {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// GatewayRenewalReplay 登记续签的原键状态与模型请求结果。
type GatewayRenewalReplay struct {
	PriorCredential                                   string
	FirstResultUnknown, KeyChanged, FabricatedSuccess bool
	ModelRequestReplayed, DelegationExtended          bool
}

// ValidateGatewayRenewalReplay 断言续签只替换凭证，不重放未知结果模型请求。
func ValidateGatewayRenewalReplay(r GatewayRenewalReplay) int {
	if r.PriorCredential == "" {
		return specconst.CodeInvalidParameter
	}
	// 结果未知按原键查证，换键、伪造成功或重放模型请求均失败关闭。
	if r.FirstResultUnknown && (r.KeyChanged || r.FabricatedSuccess || r.ModelRequestReplayed) {
		return specconst.CodeAuthorizationDown
	}
	if r.ModelRequestReplayed || r.DelegationExtended || r.KeyChanged || r.FabricatedSuccess {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// GatewayCredentialAuthority 是在线核对的窄端口，不缓存正向许可。
type GatewayCredentialAuthority interface {
	ReadGatewayCredentialBounds(context.Context, string) (GatewayCredentialBounds, error)
}

// GatewayCredentialAdmission 协调在线读回与上界判定，缺权威即失败关闭。
type GatewayCredentialAdmission struct {
	Authority GatewayCredentialAuthority
}

// Deadline 返回权威最早值；失败时返回零值截止，不据此继续放行。
func (a *GatewayCredentialAdmission) Deadline(
	ctx context.Context, key string,
) (time.Time, int) {
	if a == nil || a.Authority == nil {
		return time.Time{}, specconst.CodeAuthorizationDown
	}
	bounds, err := a.Authority.ReadGatewayCredentialBounds(ctx, key)
	if err != nil {
		return time.Time{}, gatewayCredentialFailureCode(err)
	}
	earliest := EarliestGatewayCredentialDeadline(bounds)
	if code := ValidateGatewayCredentialDeadline(bounds, earliest); code != specconst.CodeSuccess {
		return time.Time{}, code
	}
	return earliest, specconst.CodeSuccess
}

// gatewayCredentialFailureCode 把哨兵与带码错误统一映射为登记码。
func gatewayCredentialFailureCode(err error) int {
	if errors.Is(err, ErrRequestMismatch) {
		return specconst.CodeIdempotencyConflict
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}
