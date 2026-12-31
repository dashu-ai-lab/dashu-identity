package identity

import (
	"context"
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDRE-01 承接撤权目标与授权证据的机制层不变量。
// 权威基准为 API 分册 §2.1／§2.2 与身份认证服务技术方案 §6。
// submitIdentityRevocation 在写入前核验直连调用方与可信环境。
// 同键重放同样先重新授权，不绕过证据核验与动作权限。
// 环境由受信调用方登记确定，客户端不得自报环境。
// target_kind 只允许 binding、session、employee、delegation 四类。
// reason 只允许五类登记枚举，不自行扩写或按文案猜测。
// evidence_ref 必须来自获准权威且绑定实际对象与原因。
// 未校验的源 payload 不得作为授权证据使用。
// 证据不匹配按 400003／403001 拒绝，不写权威拒绝事实。
// 不写事实即不发事件，也不产生审计成功结论。
// 单来源解绑只撤销依赖该来源的会话与绑定委托。
// 单会话退出只撤销该会话及其绑定委托。
// 员工全局停用才拒绝双端会话及员工归因的后台授权。
// 独立有效授权不被局部撤权误伤。
// 撤权粒度与证据判定分开登记，不互相顶替。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 授权器只经窄端口给出可信主体与证据结论。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 候选撤权生产授权器仍默认关闭、不注册路由。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部 DSN 时真实授权证据在线读回与并发写入未实测。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 失败一律失败关闭，不返回部分撤权事实或成功空回执。
// 每类拒绝都由登记码表达，传输层不从文案猜测失败类别。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 本期收敛只改变启用范围，不改变上述目标设计边界。

// 四类目标、五类原因与局部撤权粒度的登记值集中声明。
const (
	RevocationTargetBinding    = "binding"
	RevocationTargetSession    = "session"
	RevocationTargetEmployee   = "employee"
	RevocationTargetDelegation = "delegation"
	RevocationKindCount        = 4
	RevocationReasonCount      = 5
	RevocationScopeFieldCount  = 5
	RevocationLocalScopeCount  = 2
)

var (
	revocationKinds = [...]string{
		RevocationTargetBinding, RevocationTargetSession, RevocationTargetEmployee, RevocationTargetDelegation,
	}
	revocationReasons = [...]string{
		"source_unlinked", "employee_disabled", "device_unmanaged", "manual_security", "delegation_invalidated",
	}
	// 局部撤权只影响依赖该来源或该会话的会话与绑定委托。
	revocationLocalKinds = [...]string{RevocationTargetBinding, RevocationTargetSession}
)

// RegisteredRevocationKinds 返回四类目标的登记副本。
func RegisteredRevocationKinds() []string {
	out := make([]string, len(revocationKinds))
	copy(out, revocationKinds[:])
	return out
}

// RegisteredRevocationReasons 返回五类原因的登记副本。
func RegisteredRevocationReasons() []string {
	out := make([]string, len(revocationReasons))
	copy(out, revocationReasons[:])
	return out
}

// RevocationEvidence 是获准权威读回的证据结论，不是请求源 payload。
type RevocationEvidence struct {
	EvidenceRef                                 string
	ApprovedAuthority                           bool
	BoundTargetKind, BoundTargetID, BoundReason string
	ClientReportedEnvironment                   string
	SourcePayloadUnverified                     bool
	Replay                                      bool
}

// ValidateRevocationEvidence 断言证据绑定实际对象与原因且环境来自受信登记。
func ValidateRevocationEvidence(scope RevocationScope, evidence RevocationEvidence) int {
	if !validRevocationKind(scope.TargetKind) || !validRevocationReason(scope.Reason) ||
		!runtimeIDs(scope.TargetID, scope.TenantID, scope.EvidenceRef) ||
		scope.TargetID == "." || scope.TargetID == ".." {
		return specconst.CodeInvalidParameter
	}
	// 客户端自报环境与未校验的源 payload 都不能进入授权证据。
	if evidence.ClientReportedEnvironment != "" || evidence.SourcePayloadUnverified {
		return specconst.CodeForbidden
	}
	if !evidence.ApprovedAuthority || evidence.EvidenceRef != scope.EvidenceRef ||
		evidence.BoundTargetKind != scope.TargetKind || evidence.BoundTargetID != scope.TargetID ||
		evidence.BoundReason != scope.Reason {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// RevocationAuthorityPort 是写入前（含重放）重新授权的窄端口。
type RevocationAuthorityPort interface {
	AuthorizeRevocation(context.Context, RevocationScope) (RevocationEvidence, RevocationPrincipal, error)
}

// RevocationAdmission 协调重新授权与证据判定，缺权威即失败关闭。
type RevocationAdmission struct {
	Authority RevocationAuthorityPort
}

// Authorize 返回可信证据与主体；失败时不写事实、不发事件。
func (a *RevocationAdmission) Authorize(
	ctx context.Context, scope RevocationScope,
) (RevocationEvidence, RevocationPrincipal, int) {
	if a == nil || a.Authority == nil {
		return RevocationEvidence{}, RevocationPrincipal{}, specconst.CodeAuthorizationDown
	}
	evidence, principal, err := a.Authority.AuthorizeRevocation(ctx, scope)
	if err != nil {
		return RevocationEvidence{}, RevocationPrincipal{}, revocationFailureCode(err)
	}
	if !principal.valid() {
		return RevocationEvidence{}, RevocationPrincipal{}, specconst.CodeAuthorizationDown
	}
	if code := ValidateRevocationEvidence(scope, evidence); code != specconst.CodeSuccess {
		return RevocationEvidence{}, RevocationPrincipal{}, code
	}
	return evidence, principal, specconst.CodeSuccess
}

// RevocationGranularity 登记局部与全局撤权的影响范围断言。
type RevocationGranularity struct {
	TargetKind                                        string
	RevokesDependentSessions, RevokesBoundDelegations bool
	RevokesBothEndSessions, RevokesEmployeeBackground bool
	RevokesIndependentAuthorization                   bool
}

// ValidateRevocationGranularity 断言局部撤权不误伤独立有效授权。
func ValidateRevocationGranularity(g RevocationGranularity) int {
	if !validRevocationKind(g.TargetKind) || g.RevokesIndependentAuthorization {
		return specconst.CodeStateConflict
	}
	// binding／session 只撤销依赖该来源或该会话的会话与绑定委托。
	if g.TargetKind == RevocationTargetBinding || g.TargetKind == RevocationTargetSession {
		if !g.RevokesDependentSessions || !g.RevokesBoundDelegations ||
			g.RevokesBothEndSessions || g.RevokesEmployeeBackground {
			return specconst.CodeStateConflict
		}
		return specconst.CodeSuccess
	}
	// employee 全局停用才拒绝双端会话及员工归因的后台授权。
	if !g.RevokesBothEndSessions || !g.RevokesEmployeeBackground {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// revocationFailureCode 把哨兵与带码错误统一映射为登记码。
func revocationFailureCode(err error) int {
	if errors.Is(err, ErrRequestMismatch) {
		return specconst.CodeIdempotencyConflict
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}
