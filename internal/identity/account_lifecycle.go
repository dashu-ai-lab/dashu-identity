package identity

import (
	"context"
	"errors"
	"strings"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-05 承接默认个人租户密码账号的五类管理原语口径。
// 创建、改名、密码重置、解锁与停用都不得用于企业租户或外部主体。
// expected_revision 表达资料修订，generation 表达不受改名影响的密码代次。
// 条件写结论由权威事务给出，本文件只核对原语形状与持久结果不变量。
// 停用必须提交该账号登录来源的撤权事实，不扩大为员工全局停用。
// 来源撤权只拒绝依赖该账号的登录、续期、委托兑换与网关核验。
// 员工全局停用属于另一目标类型，不能由账号停用命令代为提交。
// 密码重置后旧会话、旧密码与旧凭据的网关兑换均不得恢复。
// 解锁只清除临时锁定状态并保留审计事实，不复活已禁用账号。
// 审计证据引用、审计主体与幂等键都由可信管理授权侧给出。
// 密码只在内存字节切片中传给后端，不进入日志、追踪或响应。
// 缺任一权威依赖或回执不完整即失败关闭，不返回部分完成事实。
// 本文件不注册候选路由、不改正式文档，也不写成联签或放行。
// 技术方案 §2.2/§5 定行为与撤权范围，代码只作适配不反推规范。
// 员工主体、账号标识与租户不因改名迁移、拆库或替换。
// 条件写命中原资料修订或原密码代次后才允许产生有效变更。
// 改名只改资料修订，解锁只清临时锁定，两者都不重置凭据。
// 密码重置产生新的不可逆材料并使旧代次凭据在在线核验处失效。
// 已撤销会话、委托与恢复材料不因解锁或重新启用而复活。
// 来源撤权与员工全局停用分属不同目标类型，不能互相顶替。
// 单账号停用不误伤其他账号、其他连接或独立有效的个人授权。
// 四类消费点按同一权威事实逐次在线复核，不用陈旧缓存放行。
// 审计事实与账号变更同事务提交，提交未知不得返回成功回执。
// 领域层不持有数据库句柄，不读取请求自报的账号状态。
// 幂等键只作命令去重，不替代授权证据或条件写坐标。
// 返回码一律取已登记表，描述可安全展示且原因链不进正文。

// 账号生命周期原语与账号状态的稳定登记值集中声明。
const (
	AccountCreate        = "create"
	AccountRename        = "rename"
	AccountPasswordReset = "password_reset"
	AccountUnlock        = "unlock"
	AccountDisable       = "disable"

	AccountActive   = "active"
	AccountLocked   = "locked"
	AccountDisabled = "disabled"

	// 账号停用只提交登录来源撤权，员工全局停用是另一类目标。
	AccountSourceRevocationKind   = "binding"
	AccountEmployeeRevocationKind = "employee"
	AccountSourceRevocationReason = "source_unlinked"
	AccountConsumerGateCount      = 4
	MaxAccountReasonBytes         = 500
)

// AccountLifecycleScope 由可信装配配置给出，租户恒为环境唯一默认个人租户。
type AccountLifecycleScope struct {
	Environment, PersonalTenant string
}

// AccountMutation 是一次管理原语的可信命令，字段不是客户端自报断言。
// ExpectedRevision 只用于改名，Generation 只用于重置与状态变更。
// EvidenceRef 只用于停用的来源撤权证据，不接受任意引用。
// Password 只作内存字节切片，事务结束后不得再利用。
type AccountMutation struct {
	Kind                             string
	Environment, Tenant, AccountID   string
	EmployeeID, Login, Actor, Reason string
	EvidenceRef, Key                 string
	ExpectedRevision, Generation     int64
	Password                         []byte
}

// AccountMutationOutcome 是同一事务内账号变更、审计与撤权的持久回执。
// Previous* 由权威事务读回，供领域层核对条件写未越过并发修改。
type AccountMutationOutcome struct {
	AccountID, Status, RevocationID, RevocationKind string
	Revision, Generation                            int64
	PreviousRevision, PreviousGeneration            int64
	PreviousStatus                                  string
	AuditRecorded, SessionsRevoked                  bool
	OldPasswordInvalid, GatewayExchangeDenied       bool
	LoginDenied, RenewalDenied                      bool
	DelegationExchangeDenied                        bool
	GatewayVerificationDenied                       bool
	EmployeeGlobalRevoked                           bool
}

// AccountMutationStore 必须在同一事务内完成条件写、审计与账号来源撤权。
// 提交结果未知须返回带码错误，不得返回可继续签发凭据的部分回执。
type AccountMutationStore interface {
	ApplyAccountMutation(context.Context, AccountMutation) (AccountMutationOutcome, error)
}

// AccountLifecycle 是五类原语的领域协调器，缺权威即失败关闭。
// 协调器本身不缓存账号状态，避免与事务条件写产生竞态。
type AccountLifecycle struct {
	Scope AccountLifecycleScope
	Store AccountMutationStore
}

// ValidateAccountMutation 校验原语形状、个人租户作用域与条件字段归属。
func ValidateAccountMutation(scope AccountLifecycleScope, in AccountMutation) int {
	// 形状判定不读取账号状态，权威条件写留给原子事务。
	// 环境、默认个人租户、账号、主体、审计理由与幂等键先做格式核验。
	if scope.Environment == "" || !identifier.MatchString(scope.PersonalTenant) ||
		in.Environment != scope.Environment || !identifier.MatchString(in.Tenant) ||
		!identifier.MatchString(in.AccountID) || !identifier.MatchString(in.Actor) ||
		!idemKey.MatchString(in.Key) || len(in.Reason) == 0 ||
		len(in.Reason) > MaxAccountReasonBytes || strings.TrimSpace(in.Reason) == "" {
		return specconst.CodeInvalidParameter
	}
	// 租户不等价时显式拒绝，不把越权写成账号不可见。
	// 企业租户或其他租户不得使用默认个人租户的账号管理原语。
	if in.Tenant != scope.PersonalTenant {
		return specconst.CodeForbidden
	}
	// 五类原语各自的条件字段互不借用，避免代次与修订混用。
	switch in.Kind {
	case AccountCreate:
		// 开户需稳定员工、账号标识与初始密码材料，不使用条件修订号。
		if !identifier.MatchString(in.EmployeeID) || len(in.Login) == 0 ||
			len(in.Password) == 0 || in.ExpectedRevision != 0 || in.Generation != 0 {
			return specconst.CodeInvalidParameter
		}
	case AccountRename:
		// 改名只能用资料修订做条件写，不得借用密码代次。
		if in.ExpectedRevision < 1 || in.Generation != 0 || len(in.Login) == 0 ||
			len(in.Password) != 0 {
			return specconst.CodeInvalidParameter
		}
	case AccountPasswordReset:
		// 密码重置只能用密码代次做条件写，且必须给新密码材料。
		if in.Generation < 1 || in.ExpectedRevision != 0 || len(in.Password) == 0 {
			return specconst.CodeInvalidParameter
		}
	case AccountUnlock, AccountDisable:
		// 解锁与停用不接收密码，只用密码代次复核账号状态。
		if in.Generation < 1 || in.ExpectedRevision != 0 || len(in.Password) != 0 {
			return specconst.CodeInvalidParameter
		}
	default:
		// 未登记原语按失败关闭处理，不静默归入改名。
		return specconst.CodeInvalidParameter
	}
	// 停用须有权威证据引用，且不得触发员工全局撤权。
	if in.Kind == AccountDisable && !identifier.MatchString(in.EvidenceRef) {
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidateAccountOutcome 按原语核对 revision／generation 分离与撤权范围。
// 任一不变量不成立都按业务状态冲突拒绝，不返回可继续签发的事实。
// 回执中的 Previous* 由权威事务读回，用于识别越过的并发修改。
func ValidateAccountOutcome(in AccountMutation, out AccountMutationOutcome) int {
	// 回执必须指向同一账号、带审计事实，且不得扩大为员工全局停用。
	if out.AccountID != in.AccountID || !out.AuditRecorded || out.EmployeeGlobalRevoked ||
		out.RevocationKind == AccountEmployeeRevocationKind {
		return specconst.CodeStateConflict
	}
	// 资料修订号与密码代次都不得回退；非改名原语不产生资料修订结论。
	if out.Generation < 1 || out.Revision < out.PreviousRevision ||
		out.Generation < out.PreviousGeneration {
		return specconst.CodeStateConflict
	}
	// 开户与改名必须给出正整数的资料修订号。
	if (in.Kind == AccountCreate || in.Kind == AccountRename) && out.Revision < 1 {
		return specconst.CodeStateConflict
	}
	switch in.Kind {
	case AccountCreate:
		return createAccountOutcome(out)
	case AccountRename:
		return renameAccountOutcome(in, out)
	case AccountPasswordReset:
		return resetAccountOutcome(in, out)
	case AccountUnlock:
		return unlockAccountOutcome(out)
	case AccountDisable:
		return disableAccountOutcome(out)
	}
	return specconst.CodeStateConflict
}

// createAccountOutcome 核对开户只产生一个启用账号与初始代次。
// 开户不撤销既有会话、不提交来源撤权、不生成外部主体。
func createAccountOutcome(out AccountMutationOutcome) int {
	// 开户不产生撤权事实，也不复活任何历史会话。
	if out.Status != AccountActive || out.RevocationID != "" || out.RevocationKind != "" ||
		out.Generation < 1 || out.Revision < 1 {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// renameAccountOutcome 核对改名改资料修订、不改密码代次。
func renameAccountOutcome(in AccountMutation, out AccountMutationOutcome) int {
	// 条件写必须命中原资料修订，且代次与状态都不受改名影响。
	if out.PreviousRevision != in.ExpectedRevision || out.Revision != in.ExpectedRevision+1 ||
		out.Generation != out.PreviousGeneration || out.PreviousGeneration < 1 ||
		out.RevocationID != "" || out.SessionsRevoked {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// resetAccountOutcome 核对代次递增、旧密码/旧会话/网关兑换不可恢复。
// 旧凭据不得兑换网关令牌属于新准入口径，不等待异步通知。
func resetAccountOutcome(in AccountMutation, out AccountMutationOutcome) int {
	// 代次条件写命中后才允许产生新凭证材料与会话撤销事实。
	if out.PreviousGeneration != in.Generation || out.Generation <= out.PreviousGeneration ||
		out.Revision != out.PreviousRevision || !out.OldPasswordInvalid ||
		!out.SessionsRevoked || !out.GatewayExchangeDenied {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// unlockAccountOutcome 核对解锁只清锁定、不复活已禁用账号。
func unlockAccountOutcome(out AccountMutationOutcome) int {
	// 禁用是终态，解锁不得把状态改回启用或撤销审计事实。
	if out.PreviousStatus == AccountDisabled || out.Status == AccountDisabled ||
		out.PreviousStatus != AccountLocked || out.Status != AccountActive ||
		out.Generation < out.PreviousGeneration || out.SessionsRevoked {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// disableAccountOutcome 核对账号来源撤权与四类消费点拒绝。
// 独立有效且不依赖该账号来源的授权不受本次停用影响。
func disableAccountOutcome(out AccountMutationOutcome) int {
	// 撤权目标只能是登录来源，且必须有持久化的权威拒绝事实。
	if out.Status != AccountDisabled || out.RevocationKind != AccountSourceRevocationKind ||
		out.RevocationID == "" || !out.SessionsRevoked {
		return specconst.CodeStateConflict
	}
	// 登录、续期、委托兑换与网关核验四类新准入都必须被拒绝。
	if !out.LoginDenied || !out.RenewalDenied || !out.DelegationExchangeDenied ||
		!out.GatewayVerificationDenied {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// accountMutationFailureCode 把仓储哨兵与带码错误统一映射为登记码。
// 传输层只据此取码，不从文案或约束名猜测账号状态。
func accountMutationFailureCode(err error) int {
	// 既有账号管理线规的哨兵映射与 writeAccountError 保持一致。
	switch {
	case errors.Is(err, ErrNotFound):
		return specconst.CodeNotFound
	case errors.Is(err, ErrPolicyForbidden), errors.Is(err, ErrIdentityDenied):
		return specconst.CodeForbidden
	case errors.Is(err, ErrRequestMismatch):
		return specconst.CodeIdempotencyConflict
	case errors.Is(err, ErrState):
		return specconst.CodeStateConflict
	case errors.Is(err, ErrInvalidLogin):
		return specconst.CodeInvalidParameter
	case errors.Is(err, ErrPolicyPrecondition):
		return specconst.CodePreconditionFailed
	}
	// 带码错误沿用其原码；裸错误收敛为身份依赖不可用。
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}

// Apply 完成原语形状校验、原子事务调用与持久结果不变量核对。
// 失败时返回空回执，调用方不得据此继续登录或签发凭据。
func (l *AccountLifecycle) Apply(ctx context.Context, in AccountMutation) (AccountMutationOutcome, int) {
	var empty AccountMutationOutcome
	// 权威缺失时失败关闭，不回落到候选管理处理器。
	if l == nil || l.Store == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	if code := ValidateAccountMutation(l.Scope, in); code != specconst.CodeSuccess {
		return empty, code
	}
	// 事务返回已生效的账号变更、审计与来源撤权结论。
	// 同一上下文继续传递，不另起预算或替换调用方身份。
	out, err := l.Store.ApplyAccountMutation(ctx, in)
	if err != nil {
		return empty, accountMutationFailureCode(err)
	}
	// 成功码仍要核对不变量，不接受部分完成的生命周期事实。
	if code := ValidateAccountOutcome(in, out); code != specconst.CodeSuccess {
		return empty, code
	}
	return out, specconst.CodeSuccess
}

// AccountMutationAllowed 是后续登录、续期、委托与网关核验的准入闸门。
// 只有权威事务成功且结果不变量齐全才允许继续使用该账号来源。
func AccountMutationAllowed(out AccountMutationOutcome, code int) bool {
	// 判定不读取请求参数，也不因调用方显式请求放宽。
	return code == specconst.CodeSuccess && out.AuditRecorded && !out.EmployeeGlobalRevoked
}
