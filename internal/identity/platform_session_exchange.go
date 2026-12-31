package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"reflect"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDPS-03 承接平台会话兑换的机制层不变量。
// 本期范围调整 D14 下登录统一采用平台内部账号密码，协议暂时不改。
// 只交付一次性兑换码、code_verifier 与七字段会话的可复验判定口径。
// 兑换码消费与会话写入必须在同一权威事务内完成并一起提交。
// login_transaction_id、exchange_code 与 code_verifier 三者逐项校验。
// exchange_code 只以服务端摘要比较，不发回原文、不进日志或追踪属性。
// code_verifier 取 43–128 位 RFC 7636 字符集，不与上游授权码混用。
// S256 挑战由权威事务读回，桌面 PKCE 不与上游适配器 PKCE 共用跳点。
// 兑换码复用返回 401001／409001 的正式错误，不返回七字段结果。
// 同键短窗恢复只回原结果，不新增会话或延长绝对截止。
// 200 data 精确返回七字段，不附加员工目录、密码状态或权限字段。
// 密码登录成功与兑换成功共用同一 PlatformSession 结构与响应形状。
// 访问令牌与刷新令牌互不相同，三处截止保持由早到晚的次序。
// 领域层不持有数据库句柄，不读取请求自报的员工或权限断言。
// 权威事实读回失败不降级为兑换成功，也不签发第二份会话。
// 所有层间错误只取已登记码与安全描述，原因链不进入响应正文。
// 试点仓储的 consumed_at 与恢复密文只作只读事实来源。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 本期不新增协议操作、不改字段、状态与错误码，也不启用企业登录来源。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 兑换入口只接受已核验的发送方证明，不接受普通设备标识。
// proof_id 由仓储侧原子占位，签名通过不等于证明未复用。
// 事务行锁与唯一约束共同串行同事务、同设备、同键的并发兑换。
// 提交未知按依赖不可用失败关闭，不返回部分会话结果。
// 同键恢复须核对设备、幂等键、代次、撤销与恢复窗后才回原结果。
// 恢复不轮换令牌、不延长三处截止，也不写入第二条会话行。
// 兑换码复用与同键恢复是两类行为，不能用一类结论替代另一类。
// 七字段结构字段顺序固定，json 标签由既有结构体唯一登记。
// token_type 固定 Bearer，不引入第二套令牌类型或兼容别名。
// 访问与刷新截止不得越过会话绝对截止，避免续期突破上限。
// 200 data 之外的诊断字段、请求号或目录正文都不进入响应。
// 密码登录不附加账号状态、密码代次、员工资料或权限清单。
// 两类入口共用同一会话表、同一绝对截止分档与同一结构校验。
// 选码只取登记表，传输层不从错误文案猜测兑换失败类别。
// 401001 覆盖凭据无效，409001 覆盖已消费或状态冲突。
// 409002 只用于同键异参，不改义成兑换码复用结论。
// 静态断言核对既有事务语句与两处成功响应的形状一致性。
// 缺外部 DSN 时真实同事务提交、并发兑换与提交未知未实测。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。

// 七字段、验证器长度与复用结果的稳定登记值集中声明。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
const (
	PlatformSessionFieldCount = 7
	CodeVerifierMinLength     = 43
	CodeVerifierMaxLength     = 128
	PlatformTokenType         = "Bearer"
	ReuseUnauthenticatedCode  = specconst.CodeUnauthenticated
	ReuseStateConflictCode    = specconst.CodeStateConflict
)

// 七字段顺序与正式协议一致；禁止字段用于同构响应反例核对。
// 每次返回副本，避免调用方改写登记源。
var (
	platformSessionFields = [...]string{
		"session_id", "access_token", "refresh_token", "token_type",
		"access_expires_at", "refresh_expires_at", "session_expires_at",
	}
	sessionForbiddenFields = [...]string{
		"employee_id", "directory_member_ref", "employment_state", "account_status",
		"password_generation", "roles", "permissions", "tenant_id", "connection_id",
	}
)

// ExactPlatformSessionFields 返回七字段登记副本，供测试与目录核对。
func ExactPlatformSessionFields() []string {
	out := make([]string, len(platformSessionFields))
	copy(out, platformSessionFields[:])
	return out
}

// ExchangeTransactionFacts 是权威事务读回值，字段不来自请求自报断言。
// PresentedCodeDigest 由服务端按本次兑换码派生，不保存兑换码原文。
type ExchangeTransactionFacts struct {
	TransactionID, Challenge                  string
	CodeDigest, PresentedCodeDigest           []byte
	State                                     LoginTransactionState
	ConsumedAt, ExpiresAt, CodeExpiresAt, Now time.Time
}

// SessionIssuance 是一次兑换的持久回执；提交结论不带凭据原文。
// SameTransaction 表示码消费与会话写入共用同一事务句柄并一起提交。
type SessionIssuance struct {
	Session                                        PlatformSession
	DataFields                                     []string
	CodeConsumed, SessionInserted, SameTransaction bool
}

// ExchangeReuseResult 只登记复用拒绝结论，不携带可放行的会话事实。
type ExchangeReuseResult struct {
	Code                          int
	DataFields                    []string
	SessionInserted, CodeConsumed bool
}

// ExchangeTransactionStore 必须在同一事务内校验兑换并写入至多一份会话。
// 提交结果未知须返回带码错误，不得返回可继续放行的部分完成回执。
type ExchangeTransactionStore interface {
	ExchangeTransaction(context.Context, SessionExchangeInput) (ExchangeTransactionFacts, SessionIssuance, error)
}

// PlatformSessionAdmission 是兑换机制层协调器，缺权威即失败关闭。
// Now 只用于截止次序判定，不参与会话或令牌标识派生。
type PlatformSessionAdmission struct {
	Store ExchangeTransactionStore
	Now   func() time.Time
}

// ValidateExchangeInput 校验兑换入口三类参数与已核验证明的形状。
// 非法 code_verifier 或兑换码一律在消耗权威资源前拒绝。
func ValidateExchangeInput(in SessionExchangeInput) int {
	// 形状判定先于事务读回，非法输入不消耗权威资源。
	// 幂等键只作用于命令去重，不作为凭据或授权证据。
	// 事务标识与既有路径策略一致，显式拒绝点段避免路径穿越。
	if !identifier.MatchString(in.TransactionID) || in.TransactionID == "." ||
		in.TransactionID == ".." || ValidateChallenge(in.ExchangeCode) != nil ||
		!idemKey.MatchString(in.IdempotencyKey) {
		return specconst.CodeInvalidParameter
	}
	if len(in.CodeVerifier) < CodeVerifierMinLength ||
		len(in.CodeVerifier) > CodeVerifierMaxLength ||
		!verifierPattern.MatchString(in.CodeVerifier) {
		return specconst.CodeInvalidParameter
	}
	// 证明结论由可信验证器给出，设备指纹不得由普通设备号替代。
	if ValidateChallenge(in.Proof.KeyThumbprint) != nil || in.Proof.ProofID == "" {
		return specconst.CodeUnauthenticated
	}
	return specconst.CodeSuccess
}

// ValidateExchangeFacts 核对事务绑定、终态、时效、摘要与 S256 校验。
// 已消费或已终态的事务按业务状态冲突拒绝，不再签发会话。
func ValidateExchangeFacts(facts ExchangeTransactionFacts, in SessionExchangeInput) int {
	if facts.TransactionID != in.TransactionID {
		return specconst.CodeNotFound
	}
	if facts.State != LoginReady || !facts.ConsumedAt.IsZero() {
		return specconst.CodeStateConflict
	}
	if !facts.Now.Before(facts.ExpiresAt) || !facts.Now.Before(facts.CodeExpiresAt) {
		return specconst.CodeExpiredCredential
	}
	// 摘要定长比较与 PKCE 复核共同阻止兑换码复用或降级校验。
	if subtle.ConstantTimeCompare(facts.CodeDigest, facts.PresentedCodeDigest) != 1 ||
		!VerifyPKCE(facts.Challenge, in.CodeVerifier) {
		return specconst.CodeUnauthenticated
	}
	return specconst.CodeSuccess
}

// ValidateSessionIssuance 核对同事务、精确七字段与会话截止次序。
// 任一不变量不成立都按业务状态冲突拒绝，不返回部分完成事实。
func ValidateSessionIssuance(out SessionIssuance, now time.Time) int {
	if !out.SameTransaction || !out.CodeConsumed || !out.SessionInserted {
		return specconst.CodeStateConflict
	}
	if !exactPlatformSessionFields(out.DataFields) {
		return specconst.CodeInvalidStructure
	}
	return validateSessionAt(out.Session, now)
}

// ValidateExchangeReuse 断言兑换码复用只返回正式错误且不新增会话。
// 401001 与 409001 之外的码、七字段回执或任何写入都判违规。
func ValidateExchangeReuse(reuse ExchangeReuseResult) int {
	// 两类正式码与状态等式同时核对，防止自行改状态凑码。
	// 复用结论不得携带任何七字段回执或写入事实。
	if reuse.Code != ReuseUnauthenticatedCode && reuse.Code != ReuseStateConflictCode {
		return specconst.CodeStateConflict
	}
	if specconst.StatusOf(reuse.Code) != specconst.StatusOf(ReuseUnauthenticatedCode) &&
		specconst.StatusOf(reuse.Code) != specconst.StatusOf(ReuseStateConflictCode) {
		return specconst.CodeStateConflict
	}
	if len(reuse.DataFields) != 0 || exactPlatformSessionFields(reuse.DataFields) ||
		reuse.SessionInserted || reuse.CodeConsumed {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// ValidatePasswordSessionParity 断言密码登录沿用同一七字段响应形状。
// 员工目录、账号密码状态与权限字段不得进入 200 data。
func ValidatePasswordSessionParity(session PlatformSession, fields []string, now time.Time) int {
	if !exactPlatformSessionFields(fields) {
		return specconst.CodeInvalidStructure
	}
	for _, forbidden := range sessionForbiddenFields {
		for _, field := range fields {
			if field == forbidden {
				return specconst.CodeInvalidStructure
			}
		}
	}
	return validateSessionAt(session, now)
}

// exactPlatformSessionFields 精确核对字段名、顺序、数量与去重。
// 宽松包含匹配会把附加字段误判为同构响应，故逐项比对。
func exactPlatformSessionFields(fields []string) bool {
	if len(fields) != PlatformSessionFieldCount {
		return false
	}
	for index, name := range platformSessionFields {
		if fields[index] != name {
			return false
		}
	}
	return reflect.TypeOf(PlatformSession{}).NumField() == PlatformSessionFieldCount
}

// validateSessionAt 按注入时钟核对七字段会话的形状与截止次序。
// 不用真实时钟，保证开发线用例可重复且不依赖机器时间。
func validateSessionAt(session PlatformSession, now time.Time) int {
	// 形状不合格按上游响应不合规收敛，不签发可放行的会话。
	// 三处截止与注入时钟比较，避免依赖本机当前时间。
	// 会话标识同样拒绝点段，避免只读查询路径被误用。
	if !identifier.MatchString(session.SessionID) || session.SessionID == "." ||
		session.SessionID == ".." || session.AccessToken == "" ||
		session.RefreshToken == "" || session.AccessToken == session.RefreshToken ||
		session.TokenType != PlatformTokenType ||
		!session.AccessExpiresAt.After(now) || !session.RefreshExpiresAt.After(now) ||
		session.AccessExpiresAt.After(session.SessionExpiresAt) ||
		session.RefreshExpiresAt.After(session.SessionExpiresAt) {
		return specconst.CodeUpstreamInvalidResponse
	}
	return specconst.CodeSuccess
}

// exchangeFailureCode 把仓储哨兵与带码错误统一映射为登记码。
// 无码错误收敛为身份依赖不可用，不从文案猜测兑换状态。
func exchangeFailureCode(err error) int {
	switch {
	case errors.Is(err, ErrCredentialInvalid), errors.Is(err, ErrNotFound):
		return specconst.CodeUnauthenticated
	case errors.Is(err, ErrCredentialExpired):
		return specconst.CodeExpiredCredential
	case errors.Is(err, ErrState):
		return specconst.CodeStateConflict
	case errors.Is(err, ErrRequestMismatch):
		return specconst.CodeIdempotencyConflict
	case errors.Is(err, ErrIdentityDenied):
		return specconst.CodeForbidden
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}

// Exchange 完成形状校验、权威事务与回执不变量核对。
// 失败时返回空回执，调用方不得据此继续放行或签发凭据。
func (a *PlatformSessionAdmission) Exchange(ctx context.Context,
	in SessionExchangeInput) (SessionIssuance, int) {
	var empty SessionIssuance
	if a == nil || a.Store == nil || a.Now == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	if code := ValidateExchangeInput(in); code != specconst.CodeSuccess {
		return empty, code
	}
	facts, out, err := a.Store.ExchangeTransaction(ctx, in)
	if err != nil {
		return empty, exchangeFailureCode(err)
	}
	if code := ValidateExchangeFacts(facts, in); code != specconst.CodeSuccess {
		return empty, code
	}
	if code := ValidateSessionIssuance(out, a.Now()); code != specconst.CodeSuccess {
		return empty, code
	}
	return out, specconst.CodeSuccess
}
