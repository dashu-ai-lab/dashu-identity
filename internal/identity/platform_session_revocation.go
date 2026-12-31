package identity

import (
	"context"
	"reflect"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDPS-06 承接平台会话原生退出的机制层不变量。
// 本期范围调整 D14 下登录统一采用平台内部账号密码，协议暂时不改。
// 只交付原操作持久回执、短窗重放核对与本机退出语义的判定口径。
// revokePlatformSession 以原操作持久撤销回执确认服务端退出成功。
// 只有权威回执才允许宣称平台会话已撤销，本机动作不能替代。
// 退出只影响该会话及其绑定委托，不撤销独立有效的工作负载授权。
// 工作负载授权由各自的受众与权威判定，不因桌面退出连带失效。
// 撤销回执精确返回 session_id 与 revoked_at 两字段，不回显令牌。
// 断链或 503 属结果未知，保留原键短窗核对而不换键重做。
// 结果未知不签新回执、不宣称已撤销、不伪造成功响应。
// 原键查证只回原撤销时间，不恢复权限或延长回执有效期。
// 退出重放须原令牌真实、未超原截止且仍在短窗内。
// 同键异参按幂等冲突拒绝，不写成凭据无效或业务状态冲突。
// 本机断开时展示「本机已退出，服务端退出未确认」。
// 本机断开不宣称服务端已撤销，也不清除原键查证能力。
// 桌面本地清除钥匙串与本机状态是本机事实，不是权威撤销事实。
// DPoP 只证明请求持有绑定密钥，不能证明设备已入管。
// 受管状态由企业设备管理或等价权威提供，不接受自报设备状态字段。
// 受管状态超期或依赖不可用时 MUST NOT 放行，按依赖错误失败关闭。
// 已确认失管与权威不可用分开登记，不合并成同一结论。
// 撤销条件写只命中未撤销会话，终态写入后不回退或复活。
// 撤销时间由权威时钟给出，不由客户端提示或本机时间推定。
// 撤销回执的有效期由原撤销时间与短窗决定，重放不延长。
// 恢复密文在撤销时清空，避免后续续期借旧密文复活会话。
// 绑定委托随会话一并拒绝，独立有效授权不进入同一撤销语句。
// 试点仓储以 revoked_at、logout_key_digest 与恢复窗表达权威事实。
// 领域层只读映射仓储结论，不改会话列、不写回状态。
// 领域层不持有数据库句柄、不读取请求自报的员工或权限断言。
// 权威事实读回失败不降级为退出成功，也不签发第二份回执。
// 所有层间错误只取已登记码与安全描述，原因链不进入响应正文。
// 层间哨兵与带码错误统一取码，传输层不另造状态映射。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 本期不新增协议操作、不改字段、状态与错误码，也不启用企业登录来源。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 退出与续期是两类操作，不共用短窗恢复或代次轮换口径。
// 退出与撤权事件是两类事实，本文件不写发件箱或审计索引。
// 撤销回执的两字段顺序与结构体标签逐项精确核对。
// 宽松包含匹配会把附加诊断字段误判为合规回执，故不使用。
// 会话标识同样拒绝点段，避免退出路径被误用。
// 注入时钟用于时效判定，不依赖本机当前时间。
// 断链、503 与本机断开是三类未确认语义，不互相顶替。
// 结果未知按原键原操作查证，不按请求形状推断成功。
// 证明编号由仓储原子占位，签名通过不等于证明未复用。
// 撤销入口的幂等键与证明分别承担去重与持有证明职责。
// 访问令牌用于定位会话，撤销资格仍由绑定证明与权威给出。
// 静态断言核对既有条件写、原键摘要比较与短窗语句形状。
// 缺外部 DSN 时真实并发退出、断链注入与受管权威回读未实测。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 本期收敛只改变启用范围，不改变上述机制层可判定边界。
// 正式 SQL 基线与 OpenAPI 评审稿保持只读，不新增别名。
// 候选会话族与桌面会话族不共用退出回执或恢复窗。
// 选码只取登记表，传输层不从错误文案猜测退出失败类别。
// 领域判定与传输层响应共用同一登记码表，不新增编号。
// 撤销回执不携带追踪属性、证明原文或回跳查询串。
// 本机提示文案由固定常量承载，不拼接请求正文或诊断字段。
// 门禁首份交付物仍由责任域签认方给出，不代签、不提级。
// 原操作回执、短窗重放、结果未知与本机断开四模式互斥。
// 模式由权威结论给出，不由响应形状或请求参数推测。
// 原撤销时间只读回显，不按当前时钟重新生成。
// 断链后的原键查证与正常退出的原键查证共用同一键域。
// 原键查证不产生新的审计事实或发件箱条目。
// 会话绑定委托由会话代次与权威拒绝事实判定。
// 独立有效授权不进入本文件的回执字段或撤销条件。
// 本机提示不写入响应正文的诊断字段或追踪属性。
// 结果未知码只取登记表中的三类依赖与时间窗编号。
// 两类两字段回执与七字段会话结构不共用字段核对函数。
// 领域协调器不缓存正向撤销结论，每次都读权威模式。

// 本机退出提示、回执字段与撤销模式的稳定登记值集中声明。
const (
	LocalLogoutNoticeText   = "本机已退出，服务端退出未确认"
	RevocationReceiptFields = 2
)

var revocationReceiptFields = [...]string{"session_id", "revoked_at"}

// RevocationMode 区分权威回执、原键重放、结果未知与本机断开。
type RevocationMode string

const (
	RevocationCommitted   RevocationMode = "COMMITTED"
	RevocationReplayed    RevocationMode = "REPLAYED"
	RevocationUnconfirmed RevocationMode = "UNCONFIRMED"
	RevocationLocalOnly   RevocationMode = "LOCAL_ONLY"
)

var revocationBreakCodes = [...]int{
	specconst.CodeAuthorizationDown, specconst.CodeDependencyUnavailable,
	specconst.CodeUpstreamTimeout,
}

// PlatformLogoutInput 是退出原操作的输入，字段不来自请求自报设备状态。
type PlatformLogoutInput struct {
	SessionID, AccessToken, IdempotencyKey string
	Proof                                  SessionProof
}

// RevocationFacts 是权威事务读回值，受管结论由设备管理权威给出。
type RevocationFacts struct {
	SessionID, Device                          string
	Now, FreshnessUntil                        time.Time
	ProofBound, ManagedByDirectory, DeviceLost bool
	AuthorityAvailable                         bool
}

// RevocationReceipt 是原操作持久回执；两字段之外不附加诊断数据。
type RevocationReceipt struct {
	SessionID, IdempotencyKey        string
	RevokedAt                        time.Time
	OriginalOperation, Persisted     bool
	BoundDelegationsRevoked          bool
	IndependentAuthorizationsRevoked bool
	DataFields                       []string
}

// RevocationReplay 登记短窗重放的原键查证结论。
type RevocationReplay struct {
	OriginalRevokedAt, ReturnedRevokedAt    time.Time
	WindowEnd, OriginalCutoff, Now          time.Time
	SameOriginalToken, RecoveredPermissions bool
	ExtendedWindow, NewOperation            bool
	IndependentAuthorizationsRevoked        bool
	DataFields                              []string
}

// RevocationBreak 登记断链或 503 的结果未知语义。
type RevocationBreak struct {
	Code                               int
	OriginalKeyRetained, ReplayChecked bool
	IssuedReceipt, ClaimedRevoked      bool
}

// LocalLogoutNotice 登记本机断开提示，不宣称服务端已撤销。
type LocalLogoutNotice struct {
	Text                               string
	OriginalKeyRetained, ReplayChecked bool
	ClaimsServerRevoked                bool
}

// RevocationOutcome 把权威事实与四类结论交给领域协调器。
type RevocationOutcome struct {
	Mode    RevocationMode
	Facts   RevocationFacts
	Receipt RevocationReceipt
	Replay  RevocationReplay
	Break   RevocationBreak
	Notice  LocalLogoutNotice
}

// RevocationStore 是退出窄端口，条件写与原键核对由仓储事务保证。
type RevocationStore interface {
	TryRevocation(context.Context, PlatformLogoutInput) (RevocationOutcome, error)
}

// SessionRevocationAdmission 是退出机制层协调器，缺权威即失败关闭。
type SessionRevocationAdmission struct {
	Store RevocationStore
	Now   func() time.Time
}

// ExactRevocationReceiptFields 返回两字段登记副本，供测试与目录核对。
func ExactRevocationReceiptFields() []string {
	out := make([]string, len(revocationReceiptFields))
	copy(out, revocationReceiptFields[:])
	return out
}

// ValidateRevocationShape 校验退出入口形状与已核验证明。
func ValidateRevocationShape(in PlatformLogoutInput, now time.Time) int {
	if !identifier.MatchString(in.SessionID) || in.SessionID == "." ||
		in.SessionID == ".." || ValidateChallenge(in.AccessToken) != nil ||
		!idemKey.MatchString(in.IdempotencyKey) {
		return specconst.CodeInvalidParameter
	}
	if ValidateChallenge(in.Proof.KeyThumbprint) != nil || in.Proof.ProofID == "" ||
		len(in.Proof.ProofID) > MaxHolderProofIDLength || !in.Proof.ReplayUntil.After(now) {
		return specconst.CodeUnauthenticated
	}
	return specconst.CodeSuccess
}

// ValidateRevocationFacts 核对绑定、受管权威与新鲜度的失败关闭顺序。
func ValidateRevocationFacts(facts RevocationFacts, in PlatformLogoutInput) int {
	if facts.SessionID != in.SessionID {
		return specconst.CodeNotFound
	}
	if facts.Device != in.Proof.KeyThumbprint {
		return specconst.CodeUnauthenticated
	}
	if !facts.AuthorityAvailable || !facts.Now.Before(facts.FreshnessUntil) {
		return specconst.CodeAuthorizationDown
	}
	if facts.DeviceLost ||
		ValidateManagedDevice(facts.ProofBound, facts.ManagedByDirectory) != specconst.CodeSuccess {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// ValidateRevocationReceipt 断言原操作持久回执只影响本会话及绑定委托。
func ValidateRevocationReceipt(receipt RevocationReceipt, in PlatformLogoutInput, now time.Time) int {
	if !receipt.OriginalOperation || !receipt.Persisted ||
		!receipt.BoundDelegationsRevoked || receipt.IndependentAuthorizationsRevoked {
		return specconst.CodeStateConflict
	}
	if receipt.SessionID != in.SessionID || receipt.IdempotencyKey != in.IdempotencyKey ||
		receipt.RevokedAt.IsZero() || receipt.RevokedAt.After(now) {
		return specconst.CodeStateConflict
	}
	return validateRevocationFields(receipt.DataFields)
}

// validateRevocationFields 精确核对两字段名、顺序、数量与结构体标签。
func validateRevocationFields(fields []string) int {
	if len(fields) != RevocationReceiptFields ||
		reflect.TypeOf(SessionRevocation{}).NumField() != RevocationReceiptFields {
		return specconst.CodeInvalidStructure
	}
	typ := reflect.TypeOf(SessionRevocation{})
	for index, name := range revocationReceiptFields {
		if fields[index] != name || typ.Field(index).Tag.Get("json") != name {
			return specconst.CodeInvalidStructure
		}
	}
	return specconst.CodeSuccess
}

// ValidateRevocationReplay 断言短窗重放只返回原撤销时间。
func ValidateRevocationReplay(replay RevocationReplay) int {
	if !replay.SameOriginalToken || replay.RecoveredPermissions ||
		replay.ExtendedWindow || replay.NewOperation ||
		replay.IndependentAuthorizationsRevoked {
		return specconst.CodeStateConflict
	}
	if !replay.Now.Before(replay.WindowEnd) || !replay.Now.Before(replay.OriginalCutoff) ||
		replay.OriginalRevokedAt.IsZero() ||
		!replay.ReturnedRevokedAt.Equal(replay.OriginalRevokedAt) {
		return specconst.CodeStateConflict
	}
	return validateRevocationFields(replay.DataFields)
}

// ValidateRevocationBreak 断言断链或 503 保留原键短窗核对。
// 校验通过时返回该结果未知的正式登记码，不返回成功码。
func ValidateRevocationBreak(b RevocationBreak) int {
	if !b.OriginalKeyRetained || !b.ReplayChecked ||
		b.IssuedReceipt || b.ClaimedRevoked {
		return specconst.CodeStateConflict
	}
	for _, code := range revocationBreakCodes {
		if b.Code == code {
			return code
		}
	}
	return specconst.CodeStateConflict
}

// ValidateLocalLogoutNotice 断言本机断开不宣称服务端已撤销。
func ValidateLocalLogoutNotice(notice LocalLogoutNotice) int {
	if notice.Text != LocalLogoutNoticeText || notice.ClaimsServerRevoked ||
		!notice.OriginalKeyRetained || !notice.ReplayChecked {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// Revoke 完成形状校验、权威事实与四类退出结论核对。
// 失败时返回空回执，调用方不得据此宣称服务端已撤销。
func (a *SessionRevocationAdmission) Revoke(ctx context.Context,
	in PlatformLogoutInput) (SessionRevocation, int) {
	var empty SessionRevocation
	if a == nil || a.Store == nil || a.Now == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	now := a.Now()
	if code := ValidateRevocationShape(in, now); code != specconst.CodeSuccess {
		return empty, code
	}
	out, err := a.Store.TryRevocation(ctx, in)
	if err != nil {
		// 与续期共用同一张哨兵到登记码映射，不从文案猜测失败类别。
		return empty, renewalFailureCode(err)
	}
	if code := ValidateRevocationFacts(out.Facts, in); code != specconst.CodeSuccess {
		return empty, code
	}
	switch out.Mode {
	case RevocationCommitted:
		code := ValidateRevocationReceipt(out.Receipt, in, now)
		if code != specconst.CodeSuccess {
			return empty, code
		}
		return SessionRevocation{SessionID: out.Receipt.SessionID,
			RevokedAt: out.Receipt.RevokedAt}, code
	case RevocationReplayed:
		code := ValidateRevocationReplay(out.Replay)
		if code != specconst.CodeSuccess {
			return empty, code
		}
		return SessionRevocation{SessionID: in.SessionID,
			RevokedAt: out.Replay.OriginalRevokedAt}, code
	case RevocationUnconfirmed:
		return empty, ValidateRevocationBreak(out.Break)
	case RevocationLocalOnly:
		if code := ValidateLocalLogoutNotice(out.Notice); code != specconst.CodeSuccess {
			return empty, code
		}
		return empty, specconst.CodeUpstreamTimeout
	default:
		return empty, specconst.CodeStateConflict
	}
}
