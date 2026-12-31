package identity

import (
	"context"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDPS-05 承接平台会话刷新的机制层不变量。
// 本期范围调整 D14 下登录统一采用平台内部账号密码，协议暂时不改。
// 只交付单次轮换、绝对截止不变、短窗恢复与凭证族撤销的判定口径。
// renewPlatformSession 校验绑定路径会话与原生公钥的 refresh_token。
// 续期按会话串行单次轮换，不由并发请求各自签发新令牌。
// 绝对会话截止在轮换前后保持原值，不因续期延长。
// 续期不要求有效访问令牌，访问令牌过期不构成拒绝理由。
// 已核验 DPoP 证明只证明持有绑定密钥，不证明设备已入管。
// 受管状态由设备管理或等价权威给出，不接受客户端自报设备状态字段。
// 已确认失管返回 403001，不签发任何凭证、不回落旧凭据。
// 权威不可用或状态过期且必要依赖不可用返回 503002 失败关闭。
// 依赖不可用不伪装成已撤销，也不记入已确认撤权指标。
// 同设备、同旧令牌、同键、同请求且当前代仍有效才允许短窗恢复。
// 恢复只返回原结果，不轮换令牌、不延长恢复窗或绝对截止。
// 恢复不写入第二条会话行，也不复活已撤销的凭证族。
// 恢复窗上界与访问、刷新截止取最早值，不因重放延长。
// 已确认异常复用必须撤销整个凭证族，而非只拒绝本次请求。
// 异常复用撤销后不返回七字段结果、不恢复权限或原撤销时间。
// 条件写以会话代次为坐标，并发续期只允许一次代次推进。
// 第二次请求只能回原结果或正式状态冲突，不延长任何截止。
// 消费记录只保留识别旧令牌所需事实，不保存令牌原文。
// 恢复密文由服务端封装，会话标识、代次与幂等键参与绑定。
// 撤销事实优先于过期判定，已撤销会话不按刷新截止继续轮换。
// 试点仓储的行锁与条件写是权威口径，领域层只读校对结论。
// 领域层不持有数据库句柄、不读取请求自报的员工或权限断言。
// 权威事实读回失败不降级为轮换成功，也不签发第二份会话。
// 所有层间错误只取已登记码与安全描述，原因链不进入响应正文。
// 层间哨兵与带码错误统一取码，传输层不另造状态映射。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 本期不新增协议操作、不改字段、状态与错误码，也不启用企业登录来源。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 访问、刷新与绝对截止三类具名分档不合并、不互相顶替。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 刷新令牌与访问令牌互不相同，轮换必须同时更换两类令牌。
// 选取轮换或恢复只由权威消费记录与当前代决定，不由请求形状推定。
// 同键异参按幂等冲突拒绝，不改义成凭据无效或状态冲突。
// 证明编号由仓储原子占位，签名通过不等于证明未复用。
// 重放窗口只用于短窗恢复，不用于延长会话绝对截止。
// 受管设备权威不可核验时失败关闭，不把证明通过当受管结论。
// 静态断言核对既有条件写、消费记录与恢复密文语句形状。
// 并发竞态用例以互斥条件写模拟，真实联库条件写仍按外部 DSN 阻塞。
// 缺外部 DSN 时真实并发续期、提交未知注入与失管权威读回未实测。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 本期收敛只改变启用范围，不改变上述机制层可判定边界。
// 正式 SQL 基线与 OpenAPI 评审稿保持只读，不新增别名。
// 候选会话族与桌面会话族不共用刷新分档或恢复窗。
// 选码只取登记表，传输层不从错误文案猜测续期失败类别。
// 领域判定与传输层响应共用同一登记码表，不新增编号。
// 恢复密文解封失败按仓储状态冲突收敛，不回显密文或令牌。
// 代次条件写未命中说明并发已推进，重读后只回原结果或冲突。
// 同键同参短窗恢复与同键异参幂等冲突是两类独立结论。
// 已消费旧令牌的正确设备证明仍须由证明占位串行化。
// 撤销整个凭证族与本机退出是两种粒度，不互相替代。
// 续期不刷新员工绑定核验期限，也不推进目录水位。
// 依赖不可用与已确认失管分开登记，不合并成同一指标。
// 领域协调器不缓存正向续期结论，每次请求都读权威代次。
// 开发线竞态用例只证明机制层串行口径，不证明联库条件写。
// 门禁首份交付物仍由责任域签认方给出，不代签、不提级。

// 单次轮换、恢复与并发用例的稳定登记值集中声明。
const (
	RenewalSingleRotation = 1
	RenewalNotRotated     = 0
)

// RenewalFacts 是权威事务读回值，字段不来自请求自报设备状态断言。
// DeviceProofBound 与 ManagedByDirectory 分别由证明验证器和设备权威给出。
type RenewalFacts struct {
	SessionID, Device                             string
	SessionEnd, RecoverUntil, Now                 time.Time
	Revoked, DeviceProofBound, ManagedByDirectory bool
	DeviceLost, AuthorityAvailable                bool
}

// RenewalReceipt 是单次轮换或短窗恢复的持久结论，不含证明原文。
// ConditionalWrite 表示代次条件写生效，Recovered 表示只回原结果。
type RenewalReceipt struct {
	Session                                        PlatformSession
	RotationCount                                  int
	ConditionalWrite, Recovered, FamilyRevoked     bool
	SameDevice, SameOldToken, SameKey, SameRequest bool
	CurrentGeneration, RequiresValidAccessToken    bool
	PresentedRefreshToken                          string
	RecoverUntil, OriginalSessionEnd, Now          time.Time
}

// RenewalOutcome 把权威事实与持久结论一起交给领域协调器。
type RenewalOutcome struct {
	Facts   RenewalFacts
	Receipt RenewalReceipt
}

// RenewalRotationStore 是续期窄端口，条件写与消费记录由仓储事务保证。
type RenewalRotationStore interface {
	TryRenewal(context.Context, SessionRenewalInput) (RenewalOutcome, error)
}

// RenewalAdmission 是续期机制层协调器，缺权威即失败关闭。
type RenewalAdmission struct {
	Store RenewalRotationStore
	Now   func() time.Time
}

// ValidateRenewalShape 校验续期入口形状与已核验证明，不要求有效访问令牌。
func ValidateRenewalShape(in SessionRenewalInput, now time.Time) int {
	if !identifier.MatchString(in.SessionID) || in.SessionID == "." ||
		in.SessionID == ".." || ValidateChallenge(in.RefreshToken) != nil ||
		!idemKey.MatchString(in.IdempotencyKey) {
		return specconst.CodeInvalidParameter
	}
	if ValidateChallenge(in.Proof.KeyThumbprint) != nil || in.Proof.ProofID == "" ||
		len(in.Proof.ProofID) > MaxHolderProofIDLength || !in.Proof.ReplayUntil.After(now) {
		return specconst.CodeUnauthenticated
	}
	return specconst.CodeSuccess
}

// ValidateRenewalFacts 核对会话绑定、受管权威与依赖可用性的失败关闭顺序。
// 权威不可用先于过期判定，避免把依赖不可用误写成已撤销或成功。
func ValidateRenewalFacts(facts RenewalFacts, in SessionRenewalInput) int {
	if facts.SessionID != in.SessionID {
		return specconst.CodeNotFound
	}
	if facts.Device != in.Proof.KeyThumbprint {
		return specconst.CodeUnauthenticated
	}
	if !facts.AuthorityAvailable {
		return specconst.CodeAuthorizationDown
	}
	if !facts.Now.Before(facts.SessionEnd) {
		return specconst.CodeExpiredCredential
	}
	if facts.Revoked || facts.DeviceLost ||
		ValidateManagedDevice(facts.DeviceProofBound, facts.ManagedByDirectory) != specconst.CodeSuccess {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// ValidateRenewalAccessTokenIndependence 断言续期不要求有效访问令牌。
func ValidateRenewalAccessTokenIndependence(receipt RenewalReceipt) int {
	if receipt.RequiresValidAccessToken {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// ValidateRenewalRotation 断言条件写只轮换一次且绝对截止不变。
func ValidateRenewalRotation(receipt RenewalReceipt, in SessionRenewalInput, now time.Time) int {
	if receipt.Recovered || receipt.FamilyRevoked || !receipt.ConditionalWrite ||
		receipt.RotationCount != RenewalSingleRotation {
		return specconst.CodeStateConflict
	}
	if !receipt.Session.SessionExpiresAt.Equal(receipt.OriginalSessionEnd) {
		return specconst.CodeStateConflict
	}
	if receipt.Session.RefreshToken == in.RefreshToken ||
		receipt.PresentedRefreshToken != in.RefreshToken {
		return specconst.CodeStateConflict
	}
	if code := ValidateRenewalAccessTokenIndependence(receipt); code != specconst.CodeSuccess {
		return code
	}
	return validateSessionAt(receipt.Session, now)
}

// ValidateRenewalRecovery 断言短窗恢复只回原结果、不延长任何截止。
func ValidateRenewalRecovery(receipt RenewalReceipt, in SessionRenewalInput, now time.Time) int {
	if !receipt.Recovered || receipt.FamilyRevoked || !receipt.ConditionalWrite ||
		receipt.RotationCount != RenewalNotRotated {
		return specconst.CodeStateConflict
	}
	if !receipt.SameDevice || !receipt.SameOldToken || !receipt.SameKey ||
		!receipt.SameRequest || !receipt.CurrentGeneration ||
		!now.Before(receipt.RecoverUntil) ||
		receipt.RecoverUntil.After(receipt.OriginalSessionEnd) {
		return specconst.CodeStateConflict
	}
	if !receipt.Session.SessionExpiresAt.Equal(receipt.OriginalSessionEnd) {
		return specconst.CodeStateConflict
	}
	if code := ValidateRenewalAccessTokenIndependence(receipt); code != specconst.CodeSuccess {
		return code
	}
	// 原结果取当前代令牌，不与已消费的旧令牌相同，也不重新签发。
	if receipt.Session.RefreshToken == in.RefreshToken ||
		receipt.PresentedRefreshToken != in.RefreshToken {
		return specconst.CodeStateConflict
	}
	return validateSessionAt(receipt.Session, receipt.Now)
}

// ValidateRenewalReuseRevocation 断言已确认异常复用撤销整个凭证族。
func ValidateRenewalReuseRevocation(receipt RenewalReceipt) int {
	if !receipt.FamilyRevoked || !receipt.ConditionalWrite || receipt.Recovered ||
		receipt.RotationCount != RenewalNotRotated {
		return specconst.CodeStateConflict
	}
	if receipt.Session.SessionID != "" || receipt.Session.AccessToken != "" ||
		receipt.Session.RefreshToken != "" {
		return specconst.CodeStateConflict
	}
	return specconst.CodeForbidden
}

// renewalFailureCode 把仓储哨兵与带码错误统一映射为登记码。
// 无码错误收敛为身份依赖不可用，不从文案猜测续期状态。
func renewalFailureCode(err error) int {
	switch {
	case errors.Is(err, ErrCredentialInvalid):
		return specconst.CodeUnauthenticated
	case errors.Is(err, ErrCredentialExpired):
		return specconst.CodeExpiredCredential
	case errors.Is(err, ErrIdentityDenied):
		return specconst.CodeForbidden
	case errors.Is(err, ErrRequestMismatch):
		return specconst.CodeIdempotencyConflict
	case errors.Is(err, ErrState):
		return specconst.CodeStateConflict
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}

// Rotate 完成形状校验、权威事实与单次轮换／短窗恢复结论核对。
// 失败时返回空会话，调用方不得据此继续放行或签发凭据。
func (a *RenewalAdmission) Rotate(ctx context.Context,
	in SessionRenewalInput) (PlatformSession, int) {
	var empty PlatformSession
	if a == nil || a.Store == nil || a.Now == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	now := a.Now()
	if code := ValidateRenewalShape(in, now); code != specconst.CodeSuccess {
		return empty, code
	}
	out, err := a.Store.TryRenewal(ctx, in)
	if err != nil {
		return empty, renewalFailureCode(err)
	}
	if code := ValidateRenewalFacts(out.Facts, in); code != specconst.CodeSuccess {
		return empty, code
	}
	if out.Receipt.FamilyRevoked {
		return empty, ValidateRenewalReuseRevocation(out.Receipt)
	}
	if out.Receipt.Recovered {
		code := ValidateRenewalRecovery(out.Receipt, in, now)
		if code != specconst.CodeSuccess {
			return empty, code
		}
		return out.Receipt.Session, code
	}
	code := ValidateRenewalRotation(out.Receipt, in, now)
	if code != specconst.CodeSuccess {
		return empty, code
	}
	return out.Receipt.Session, code
}
