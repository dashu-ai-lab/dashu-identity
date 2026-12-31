package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-06／设计 D5、D14 承接目录同步事件的机制层准入不变量。
// 本期范围调整下企业侧能力仍为「延期」，本文件不注册、不调用企业连接。
// 只交付专用 mTLS 判权、来源修订单调、active 语义与失败关闭的可复验口径。
// source_revision 是源事件排序与去重坐标，不是客户端编辑的前置条件。
// 旧版本拒绝 409001，同版本异参拒绝 409002，迟到事件不发 412001。
// 同版本同参回原回执，不改核验期限、不重置水位、不回退权威终态。
// active 只表示当前连接绑定有效，不是员工状态写接口或全局停用结论。
// 单连接解绑只影响该连接，不撤销其他有效连接或独立有效的授权。
// 核验有效期超期、超过该租户获批的新鲜度上限或权威读回不可用一律失败关闭。
// 失败关闭返回正式依赖错误，不把成员状态推定为停用或正常。
// 迟到与重复事件不改变已停用状态，也不复活旧会话、旧委托或撤销事实。
// directory_member_ref 是权威目录稳定引用，只作复用或原子建档坐标。
// 权威事实由可信装配与目录侧给出，不采信请求头、正文自报的租户状态。
// 领域层不持有数据库句柄，也不缓存正向许可或跨连接复用准入结论。
// 比较并推进的重放由 internal/directorycheckpoint 承担，本文件不另造水位。
// 所有层间错误只取已登记码与安全描述，原因链不进入响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 水位读回只走独立窄端口，读回失败不降级为「未绑定」或「已停用」。
// 旧版本判定先于同版本去重，避免迟到事件被误判为幂等重放。
// 同版本同参只回原回执，不推进修订、不延长核验期限、不重写终态。
// 去重坐标是权威来源修订，不是幂等键、到达顺序或连接标识。
// 新版本判定先过新鲜度再进事务，避免把超期事实写成当前有效。
// 新鲜度上限由租户批准的逐连接窗口给出，不用服务端到达时间放宽。
// 权威读回不可用与核验有效期超期共用正式依赖错误，不杜撰成员状态。
// 敏感闸门只认成功码与终态保持结论，不认事件自报的 active 字段。
// 终态撤销事实包括旧会话撤销与在线拒绝水位，二者都不被解绑事件回退。
// 单连接解绑的撤销范围在回执里显式给出连接标识供领域层核对。
// 其他有效连接数量只作边界核对，不用于扩大或缩小撤销范围。
// 成员引用复用与原子建档互斥，同一目录成员不产生第二份内部主体。
// 专用 mTLS 判权与水位判定分离，证书共用不能由正确事件参数抵消。
// 登记码与状态等式由 specconst 给出，本文件不自行编号或改状态。
// 候选入口、协议字段与正式文档都不因本期机制层实现发生改动。
// 本期只作机制层开发线实现，不宣称企业侧能力已启用或已放行。

// 目录新鲜度与绑定状态的稳定登记值集中声明，避免布尔值表达「不可核验」。
// 新鲜度上限沿用目录同步契约的试点窗口，逐连接定版由可信装配给出。
const (
	BindingSyncCheckable   BindingSyncFreshness = "CHECKABLE"
	BindingSyncUncheckable BindingSyncFreshness = "UNAVAILABLE"

	BindingSyncActive    = "active"
	BindingSyncSuspended = "suspended"
	BindingSyncUnbound   = "unbound"

	BindingSyncPinBytes          = sha256.Size
	DefaultBindingFreshnessLimit = 15 * time.Minute
)

// BindingSyncFreshness 表达目录事实能否在线核验，不由 active 反推。
type BindingSyncFreshness string

// DirectorySyncScope 由可信连接配置给出，字段不是客户端可写断言。
// FreshnessLimit 是该租户获批的目录新鲜度上限，零值不表示无上限。
type DirectorySyncScope struct {
	Environment, Tenant, ConnectionID, DirectoryNamespace string
	FreshnessLimit                                        time.Duration
}

// DirectorySyncPeer 是目录同步专用 mTLS 身份的登记事实。
// 证书 pin 必须由已核验的 TLS 链给出，且不得与控制面证书共用。
type DirectorySyncPeer struct {
	Operation, CertificatePin, ControlPlanePin string
	TLSVerified, Registered                    bool
}

// BindingSyncEvent 是一条不可变的权威目录源事件，不含目录正文或凭据。
// DirectoryMemberRef 只作复用与原子建档坐标，SourceRef 不是内部主体。
type BindingSyncEvent struct {
	DirectoryMemberRef, ProviderSubjectID, EmployeeID string
	SourceRevision                                    int64
	Active                                            bool
	Freshness                                         BindingSyncFreshness
	VerifiedAt, VerifiedUntil                         time.Time
}

// DirectorySyncWatermark 是当前权威水位；终态标记表达不可回退的撤销事实。
// OtherValidConnections 供单连接解绑边界核对，不用于推断员工状态。
type DirectorySyncWatermark struct {
	ConnectionID, BindingState string
	SourceRevision             int64
	Active                     bool
	VerifiedUntil              time.Time
	TerminalDisabled           bool
	OtherValidConnections      int
}

// BindingSyncDecision 只给判定类别，不携带目录正文或可放行的推定状态。
// TerminalPreserved 表示权威终态与撤销事实不得被本次事件回退。
type BindingSyncDecision struct {
	Apply, Dedupe                          bool
	TerminalPreserved, SensitiveGateDenied bool
}

// BindingSyncOutcome 是原子事务的持久回执，供领域层逐项核对不变量。
// RevokedConnection 只允许等于本次作用域连接，其他连接撤销一律拒绝。
type BindingSyncOutcome struct {
	DirectoryMemberRef, RevokedConnection string
	SourceRevision                        int64
	Active                                bool
	VerifiedUntil                         time.Time
	Reused, AtomicallyCreated             bool
	TerminalPreserved                     bool
	RevocationRolledBack                  bool
	OtherConnectionsRevoked               bool
	EmployeeGloballyDisabled              bool
	SensitiveGateDenied                   bool
}

// BindingSyncWatermarkReader 在线读回权威水位；不可用须返回带码错误。
// 不得用到达时间、本地缓存或推定事实代替权威读回。
type BindingSyncWatermarkReader interface {
	ReadBindingWatermark(context.Context, DirectorySyncScope,
		BindingSyncEvent) (DirectorySyncWatermark, error)
}

// BindingSyncEventStore 在同一事务内按成员引用复用或原子建档并推进水位。
// 提交结果未知须返回带码错误，不得返回可继续放行的部分完成回执。
type BindingSyncEventStore interface {
	ApplyBindingSyncEvent(context.Context, DirectorySyncScope,
		BindingSyncEvent) (BindingSyncOutcome, error)
}

// BindingSyncAdmission 是机制层协调器，缺任一权威依赖即失败关闭。
// Now 只用于新鲜度窗口判定，不参与主体、绑定或水位标识派生。
type BindingSyncAdmission struct {
	Scope     DirectorySyncScope
	Watermark BindingSyncWatermarkReader
	Store     BindingSyncEventStore
	Now       func() time.Time
}

// ValidateDirectorySyncPeer 只接受登记的目录同步专用 mTLS 身份。
// 证书与控制面共用、操作名不符或无已核验 TLS 链一律拒绝。
func ValidateDirectorySyncPeer(peer DirectorySyncPeer) int {
	pin, err := hex.DecodeString(peer.CertificatePin)
	// pin 必须是完整摘要，不能由请求头或自报字符串替代。
	if err != nil || len(pin) != BindingSyncPinBytes || !peer.TLSVerified {
		return specconst.CodeUnauthenticated
	}
	// 登记与操作名是专用判权的两个独立条件，缺一不放行。
	if !peer.Registered || peer.Operation != BindingSyncOperation {
		return specconst.CodeForbidden
	}
	control, err := hex.DecodeString(peer.ControlPlanePin)
	// 与控制面证书共用 pin 会扩大该身份的可用操作范围。
	if err == nil && len(control) == BindingSyncPinBytes &&
		strings.EqualFold(peer.CertificatePin, peer.ControlPlanePin) {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// ValidateBindingSyncEvent 校验作用域、成员引用与源事件形状。
// 布尔值不用于表达不可核验状态，未知新鲜度留给失败关闭判定。
func ValidateBindingSyncEvent(scope DirectorySyncScope, event BindingSyncEvent) int {
	// 环境、租户、连接与目录命名空间来自可信装配，不接受空值。
	if !identifier.MatchString(scope.Environment) || !identifier.MatchString(scope.Tenant) ||
		!identifier.MatchString(scope.ConnectionID) || !identifier.MatchString(scope.DirectoryNamespace) ||
		scope.FreshnessLimit <= 0 {
		return specconst.CodeInvalidParameter
	}
	// 成员引用是不透明稳定引用，不按姓名、邮箱或手机号匹配。
	if !validDirectoryMemberKey(event.DirectoryMemberRef) ||
		!identifier.MatchString(event.ProviderSubjectID) ||
		!identifier.MatchString(event.EmployeeID) || event.SourceRevision < 1 {
		return specconst.CodeInvalidParameter
	}
	// 源事件业务时点与核验窗口都须由目录权威给出。
	if event.VerifiedAt.IsZero() || event.VerifiedUntil.IsZero() ||
		!event.VerifiedUntil.After(event.VerifiedAt) {
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidateBindingSyncFreshness 超期或不可核验时返回正式依赖错误。
// 失败关闭不把成员状态推定为停用，也不延长核验有效期。
func ValidateBindingSyncFreshness(scope DirectorySyncScope,
	event BindingSyncEvent, now time.Time) int {
	// 只有可在线核验且窗口仍在有效期内的权威事实才允许推进。
	if event.Freshness != BindingSyncCheckable || now.IsZero() {
		return specconst.CodeAuthorizationDown
	}
	// 超过获批新鲜度上限或核验期限已过，按依赖不可用失败关闭。
	if !event.VerifiedUntil.After(now) ||
		now.Sub(event.VerifiedAt) > scope.FreshnessLimit ||
		event.VerifiedUntil.Sub(event.VerifiedAt) > scope.FreshnessLimit {
		return specconst.CodeAuthorizationDown
	}
	return specconst.CodeSuccess
}

// DecideBindingSync 按权威水位给出旧版本、同版本与新版本三类判定。
// 迟到事件拒绝且不回退终态，不发 412001，也不改变已停用状态。
func DecideBindingSync(scope DirectorySyncScope, event BindingSyncEvent,
	mark DirectorySyncWatermark, now time.Time) (BindingSyncDecision, int) {
	var decision BindingSyncDecision
	// 终态与撤销事实在所有分支都保持，不因事件到达顺序被回退。
	decision.TerminalPreserved = true
	// 低于当前水位的迟到事件统一 409001，不复用前置条件失败码。
	if event.SourceRevision < mark.SourceRevision {
		decision.SensitiveGateDenied = true
		return decision, specconst.CodeStateConflict
	}
	// 同版本作去重坐标：异参 409002，同参回原回执且不改期限。
	if event.SourceRevision == mark.SourceRevision {
		decision.SensitiveGateDenied = mark.TerminalDisabled ||
			mark.BindingState == BindingSyncUnbound ||
			mark.BindingState == BindingSyncSuspended ||
			!mark.VerifiedUntil.After(now)
		if event.Active != mark.Active || !event.VerifiedUntil.Equal(mark.VerifiedUntil) {
			// 同版本异参是冲突而非确认，受影响敏感操作一并失败关闭。
			decision.SensitiveGateDenied = true
			return decision, specconst.CodeIdempotencyConflict
		}
		decision.Dedupe = true
		return decision, specconst.CodeSuccess
	}
	// 新版本先做新鲜度失败关闭，再允许进入原子事务。
	if code := ValidateBindingSyncFreshness(scope, event, now); code != specconst.CodeSuccess {
		decision.SensitiveGateDenied = true
		return decision, code
	}
	decision.Apply = true
	return decision, specconst.CodeSuccess
}

// ValidateBindingSyncOutcome 核对回执、成员引用复用与单连接解绑边界。
// 任一不变量不成立都按业务状态冲突拒绝，不返回部分完成事实。
func ValidateBindingSyncOutcome(event BindingSyncEvent,
	mark DirectorySyncWatermark, out BindingSyncOutcome) int {
	// 回执必须回原事件的修订、active 与核验期限，不延长窗口。
	if out.DirectoryMemberRef != event.DirectoryMemberRef ||
		out.SourceRevision != event.SourceRevision || out.Active != event.Active ||
		!out.VerifiedUntil.Equal(event.VerifiedUntil) {
		return specconst.CodeStateConflict
	}
	// 成员引用恰好命中「复用」或「原子建档」之一，不产生第二份主体。
	if out.Reused == out.AtomicallyCreated || !out.TerminalPreserved ||
		out.RevocationRolledBack || out.SensitiveGateDenied {
		return specconst.CodeStateConflict
	}
	// active 只表示本连接绑定有效，不写成员工全局停用。
	if out.EmployeeGloballyDisabled || out.OtherConnectionsRevoked {
		return specconst.CodeStateConflict
	}
	// 撤销范围必须限定在本次作用域连接，其他有效连接不受影响。
	if out.RevokedConnection != "" && out.RevokedConnection != mark.ConnectionID {
		return specconst.CodeStateConflict
	}
	// 迟到或重复事件被决策层拦截，终态停用事实不得被改写。
	if mark.TerminalDisabled && out.RevocationRolledBack {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// bindingSyncFailureCode 把仓储哨兵与带码错误统一映射为登记码。
// 无码错误收敛为身份依赖不可用，不从文案或约束名猜测目录状态。
func bindingSyncFailureCode(err error) int {
	switch {
	case errors.Is(err, ErrState):
		return specconst.CodeStateConflict
	case errors.Is(err, ErrRequestMismatch):
		return specconst.CodeIdempotencyConflict
	case errors.Is(err, ErrIdentityDenied), errors.Is(err, ErrNotFound):
		return specconst.CodeForbidden
	case errors.Is(err, ErrInvalidLogin), errors.Is(err, ErrCredentialExpired):
		return specconst.CodeInvalidParameter
	}
	// 带码错误沿用其原码，成功码不用于失败映射。
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}

// Apply 完成专用判权、形状校验、水位决策、原子事务与回执不变量核对。
// 失败时返回空回执，调用方不得据此放行受影响的敏感操作。
func (a *BindingSyncAdmission) Apply(ctx context.Context, peer DirectorySyncPeer,
	event BindingSyncEvent) (BindingSyncOutcome, int) {
	var empty BindingSyncOutcome
	// 权威依赖缺失时失败关闭，不回落到既有试点同步处理器。
	if a == nil || a.Watermark == nil || a.Store == nil || a.Now == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	if code := ValidateDirectorySyncPeer(peer); code != specconst.CodeSuccess {
		return empty, code
	}
	if code := ValidateBindingSyncEvent(a.Scope, event); code != specconst.CodeSuccess {
		return empty, code
	}
	// 水位由目录侧在线读回，读回不可用不进入条件写。
	mark, err := a.Watermark.ReadBindingWatermark(ctx, a.Scope, event)
	if err != nil {
		return empty, bindingSyncFailureCode(err)
	}
	decision, code := DecideBindingSync(a.Scope, event, mark, a.Now())
	if code != specconst.CodeSuccess || !decision.Apply {
		return empty, code
	}
	// 原子事务只处理新版本事件，去重与迟到分支不产生写入。
	out, err := a.Store.ApplyBindingSyncEvent(ctx, a.Scope, event)
	if err != nil {
		return empty, bindingSyncFailureCode(err)
	}
	if code = ValidateBindingSyncOutcome(event, mark, out); code != specconst.CodeSuccess {
		return empty, code
	}
	return out, specconst.CodeSuccess
}

// BindingSyncSensitiveAllowed 是受影响敏感操作的准入闸门。
// 只有成功码、终态保持且敏感闸门未被关闭时才允许继续。
func BindingSyncSensitiveAllowed(out BindingSyncOutcome, code int) bool {
	return code == specconst.CodeSuccess && out.TerminalPreserved &&
		!out.SensitiveGateDenied && !out.RevocationRolledBack
}
