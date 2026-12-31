package identity

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDPS-04 承接平台会话状态与只读查询的机制层不变量。
// 本期范围调整 D14 下登录统一采用平台内部账号密码，协议暂时不改。
// 只交付终态跃迁、只读查询形状、原生持有证明与凭据收敛的判定口径。
// getPlatformSession 只返回 session_id、status:active 与 session_expires_at。
// 只读查询不返回访问令牌、刷新令牌、兑换码或任何证明原文。
// 会话按 ACTIVE → REVOKED/EXPIRED 流转，两种终态都不恢复。
// 试点仓储以小写 active、revoked_at 与会话截止表达权威事实。
// 领域层只作只读状态映射，不改仓储列、不写回会话状态。
// 已撤销或已过期会话的旧访问令牌读状态必须失败关闭。
// 401001 覆盖凭据无效，401002 覆盖已确认过期，403001 覆盖身份拒绝。
// 三类正式码之外的成功空回执、依赖不可用或业务冲突都不算拒绝结论。
// 终态读取不回显凭证、不复活状态、不延长截止、不产生会话写入。
// 普通设备 ID 只是关联值，不得替代原生密钥指纹或 DPoP 证明。
// 设备号顶替指纹或伪装成已核验原生密钥时一律按凭据无效失败关闭。
// 续期与兑换资格由已验证明给出，不由自报设备状态或设备号推定。
// 刷新凭证仅存受管钥匙串，访问令牌尽量仅驻内存。
// 刷新凭证不得进入普通日志字段、响应诊断字段或追踪属性。
// 普通日志与诊断只保留请求号、会话标识等脱敏关联字段。
// 领域层不持有数据库句柄、不读取请求自报的员工或权限断言。
// 权威事实读回失败不降级为 active，也不复活终态会话。
// 所有层间错误只取已登记码与安全描述，原因链不进入响应正文。
// 层间哨兵与带码错误统一取码，传输层不另造状态映射。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 本期不新增协议操作、不改字段、状态与错误码，也不启用企业登录来源。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 会话状态与登录事务状态机分属两类对象，不共用跃迁表。
// 撤销与过期是两类终态，不能互相改写或合并成可恢复的中间态。
// 重复读取同一终态不算复活，但也不得签发新的会话凭据。
// 只读查询的字段名、顺序、数量与结构体标签逐项精确核对。
// 宽松包含匹配会把附加凭证字段误判为合规响应，故不使用。
// 会话标识同样拒绝点段，避免只读查询路径被误用。
// 会话绝对截止由注入时钟判定，不依赖本机当前时间。
// 已过期但尚未写入终态标记的会话按已确认过期拒绝。
// 有效会话的状态字段只允许小写 active，与目标大写状态只读映射。
// 原生证明须同时具备指纹、证明编号与未超时的重放上限。
// 证明编号上界用具名常量登记，避免业务数字散落在判定分支。
// 证明指纹与设备号不相等，避免把普通设备标识当持有证明。
// 设备指纹不证明设备已入管，受管判定由设备权威另行给出。
// 只读查询与续期/兑换的证明职责分开，不互相顶替。
// 既有 GET 处理器只验 Bearer，本文件不为只读查询新增线规头。
// 既有退出处理器验 DPoP 证明，本文件只作静态接线断言核对。
// 仓储会话行的 device_thumbprint 是密钥指纹，不是普通设备 ID。
// 撤销条件写与终态不复活由仓储语句保证，领域层只判定结论。
// 提交未知按依赖不可用失败关闭，不返回部分状态结论。
// 未登记编号、纯文本错误或第二套错误框架都不引入本文件。
// 静态断言核对既有三字段响应、条件写与证明接线形状。
// 缺外部 DSN 时真实终态读回、并发撤销与提交未知注入未实测。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 本期收敛只改变启用范围，不改变上述机制层可判定边界。
// 正式 SQL 基线与 OpenAPI 评审稿保持只读，不新增别名。
// 候选会话族与桌面会话族不共用状态表或截止分档。
// 选码只取登记表，传输层不从错误文案猜测会话失败类别。
// 领域判定与传输层响应共用同一登记码表，不新增编号。

// 平台会话状态、只读字段与证明上界的稳定登记值集中声明。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
type PlatformSessionState string

const (
	SessionActive           PlatformSessionState = "ACTIVE"
	SessionRevoked          PlatformSessionState = "REVOKED"
	SessionExpired          PlatformSessionState = "EXPIRED"
	SessionStoredActive                          = "active"
	SessionStatusFieldCount                      = 3
	MaxHolderProofIDLength                       = 128
)

var (
	sessionStatusFields   = [...]string{"session_id", "status", "session_expires_at"}
	terminalSessionStates = [...]PlatformSessionState{SessionRevoked, SessionExpired}
	terminalReadCodes     = [...]int{
		specconst.CodeUnauthenticated, specconst.CodeExpiredCredential, specconst.CodeForbidden,
	}
	// 凭据与证明字段禁止出现在只读响应、普通日志与响应诊断字段中。
	sessionCredentialFields = [...]string{
		"access_token", "refresh_token", "refresh_credential", "code_verifier",
		"exchange_code", "dpop", "device_id", "logout_key_digest", "recovery_ciphertext",
	}
)

// ExactSessionStatusFields 返回只读三字段登记副本，供测试与目录核对。
func ExactSessionStatusFields() []string {
	out := make([]string, len(sessionStatusFields))
	copy(out, sessionStatusFields[:])
	return out
}

// SessionCredentialFields 返回禁止进入诊断字段的凭据名登记副本。
func SessionCredentialFields() []string {
	out := make([]string, len(sessionCredentialFields))
	copy(out, sessionCredentialFields[:])
	return out
}

// IsTerminalSessionState 判定目标状态是否为不可恢复终态。
func IsTerminalSessionState(state PlatformSessionState) bool {
	for _, terminal := range terminalSessionStates {
		if state == terminal {
			return true
		}
	}
	return false
}

// MapStoredSessionState 把试点仓储事实只读映射为目标状态。
// 撤销标记优先于时钟判定，两者都成立时不改写为另一终态。
func MapStoredSessionState(stored string, revoked bool, now, sessionEnd time.Time) PlatformSessionState {
	// 权威撤销事实已落库时优先给出 REVOKED，不按时钟改称 EXPIRED。
	if revoked {
		return SessionRevoked
	}
	if !now.Before(sessionEnd) {
		return SessionExpired
	}
	if stored == SessionStoredActive {
		return SessionActive
	}
	return ""
}

// ValidateSessionStateTransition 断言只允许 ACTIVE → REVOKED/EXPIRED。
// 保持原状态不算复活，终态改回 ACTIVE 或改为另一终态一律拒绝。
func ValidateSessionStateTransition(from, to PlatformSessionState) int {
	// 无跃迁时只核对状态本身合法，不产生复活或折算结论。
	if from == to && (from == SessionActive || IsTerminalSessionState(from)) {
		return specconst.CodeSuccess
	}
	if from == SessionActive && IsTerminalSessionState(to) {
		return specconst.CodeSuccess
	}
	return specconst.CodeStateConflict
}

// ValidateSessionStatus 核对只读查询精确三字段、状态与绝对截止。
// 结构体标签与登记字段逐项比对，防止附加凭据字段被宽松放行。
func ValidateSessionStatus(status SessionStatus, fields []string, now time.Time) int {
	if len(fields) != SessionStatusFieldCount ||
		reflect.TypeOf(SessionStatus{}).NumField() != SessionStatusFieldCount {
		return specconst.CodeInvalidStructure
	}
	typ := reflect.TypeOf(SessionStatus{})
	for index, name := range sessionStatusFields {
		if fields[index] != name || typ.Field(index).Tag.Get("json") != name {
			return specconst.CodeInvalidStructure
		}
	}
	for _, field := range fields {
		for _, credential := range sessionCredentialFields {
			if field == credential {
				return specconst.CodeInvalidStructure
			}
		}
	}
	if status.Status != SessionStoredActive || !identifier.MatchString(status.SessionID) ||
		status.SessionID == "." || status.SessionID == ".." {
		return specconst.CodeUpstreamInvalidResponse
	}
	// 只读响应的绝对截止必须仍在未来，不为终态会话回显有效状态。
	if !status.SessionExpiresAt.After(now) {
		return specconst.CodeUpstreamInvalidResponse
	}
	return specconst.CodeSuccess
}

// TerminalSessionRead 登记用旧令牌读取终态会话的拒绝结论。
// RecoveredState 用于断言状态未被复活，两个布尔值用于断言无写入。
type TerminalSessionRead struct {
	Code                          int
	DataFields                    []string
	State, RecoveredState         PlatformSessionState
	SessionInserted, StateMutated bool
}

// ValidateTerminalSessionRead 断言终态读取只返回三类正式错误。
// 成功空回执、凭证回显、状态复活或任何写事实都判违规。
func ValidateTerminalSessionRead(read TerminalSessionRead) int {
	// 原状态必须是终态，且只能由正式拒绝码表达读取结论。
	if !IsTerminalSessionState(read.State) || !terminalReadCode(read.Code) {
		return specconst.CodeStateConflict
	}
	if len(read.DataFields) != 0 || read.RecoveredState != read.State ||
		read.SessionInserted || read.StateMutated {
		return specconst.CodeStateConflict
	}
	for _, field := range read.DataFields {
		if validateDiagnosticFields([]string{field}) != specconst.CodeSuccess {
			return specconst.CodeInvalidStructure
		}
	}
	return specconst.CodeSuccess
}

// terminalReadCode 只认登记表中的三类正式拒绝码，不自行扩写编号。
func terminalReadCode(code int) bool {
	for _, registered := range terminalReadCodes {
		if code == registered {
			return true
		}
	}
	return false
}

// NativeHolderEvidence 是续期与兑换资格的证明事实，不来自请求自报设备态。
// DeviceID 只作普通关联值，NativeKeyVerified 由可信证明验证器给出。
type NativeHolderEvidence struct {
	Proof             SessionProof
	DeviceID          string
	NativeKeyVerified bool
}

// ValidateNativeHolderProof 断言普通设备 ID 不能替代原生证明。
// 设备号顶替指纹或伪装成已核验密钥时按凭据无效失败关闭。
func ValidateNativeHolderProof(in NativeHolderEvidence, now time.Time) int {
	if !in.NativeKeyVerified || ValidateChallenge(in.Proof.KeyThumbprint) != nil ||
		in.Proof.ProofID == "" || len(in.Proof.ProofID) > MaxHolderProofIDLength ||
		!in.Proof.ReplayUntil.After(now) {
		return specconst.CodeUnauthenticated
	}
	// 设备号不能充当指纹，也不能伪装成通过格式核验的原生密钥。
	if in.DeviceID != "" && (in.DeviceID == in.Proof.KeyThumbprint ||
		ValidateChallenge(in.DeviceID) == nil) {
		return specconst.CodeUnauthenticated
	}
	return specconst.CodeSuccess
}

// SessionCredentialContainment 登记两类令牌的存放边界与诊断字段清单。
// 清单只取字段名，不承载令牌、验证码或证明原文。
type SessionCredentialContainment struct {
	RefreshInManagedKeychain, AccessResidentInMemory bool
	OrdinaryLogFields, ResponseDiagnosticFields      []string
}

// ValidateSessionCredentialContainment 断言刷新凭证不进日志或响应诊断。
// 两类存放边界任一失守都按业务状态冲突拒绝，不降级为告警放行。
func ValidateSessionCredentialContainment(c SessionCredentialContainment) int {
	if !c.RefreshInManagedKeychain || !c.AccessResidentInMemory {
		return specconst.CodeStateConflict
	}
	if validateDiagnosticFields(c.OrdinaryLogFields) != specconst.CodeSuccess ||
		validateDiagnosticFields(c.ResponseDiagnosticFields) != specconst.CodeSuccess {
		return specconst.CodeInvalidStructure
	}
	return specconst.CodeSuccess
}

// validateDiagnosticFields 精确拒绝凭据字段出现在普通日志或响应诊断中。
func validateDiagnosticFields(fields []string) int {
	for _, field := range fields {
		for _, credential := range sessionCredentialFields {
			if field == credential {
				return specconst.CodeInvalidStructure
			}
		}
	}
	return specconst.CodeSuccess
}

// sessionReadFailureCode 把仓储哨兵与带码错误统一映射为登记码。
// 无码错误收敛为身份依赖不可用，不从文案猜测会话状态。
func sessionReadFailureCode(err error) int {
	switch {
	case errors.Is(err, ErrCredentialInvalid):
		return specconst.CodeUnauthenticated
	case errors.Is(err, ErrCredentialExpired):
		return specconst.CodeExpiredCredential
	case errors.Is(err, ErrIdentityDenied):
		return specconst.CodeForbidden
	case errors.Is(err, ErrNotFound):
		return specconst.CodeNotFound
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}

// SessionStatusStore 是只读会话查询的窄端口，回执只含状态与字段名。
type SessionStatusStore interface {
	ReadSessionStatus(context.Context, string, string) (SessionStatus, []string, error)
}

// SessionStatusAdmission 是只读查询机制层协调器，缺权威即失败关闭。
type SessionStatusAdmission struct {
	Store SessionStatusStore
}

// Read 核对权威回执形状；失败时返回空状态，不据此继续放行。
func (a *SessionStatusAdmission) Read(ctx context.Context,
	sessionID, accessToken string, now time.Time) (SessionStatus, int) {
	var empty SessionStatus
	if a == nil || a.Store == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	status, fields, err := a.Store.ReadSessionStatus(ctx, sessionID, accessToken)
	if err != nil {
		return empty, sessionReadFailureCode(err)
	}
	if code := ValidateSessionStatus(status, fields, now); code != specconst.CodeSuccess {
		return empty, code
	}
	return status, specconst.CodeSuccess
}
