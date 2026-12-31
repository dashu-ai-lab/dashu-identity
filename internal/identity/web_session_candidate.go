package identity

import (
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDPS-07／IDCA-01 承接企业 Web 会话候选的隔离装配口径。
// 本期范围调整 D14 下企业侧能力按延期保留，协议暂时不改。
// 只登记 Web §1A 十项、页面上下文边界与两会话族截止分档。
// 十项操作只是候选装配点，不注册路由、不生成生产客户端。
// 候选状态沿用 GATE_PENDING 台账，登记不等于已签认或已启用。
// Web 只接已验收企业 SSO，不复用桌面回环或原生兑换链路。
// 同一员工可有桌面与 Web 两种接入会话，两族不共用句柄。
// 浏览器写操作精确校验 HTTPS 管理页 Origin，拒绝跨源或缺 Origin。
// 续期与退出额外校验与当前会话族绑定的 X-CSRF-Token。
// CSRF 值只在浏览器内存保存，不进日志、追踪属性或诊断字段。
// X-Web-Context 是页面上下文关联值，不是凭据或授权证据。
// 上下文须匹配当前已验会话族，不匹配不返回新上下文或 CSRF。
// 上下文不匹配时不得轮换句柄、不得撤销会话、不得改变状态。
// 上下文候选编号只作台账登记，不写成生产路由已进入该分支。
// 厂商回调走独立事务校验，不用浏览器同源写规则。
// 不为 Cookie 会话返回 Bearer 挑战，也不沿用桌面原生证明。
// 浏览器会话的句柄与 CSRF 按同族串行原子轮换。
// 退出提交后整族不可用，晚到或重写的 Cookie 不得恢复。
// 退出只影响该浏览器族，不退出桌面或其他独立会话。
// 失效与依赖故障分开登记，依赖故障不显示服务端退出成功。
// 登录成功更换句柄，不把登录前关联状态升级为会话。
// 浏览器初始化只建立关联，不登录、不签发任何会话。
// 并发双标签页、响应乱序与旧代退出由候选契约另行联验。
// 两会话族截止分档用具名常量分别登记，不互相顶替或合并。
// 桌面访问、刷新、绝对截止与 Web 空闲、绝对截止不共用常量。
// 桌面绝对截止与 Web 空闲截止不能写成同一数值或同一档位。
// 两类分档仅作设计边界登记，不在本期写入运行装配。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 候选装配点不含路由或处理函数，避免登记被误当作启用。
// 注册尝试一律忽略，返回的已注册入口恒为空。
// 未知候选标识同样默认关闭，不因请求形状放通。
// 台账与代码清单是唯一状态源，不由本文件改写状态列。
// 候选恢复启用须按门禁、责任域签认与真实联验另行评审。
// 所有层间错误只取已登记码与安全描述，原因链不进入响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 本期不新增协议操作、不改字段、状态与错误码，也不启用企业登录来源。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 十项操作标识与评审稿的逐接口定义索引一致，不改顺序。
// 公开与私有候选路径分别登记，不合并为同一装配结论。
// 每次返回副本，避免调用方改写登记源或默认关闭状态。
// 静态断言核对既有台账、评审稿与路由表的只读一致性。
// 缺责任域签认与真实联验时十项操作均无可用路由证据。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 本期收敛只改变启用范围，不改变上述候选设计边界。
// 正式 SQL 基线与 OpenAPI 评审稿保持只读，不新增别名。
// 桌面会话族与 Web 会话族不共用状态表或恢复窗。
// 选码只取登记表，传输层不从错误文案猜测上下文失败类别。
// 领域判定与传输层响应共用同一登记码表，不新增编号。
// 门禁首份交付物仍由责任域签认方给出，不代签、不提级。

// Web 候选操作数、上下文头与两会话族截止分档集中登记。
const (
	WebSection1AOperationCount = 10
	WebContextHeader           = "X-Web-Context"
	WebCSRFHeader              = "X-CSRF-Token"
	WebOriginHeader            = "Origin"
	DesktopAccessTTL           = 10 * time.Minute
	DesktopRefreshTTL          = 8 * time.Hour
	DesktopSessionTTL          = 24 * time.Hour
	WebIdleTTL                 = 30 * time.Minute
	WebAbsoluteTTL             = 8 * time.Hour
)

// WebCandidateOperation 是候选装配点的只读登记，不含处理器或路由。
type WebCandidateOperation struct {
	OperationID, Method, Path string
	Gate                      CandidateID
	Status                    string
	Enabled                   bool
}

// webCandidateOperations 是 §1A 十项的唯一代码侧登记源。
// 顺序与 openapi.web-admin-target.yaml 的逐接口定义索引一致。
var webCandidateOperations = [...]WebCandidateOperation{
	{"initializeWebBrowser", "POST", "/api/v1/identity/web/browser-initializations",
		CandidateWebAdmin1A, GatePendingStatus, false},
	{"listWebLoginProviders", "GET", "/api/v1/identity/web/login-providers",
		CandidateWebAdmin1A, GatePendingStatus, false},
	{"createWebLoginTransaction", "POST", "/api/v1/identity/web/login-transactions",
		CandidateWebAdmin1A, GatePendingStatus, false},
	{"completeWebLogin", "GET", "/api/v1/identity/web/callbacks/{connection_id}",
		CandidateWebAdmin1A, GatePendingStatus, false},
	{"getWebSession", "GET", "/api/v1/identity/web/session",
		CandidateWebContext409003, GatePendingStatus, false},
	{"renewWebSession", "POST", "/api/v1/identity/web/session/renewals",
		CandidateWebContext409003, GatePendingStatus, false},
	{"deleteWebSession", "DELETE", "/api/v1/identity/web/session",
		CandidateWebContext409003, GatePendingStatus, false},
	{"verifyWebSession", "POST", "/internal/v1/identity/web/session-verifications",
		CandidateWebContext409003, GatePendingStatus, false},
	{"issueWebAdminDelegation", "POST", "/internal/v1/identity/web/admin-delegations",
		CandidateWebAdmin1A, GatePendingStatus, false},
	{"verifyWebAdminDelegation", "POST", "/internal/v1/identity/web/admin-delegation-verifications",
		CandidateWebAdmin1A, GatePendingStatus, false},
}

// WebCandidateOperations 返回十项候选装配点副本，供测试与目录核对。
func WebCandidateOperations() []WebCandidateOperation {
	out := make([]WebCandidateOperation, len(webCandidateOperations))
	copy(out, webCandidateOperations[:])
	return out
}

// ValidateWebCandidateRegistry 断言十项状态固定、开关默认关闭且无装配路由。
func ValidateWebCandidateRegistry(ops []WebCandidateOperation) int {
	if len(ops) != WebSection1AOperationCount || len(CandidateRoutes()) != 0 {
		return specconst.CodeStateConflict
	}
	seen := make(map[string]bool, len(ops))
	for _, op := range ops {
		if op.Status != GatePendingStatus || op.Enabled || seen[op.OperationID] ||
			op.OperationID == "" || op.Method == "" || op.Path == "" {
			return specconst.CodeStateConflict
		}
		if op.Gate != CandidateWebAdmin1A && op.Gate != CandidateWebContext409003 {
			return specconst.CodeStateConflict
		}
		if CandidateEnabled(op.Gate, true) {
			return specconst.CodeStateConflict
		}
		seen[op.OperationID] = true
	}
	return specconst.CodeSuccess
}

// RegisterWebCandidateRoute 忽略任何候选注册尝试，返回已注册入口的空集合。
// 显式启用请求不改变台账状态，不产生路由或生产客户端。
func RegisterWebCandidateRoute(_ CandidateID, _ string) []string {
	// 未登记标识与已登记候选同样默认关闭，不按请求参数放通。
	return CandidateRoutes()
}

// SessionFamilyTTLs 登记两会话族的截止分档，字段不来自请求断言。
type SessionFamilyTTLs struct {
	DesktopAccess, DesktopRefresh, DesktopSession time.Duration
	WebIdle, WebAbsolute                          time.Duration
}

// RegisteredSessionFamilyTTLs 返回两会话族分档的登记副本。
func RegisteredSessionFamilyTTLs() SessionFamilyTTLs {
	return SessionFamilyTTLs{DesktopAccess: DesktopAccessTTL,
		DesktopRefresh: DesktopRefreshTTL, DesktopSession: DesktopSessionTTL,
		WebIdle: WebIdleTTL, WebAbsolute: WebAbsoluteTTL}
}

// ValidateSessionFamilyTTLs 断言两会话族具名分档不混用。
func ValidateSessionFamilyTTLs(ttls SessionFamilyTTLs) int {
	want := RegisteredSessionFamilyTTLs()
	if ttls != want {
		return specconst.CodeStateConflict
	}
	// Web 空闲档与桌面访问档、Web 绝对档与桌面绝对档必须可分。
	if ttls.WebIdle == ttls.DesktopAccess || ttls.WebAbsolute == ttls.DesktopSession ||
		ttls.WebAbsolute <= ttls.WebIdle || ttls.DesktopSession <= ttls.DesktopRefresh ||
		ttls.DesktopRefresh <= ttls.DesktopAccess {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// WebContextBoundary 登记页面上下文候选的设计边界，不承载凭据原文。
type WebContextBoundary struct {
	ContextHeader, CSRFHeader, OriginHeader                   string
	ExactOrigin, CSRFBoundToFamily, ContextNotCredential      bool
	MismatchReturnsContextOrCSRF, MismatchRotatesOrRevokes    bool
	RegisteredOnProductionRoute, RegistrationTreatedAsEnabled bool
}

// ValidateWebContextBoundary 断言上下文不匹配不发新上下文/CSRF且不启用候选。
func ValidateWebContextBoundary(b WebContextBoundary) int {
	if b.ContextHeader != WebContextHeader || b.CSRFHeader != WebCSRFHeader ||
		b.OriginHeader != WebOriginHeader {
		return specconst.CodeInvalidStructure
	}
	if !b.ExactOrigin || !b.CSRFBoundToFamily || !b.ContextNotCredential ||
		b.MismatchReturnsContextOrCSRF || b.MismatchRotatesOrRevokes ||
		b.RegisteredOnProductionRoute || b.RegistrationTreatedAsEnabled {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}
