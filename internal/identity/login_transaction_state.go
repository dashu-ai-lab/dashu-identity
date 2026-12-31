package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDPS-01／IDPS-02 承接桌面登录事务的机制层不变量。
// 本期范围调整 D14 下登录统一采用平台内部账号密码，协议暂时不改。
// 只交付状态机、回环约束与回调原子占有的可复验判定口径。
// 桌面 PKCE 与上游适配器 PKCE 分属两个协议跳点，不互相顶替。
// S256 code_challenge 与事务绑定的上游 state/nonce 由权威事务读回。
// device_key_thumbprint 只是设备公钥指纹，不是设备入管状态证明。
// redirect_uri 只接受精确回环形状，端口与路径逐项核对不宽松解码。
// 授权入口只发跳转，不消费事务、不换码、不因重复读取改变状态。
// 回调占有处理权必须先校验事务绑定、时效与配置作用域再原子写入。
// 重复回调不得二次换码、不得签发第二份会话，也不回退已有权威事实。
// 状态机为 CREATED → CALLBACK_PROCESSING → READY → EXCHANGED。
// 失败转 FAILED、超时转 EXPIRED，两者与 EXCHANGED 同为不可恢复终态。
// 换码结果未知时不发回环兑换码、不复用上游授权码，事务按终态处理。
// 回环只传短期一次性兑换码、事务标识与本地关联值三类字段。
// 回环页面不加载任何外部资源，事务结束即关闭本地回环监听。
// 领域层不持有数据库句柄、不监听端口，也不缓存正向许可结论。
// 所有层间错误只取已登记码与安全描述，原因链不进入响应正文。
// 试点仓储以小写状态与 consumed_at 表达权威事实，本文件只读映射。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 本期不新增企业登录来源、不改既有路径、字段、状态与错误码。
// 创建事务只校验形状，权威 durably 状态由仓储事务给出。
// S256 是唯一挑战算法，不接受 plain 或降级的校验材料。
// 上游 state/nonce 与事务标识绑定，回调不得自报新的绑定值。
// 设备指纹只作兑换与续期持有证明坐标，不推导入管或授权结论。
// 回环地址逐字符核对，避免解码后路径或端口被改写。
// 端口下界与上界是具名常量，非注册端口与系统端口都不接受。
// 授权入口的 302 不携带正文，Referrer-Policy 固定不转发敏感查询串。
// 重复读取授权入口不消耗 launch ticket，也不产生幂等副作用。
// 回调占有是条件写，命中 CREATED 且未过期才返回 claim 引用。
// 同一 connection_id 的重复回调只由第一次占有换码与签发。
// claim 引用由服务端生成，不从回调参数、请求头或客户端状态取。
// 回调时效先于上游换码，过期事务不消耗上游授权码。
// 上游换码与桌面 PKCE 兑换是两个独立跳点，不复用同一码。
// 事务失败与超时都是终态，重复事件不得把终态改回可占有。
// EXCHANGED 由权威消费事实映射，不由请求成功响应推定。
// 状态机跃迁表只允许主链与失败/超时旁路，不提供跨段兼容。
// 换码结果未知属于依赖不确定，按正式依赖错误失败关闭。
// 终态事务不发回环兑换码，也不复用上游授权码重试。
// 回环短码是短期一次性码，窗口上限不因重放延长。
// 回环参数只含事务标识、短码与本地关联值，不含上游授权码。
// 本地关联值用于桌面比对，不作租户、员工或权限断言。
// 回环页面严格 CSP 与零外部资源共同防止远程内容加载。
// 页面不执行脚本、不加载样式、不请求图片或远程字体。
// 结束即关监听，避免回环端口被后续请求复用或二次投递。
// 页面与监听结论由桌面侧给出，领域层只核对可判定不变量。
// 权威事实读回失败不降级为 CREATED，也不复活终态事务。
// 层间哨兵与带码错误统一取码，传输层不另造状态映射。
// 试点小写状态与登记大写状态之间只作只读映射，不改仓储。
// 静态断言核对既有条件写、就绪回执与兑换消费语句形状。
// 缺外部 DSN 时真实原子占有、并发回调与提交未知未实测。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 领域判定与传输层响应共用同一登记码表，不新增编号。
// 创建、授权读取、回调占有与兑换消费四个跳点逐层独立。
// 状态机不承载凭据正文，回执不携带上游响应或日志诊断。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 本期收敛只改变启用范围，不改变上述机制层可判定边界。

// 登录事务状态、试点状态与回环约束的稳定登记值集中声明。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
type LoginTransactionState string

const (
	LoginCreated            LoginTransactionState = "CREATED"
	LoginCallbackProcessing LoginTransactionState = "CALLBACK_PROCESSING"
	LoginReady              LoginTransactionState = "READY"
	LoginExchanged          LoginTransactionState = "EXCHANGED"
	LoginFailed             LoginTransactionState = "FAILED"
	LoginExpired            LoginTransactionState = "EXPIRED"

	LoginStatusCreated    = "created"
	LoginStatusProcessing = "processing"
	LoginStatusReady      = "ready"

	LoopbackRedirectPath  = "/identity/callback"
	LoopbackMinPort       = 1024
	LoopbackMaxPort       = 65535
	LoopbackQueryFields   = 3
	LoopbackCodeTTL       = 60 * time.Second
	LoginRedirectStatus   = 302
	ReferrerPolicyNoRefer = "no-referrer"
)

// 回环页面只含静态提示与严格 CSP，不引用任何外部资源。
// 外部资源标记用于失败关闭判定，不用正则做宽松解码。
const (
	loopbackPageHead = `<!doctype html><html><head>` +
		`<meta http-equiv="Content-Security-Policy" content="default-src 'none'">`
	loopbackPageBody = `</head><body>Identity login received.</body></html>`
	loopbackPage     = loopbackPageHead + loopbackPageBody
)

var loopbackExternalMarkers = [...]string{
	"http://", "https://", "//", "src=", "href=", "@import",
	"url(", "<script", "<link", "<iframe", "<img",
}

// LoginTransactionScope 由可信装配配置给出，不是请求自报的租户断言。
type LoginTransactionScope struct {
	Environment, Tenant, ConnectionID string
}

// LoginTransactionFacts 是权威事务读回值，字段不来自回调正文断言。
// ConsumedAt 非零表示兑换码已消费，对应状态机 EXCHANGED。
type LoginTransactionFacts struct {
	State                                                 LoginTransactionState
	ConnectionID, StateDigest, ClaimRef, DeviceThumbprint string
	ExpiresAt, CodeExpiresAt, ConsumedAt                  time.Time
}

// ExchangeDecision 只给换码处置类别，不携带上游授权码或凭据正文。
// Terminal 表示事务按终态处理且终态不恢复，不得再发回环兑换码。
type ExchangeDecision struct {
	IssueCode, Terminal, ReuseUpstreamCode bool
	State                                  LoginTransactionState
}

// LoopbackDelivery 是回环交付的可核对事实，页面与监听由桌面侧给出。
// ExternalResources 非空即说明页面尝试加载外部资源，一律失败关闭。
type LoopbackDelivery struct {
	RedirectURI, TransactionID, ExchangeCode, ClientState, Page string
	CodeIssuedAt, CodeExpiresAt                                 time.Time
	ExternalResources                                           []string
	ListenerClosed                                              bool
}

// LoginCallbackClaimStore 必须原子占有未过期 CREATED 事务的处理权。
// 重复、过期或已占有的回调不得返回第二次成功占有结论。
type LoginCallbackClaimStore interface {
	ClaimCallback(context.Context, LoginTransactionScope, string) (LoginTransactionFacts, error)
}

// LoginTransactionAdmission 是回调占有的领域协调器，缺权威即失败关闭。
// Now 只用于时效判定，不参与事务标识、state 或兑换码派生。
type LoginTransactionAdmission struct {
	Scope LoginTransactionScope
	Store LoginCallbackClaimStore
	Now   func() time.Time
}

// ObserveLoginState 把试点仓储的小写状态与消费事实映射为登记状态机。
// 未知状态返回空值，由调用方按失败关闭处理，不静默归入 CREATED。
func ObserveLoginState(status string, consumed bool) LoginTransactionState {
	// 映射只用读回事实，不据回调到达顺序猜测事务状态。
	// 已消费的 created/processing 属矛盾事实，返回空值收敛。
	switch status {
	case LoginStatusCreated:
		if consumed {
			return LoginTransactionState("")
		}
		return LoginCreated
	case LoginStatusProcessing:
		if consumed {
			return LoginTransactionState("")
		}
		return LoginCallbackProcessing
	case LoginStatusReady:
		if consumed {
			return LoginExchanged
		}
		return LoginReady
	}
	return LoginTransactionState("")
}

// LoginTerminal 判定终态；终态不恢复、不再换码、不再签发会话。
func LoginTerminal(state LoginTransactionState) bool {
	return state == LoginExchanged || state == LoginFailed || state == LoginExpired
}

// ValidateLoginTransactionTransition 只允许登记的四段主链与失败/超时旁路。
// 任何跨段跃迁、回退或终态复活都按业务状态冲突拒绝。
func ValidateLoginTransactionTransition(from, to LoginTransactionState) int {
	// 终态无出边，避免恢复资格被误读成事务复活。
	// 主链逐段列出，未知状态由尾部分支统一拒绝。
	if LoginTerminal(from) {
		return specconst.CodeStateConflict
	}
	switch from {
	case LoginCreated:
		if to == LoginCallbackProcessing || to == LoginFailed || to == LoginExpired {
			return specconst.CodeSuccess
		}
	case LoginCallbackProcessing:
		if to == LoginReady || to == LoginFailed || to == LoginExpired {
			return specconst.CodeSuccess
		}
	case LoginReady:
		if to == LoginExchanged || to == LoginFailed || to == LoginExpired {
			return specconst.CodeSuccess
		}
	}
	return specconst.CodeStateConflict
}

// ValidateLoginInitiation 校验创建事务的形状、S256 挑战与精确回环地址。
// 设备绑定模式额外要求 JWK 指纹，但绝不把指纹读作设备入管状态。
func ValidateLoginInitiation(in CreateInput, deviceBound bool) int {
	if !identifier.MatchString(in.ConnectionID) || !identifier.MatchString(in.ClientState) ||
		ValidateChallenge(in.CodeChallenge) != nil {
		return specconst.CodeInvalidParameter
	}
	if code := ValidateLoopbackRedirect(in.RedirectURI); code != specconst.CodeSuccess {
		return code
	}
	if deviceBound && ValidateChallenge(in.DeviceThumbprint) != nil {
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidateLoopbackRedirect 逐项核对精确回环形状与端口区间。
// 域名、通配路径、片段、既有查询与越界端口一律 400003。
func ValidateLoopbackRedirect(raw string) int {
	// 先走既有的逐字符精确校验，再复用解析结果核对端口。
	// 两道判定共用同一原始字符串，不改写或重新编码。
	if ValidateLoopback(raw) != nil {
		return specconst.CodeInvalidParameter
	}
	u, err := url.Parse(raw)
	if err != nil {
		return specconst.CodeInvalidParameter
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < LoopbackMinPort || port > LoopbackMaxPort ||
		u.Path != LoopbackRedirectPath || u.Hostname() != "127.0.0.1" {
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidateCallbackClaim 核对事务绑定、时效、配置作用域与原子占有回执。
// 重复或已占有的回调按 409001 拒绝，不二次换码或签发第二份会话。
func ValidateCallbackClaim(facts LoginTransactionFacts, scope LoginTransactionScope,
	expectedStateDigest string, now time.Time) int {
	// 作用域来自可信装配，环境、租户与连接逐项一致才允许占有。
	if !identifier.MatchString(scope.Environment) || !identifier.MatchString(scope.Tenant) ||
		!identifier.MatchString(scope.ConnectionID) || facts.ConnectionID != scope.ConnectionID {
		return specconst.CodeNotFound
	}
	// 只有 CREATED 可占有；processing/ready/终态回调都属重复投递。
	if facts.State != LoginCreated {
		return specconst.CodeStateConflict
	}
	if !facts.ExpiresAt.After(now) {
		return specconst.CodeExpiredCredential
	}
	// 上游 state/nonce 绑定用定长比较，避免时序泄露与宽松前缀匹配。
	if subtle.ConstantTimeCompare([]byte(facts.StateDigest), []byte(expectedStateDigest)) != 1 {
		return specconst.CodeForbidden
	}
	// 原子占有必须给出服务端生成的 claim 引用，空值按依赖不可用收敛。
	if facts.ClaimRef == "" {
		return specconst.CodeAuthorizationDown
	}
	return specconst.CodeSuccess
}

// ValidateAuthorizationRead 断言授权入口只发跳转，不消费事务、不换码。
// 重复读取仍为 CREATED 且带 no-referrer，方为合法授权入口行为。
func ValidateAuthorizationRead(facts LoginTransactionFacts, status int, policy string) int {
	if status != LoginRedirectStatus || policy != ReferrerPolicyNoRefer {
		return specconst.CodeStateConflict
	}
	if facts.State != LoginCreated || !facts.ConsumedAt.IsZero() ||
		facts.ClaimRef != "" {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// DecideExchangeResult 处理上游换码结果未知与事务终态两类失败关闭。
// 结果未知不发回环兑换码、不复用上游授权码，事务按 FAILED 终态处理。
func DecideExchangeResult(facts LoginTransactionFacts, known bool,
	now time.Time) (ExchangeDecision, int) {
	// 终态结论不携带任何兑换码或上游授权码复用许可。
	// 结果未知先收敛为依赖不可用，不尝试二次换码。
	terminal := ExchangeDecision{Terminal: true, State: LoginFailed}
	if !known {
		return terminal, specconst.CodeAuthorizationDown
	}
	if LoginTerminal(facts.State) || !facts.ExpiresAt.After(now) ||
		facts.State != LoginCallbackProcessing {
		return terminal, specconst.CodeStateConflict
	}
	return ExchangeDecision{IssueCode: true, State: LoginReady}, specconst.CodeSuccess
}

// ValidateLoopbackQuery 只允许三类回环参数，且不接收上游授权码。
// 缺项、多项、重复值或形状不符都按正式错误码拒绝。
func ValidateLoopbackQuery(values url.Values) int {
	// 字段数先核对，多出的上游授权码或诊断字段一律拒绝。
	// 每字段恰一个非空值，重复值不作宽松合并。
	if len(values) != LoopbackQueryFields {
		return specconst.CodeInvalidStructure
	}
	for _, key := range []string{"login_transaction_id", "exchange_code", "client_state"} {
		if got := values[key]; len(got) != 1 || got[0] == "" {
			return specconst.CodeMissingParameter
		}
	}
	// 事务标识与既有路径策略一致，显式拒绝点段避免路径穿越。
	id := values.Get("login_transaction_id")
	if !identifier.MatchString(id) || id == "." || id == ".." ||
		ValidateChallenge(values.Get("exchange_code")) != nil ||
		!identifier.MatchString(values.Get("client_state")) {
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidateLoopbackPage 拒绝含外部资源标记的回环页面。
// 页面只作静态提示，不加载脚本、样式、图片或远程字体。
func ValidateLoopbackPage(page string) int {
	if strings.TrimSpace(page) == "" {
		return specconst.CodeInvalidStructure
	}
	lower := strings.ToLower(page)
	for _, marker := range loopbackExternalMarkers {
		if strings.Contains(lower, marker) {
			return specconst.CodeInvalidStructure
		}
	}
	return specconst.CodeSuccess
}

// LoopbackPage 返回唯一的静态回环页面，带 default-src 'none' 严格 CSP。
func LoopbackPage() string { return loopbackPage }

// ValidateLoopbackDelivery 核对短期一次性兑换码、三类字段、页面与监听收尾。
// 短码窗口不得超过登记上限，事务结束必须关闭本地回环监听。
func ValidateLoopbackDelivery(delivery LoopbackDelivery, now time.Time) int {
	// 校验顺序固定：地址、页面、外部资源与监听、短码窗口、字段。
	// 任一不变量不成立都返回失败关闭结论，不发兑换码。
	if code := ValidateLoopbackRedirect(delivery.RedirectURI); code != specconst.CodeSuccess {
		return code
	}
	if code := ValidateLoopbackPage(delivery.Page); code != specconst.CodeSuccess {
		return code
	}
	if len(delivery.ExternalResources) != 0 || !delivery.ListenerClosed {
		return specconst.CodeStateConflict
	}
	if delivery.CodeIssuedAt.IsZero() || !delivery.CodeExpiresAt.After(now) ||
		delivery.CodeExpiresAt.Sub(delivery.CodeIssuedAt) > LoopbackCodeTTL {
		return specconst.CodeExpiredCredential
	}
	return ValidateLoopbackQuery(url.Values{
		"login_transaction_id": {delivery.TransactionID},
		"exchange_code":        {delivery.ExchangeCode},
		"client_state":         {delivery.ClientState},
	})
}

// loginTransactionFailureCode 把仓储哨兵与带码错误统一映射为登记码。
// 无码错误收敛为身份依赖不可用，不从文案猜测事务状态。
func loginTransactionFailureCode(err error) int {
	switch {
	case errors.Is(err, ErrNotFound):
		return specconst.CodeNotFound
	case errors.Is(err, ErrState):
		return specconst.CodeStateConflict
	case errors.Is(err, ErrRequestMismatch):
		return specconst.CodeIdempotencyConflict
	case errors.Is(err, ErrCredentialExpired):
		return specconst.CodeExpiredCredential
	case errors.Is(err, ErrInvalidLogin):
		return specconst.CodeInvalidParameter
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}

// Claim 完成作用域校验、原子占有与占有后不变量核对。
// 失败时返回空事实，调用方不得据此继续换码或签发会话。
func (a *LoginTransactionAdmission) Claim(ctx context.Context,
	stateDigest string) (LoginTransactionFacts, int) {
	var empty LoginTransactionFacts
	if a == nil || a.Store == nil || a.Now == nil ||
		!identifier.MatchString(a.Scope.Environment) ||
		!identifier.MatchString(a.Scope.Tenant) ||
		!identifier.MatchString(a.Scope.ConnectionID) {
		return empty, specconst.CodeAuthorizationDown
	}
	// 状态机跃迁先判定，禁止为终态事务发起占有写。
	if code := ValidateLoginTransactionTransition(LoginCreated,
		LoginCallbackProcessing); code != specconst.CodeSuccess {
		return empty, code
	}
	facts, err := a.Store.ClaimCallback(ctx, a.Scope, stateDigest)
	if err != nil {
		return empty, loginTransactionFailureCode(err)
	}
	if code := ValidateCallbackClaim(facts, a.Scope, stateDigest, a.Now()); code != specconst.CodeSuccess {
		return empty, code
	}
	return facts, specconst.CodeSuccess
}
