package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-04 承接 passwordLogin 的正式准入口径，不改试点候选装配。
// 租户、默认个人租户与 localaccount 启用状态全部来自可信服务端配置。
// 企业租户与 employee_id／provider_subject_id 等越权字段一律显式拒绝。
// 账号不存在、密码错误、账号停用、租户未启用该入口共用同一登记码与描述。
// 限流按账号、租户、设备与来源四维共享漏斗，失败锁定由权威事务内计数。
// 密码只用于后端凭据校验，不进入日志、追踪上下文、追踪属性或下游转发。
// 成功响应只返回与 session-exchanges 相同的七字段平台会话结果。
// 固定成本 Argon2id 材料由既有凭据模块提供，本文件不另造算法或参数。
// 缺任一可信依赖时失败关闭，不回落到试点后端或内存 fixture。
// 技术方案 §2.3 与 §3 定行为，API 分册与评审稿定字段级线规，本文件只作适配。
// 租户前置核验必须在证明核验、限流消耗与后端认证之前完成。
// 企业租户被拒绝时不消耗漏斗、不产生会话、不查询账号目录。
// 越权字段由严格三字段解码拦截，不宽松兼容旧报文或补造字段。
// 幂等键与设备持有证明沿用公共线规，不在此另造键域或证明格式。
// 统一失败语义覆盖账号不存在、密码错误、账号停用与入口未启用。
// 四类失败共用同一登记码与登记表描述，不做账号枚举或状态提示。
// 限流与失败锁定分开陈述：漏斗控制准入频次，锁定由权威账号行承担。
// 设备维度取核验后的持有证明指纹，来源维度由可信装配侧解析。
// 来源不接受 X-Forwarded-For 等自报头，也不参与身份或授权判定。
// 密码只在请求解码与后端凭据校验之间短暂存在，不写入上下文值。
// 追踪上下文重建由公共线规完成，本入口只做泄露复核与拒绝。
// 出站头逐值比对，避免把密码塞进自定义诊断头或回跳查询串。
// 成功响应不返回员工目录、账号状态、密码材料或权限字段。
// 七字段平台会话与 session-exchanges 共用类型和 UTC 时点口径。
// 状态等式由登记码推导，传输层不为匹配编号改写 HTTP 状态。
// 裸错误与依赖故障收敛为身份依赖不可用，不把诊断原文写入正文。
// 失败信封 data 固定为空，成功信封恰三字段并带七字段 data。
// 该入口不注册候选路由、不签 Web 会话、不生成生产客户端。
// 静态断言与隔离用例只作开发线证据，不冒充联签或放行。

// 密码登录报文与限流维度的边界集中登记，避免数字常量散落在判定分支。
const (
	PasswordMaxBodyBytes     = 8192
	PasswordMaxProofBytes    = 8192
	PasswordMaxAccountBytes  = 128
	PasswordMaxPasswordBytes = 1024
	PasswordRateDimensions   = 4
)

// passwordLoginFields 是正式入口唯一允许的三个业务字段。
// 字段名与顺序固定，任何外部主体字段都属于越权输入。
var passwordLoginFields = []string{"tenant_id", "account", "password"}

// PasswordAdmissionScope 由可信装配配置给出，不接受请求自报租户类型。
// LocalAccountEnabled 只表示入口已启用，不代表正式能力已放行。
type PasswordAdmissionScope struct {
	Environment, PersonalTenant string
	LocalAccountEnabled         bool
}

// PasswordRateScope 是四维共享漏斗的作用域，字段全部由服务端确认。
// Device 取核验后的设备持有证明指纹，Source 由可信来源解析器给出。
type PasswordRateScope struct {
	Tenant, Account, Device, Source string
}

// PasswordRateLimiter 在权威存储侧消耗四维限流额度并返回带码错误。
// 限流结论必须可跨进程共享，缓存只作辅助、不充当权威状态。
type PasswordRateLimiter interface {
	AdmitPasswordAttempt(context.Context, PasswordRateScope) error
}

// PasswordAdmission 是正式密码登录入口的窄端口集合。
// Source 由部署层按可信连接信息解析，不读取普通身份头或请求自报来源。
// 各端口只声明领域契约，数据库句柄与连接池不进入领域层。
// 公开来源用于证明受众，必须是 HTTPS 且不含路径或查询串。
type PasswordAdmission struct {
	Scope        PasswordAdmissionScope
	Store        PasswordLoginBackend
	Verifier     SessionProofVerifier
	Limiter      PasswordRateLimiter
	Source       func(*http.Request) string
	PublicOrigin string
}

// ValidatePasswordTenant 先核验默认个人租户与入口启用状态，返回已登记码。
// 企业租户按权限不足拒绝；入口未启用归入四类统一失败，不泄露账号状态。
func ValidatePasswordTenant(scope PasswordAdmissionScope, tenant string) int {
	// 环境与默认个人租户必须由可信配置给出，格式不合规即拒绝。
	if scope.Environment == "" || !identifier.MatchString(scope.PersonalTenant) ||
		!identifier.MatchString(tenant) {
		return specconst.CodeInvalidParameter
	}
	// 企业租户或其他租户不得使用默认个人租户的密码入口。
	if tenant != scope.PersonalTenant {
		return specconst.CodeForbidden
	}
	// 入口未启用与账号不存在、密码错误、账号停用共用统一失败语义。
	if !scope.LocalAccountEnabled {
		return specconst.CodeUnauthenticated
	}
	return specconst.CodeSuccess
}

// UnifiedPasswordFailure 给出四类失败唯一的登记码与可安全展示描述。
// 描述取登记表唯一来源，传输层不得按账号状态拼接不同文案。
func UnifiedPasswordFailure() (int, string) {
	// 统一取 401001 的登记文案，不区分账号是否存在或是否停用。
	return specconst.CodeUnauthenticated,
		specconst.RegisteredCodes()[specconst.CodeUnauthenticated]
}

// passwordFailureCode 把后端错误收敛为统一失败或已登记限流/依赖错误。
// 裸错误与未带码故障按身份依赖不可用失败关闭，不外泄诊断原文。
func passwordFailureCode(err error) int {
	// 四类统一失败与员工权威拒绝都不披露账号目录或密码状态。
	switch {
	case errors.Is(err, ErrCredentialInvalid), errors.Is(err, ErrNotFound),
		errors.Is(err, ErrIdentityDenied):
		code, _ := UnifiedPasswordFailure()
		return code
	case errors.Is(err, ErrCredentialExpired):
		return specconst.CodeExpiredCredential
	case errors.Is(err, ErrPasswordRateLimited):
		return specconst.CodeRateLimit
	}
	// 带码错误沿用其原码；裸错误收敛为身份依赖不可用。
	code, _, ok := specconst.CodeOf(err)
	if !ok {
		return specconst.CodeAuthorizationDown
	}
	return code
}

// writePasswordFailure 输出统一三字段失败信封，描述恒取登记表。
// 原因链只留在层间错误中，不进入 data 或诊断字段。
func writePasswordFailure(w http.ResponseWriter, code int) {
	// 状态由登记等式推导，避免为匹配编号自行改写 HTTP 状态。
	writeJSON(w, specconst.StatusOf(code), code,
		specconst.RegisteredCodes()[code], nil)
}

// PasswordTraceClean 拒绝追踪上下文或追踪属性中出现密码原文。
// 追踪元数据只作诊断，不得承载凭据、验证码或证明原文。
func PasswordTraceClean(trace TraceContext, header http.Header, password string) bool {
	// 空密码不构成可比较的凭据，直接按不合规处理。
	if password == "" {
		return false
	}
	// 上下文两段与逐跳追踪头都逐项比对，不截断或归一化密码。
	if strings.Contains(trace.Traceparent, password) ||
		strings.Contains(trace.Tracestate, password) {
		return false
	}
	for _, name := range []string{"traceparent", "tracestate"} {
		for _, value := range header.Values(name) {
			if strings.Contains(value, password) {
				return false
			}
		}
	}
	return true
}

// PasswordOutboundClean 拒绝任一出站头携带密码原文。
// 下游转发只承载已确认的诊断头，不复制请求正文或凭据字段。
func PasswordOutboundClean(header http.Header, password string) bool {
	// 逐值比对而非只看键名，防止把密码塞进自定义诊断头。
	if password == "" {
		return false
	}
	for _, values := range header {
		for _, value := range values {
			if strings.Contains(value, password) {
				return false
			}
		}
	}
	return true
}

// NewPasswordAdmissionHandler 装配正式密码登录入口；缺依赖即失败关闭。
// 该构造函数不注册候选路由，启用与否仍由部署层按 GATE_PENDING 判定。
func NewPasswordAdmissionHandler(deps PasswordAdmission) (http.Handler, error) {
	// 公开来源先解析，随后逐项核对端口是否齐备。
	origin, parseErr := url.Parse(deps.PublicOrigin)
	if deps.Store == nil || deps.Verifier == nil || deps.Limiter == nil || deps.Source == nil ||
		deps.Scope.Environment == "" || !identifier.MatchString(deps.Scope.PersonalTenant) ||
		parseErr != nil || !isHTTPS(origin) || deps.PublicOrigin != "https://"+origin.Host {
		return nil, specconst.Fail(specconst.CodeManagedConfigError, "",
			errors.New("密码登录正式装配依赖不完整"))
	}
	// 证明受众按正式公开路径固定，不接受请求自报的上游地址。
	endpoint := deps.PublicOrigin + Public + "/password-sessions"
	// 闭包只捕获已核验依赖，不捕获请求级可变状态。
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deps.serve(w, r, endpoint)
	}), nil
}

// serve 按固定顺序执行入口形状、租户前置、证明核验、限流与后端认证。
// 顺序本身是安全边界：任何提前返回都不得触发后端认证或会话签发。
// 405 属协议层例外，只写 Allow 不返回业务正文。
func (a PasswordAdmission) serve(w http.ResponseWriter, r *http.Request, endpoint string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// 入口形状不合格时按结构不合法拒绝，不解析正文。
	if a.requestShapeOK(r) != specconst.CodeSuccess {
		writePasswordFailure(w, specconst.CodeInvalidStructure)
		return
	}
	// 严格解码失败沿用其登记码，不回落候选宽松解码。
	body, code := readPasswordAdmissionBody(w, r)
	if code != specconst.CodeSuccess {
		writePasswordFailure(w, code)
		return
	}
	// 租户前置核验先于证明、限流与后端认证，避免企业租户消耗漏斗。
	if code = ValidatePasswordTenant(a.Scope, body.TenantID); code != specconst.CodeSuccess {
		writePasswordFailure(w, code)
		return
	}
	// 账号与密码只做边界校验，不泄露账号是否存在。
	if !validPasswordAdmissionFields(body) {
		writePasswordFailure(w, specconst.CodeInvalidParameter)
		return
	}
	// 前置判定全部通过才进入证明、限流与后端认证。
	a.authenticate(w, r, endpoint, body)
}

// requestShapeOK 复核方法之外的查询、媒体类型与两类必需请求头。
// 头值只取单值，多值头不按顺序隐式选取或降级兼容。
func (a PasswordAdmission) requestShapeOK(r *http.Request) int {
	// 查询串与多媒体类型都不进入正式入口，避免宽松解码。
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		return specconst.CodeInvalidStructure
	}
	// 幂等键与 DPoP 证明必须恰一值，格式沿用公共线规。
	keys, proofs := r.Header.Values("Idempotency-Key"), r.Header.Values("DPoP")
	if len(keys) != 1 || !idemKey.MatchString(first(keys)) || len(proofs) != 1 ||
		proofs[0] == "" || len(proofs[0]) > PasswordMaxProofBytes ||
		strings.ContainsAny(proofs[0], " \t\r\n,") {
		return specconst.CodeInvalidStructure
	}
	return specconst.CodeSuccess
}

// passwordAdmissionBody 是三字段报文的服务端解码结果，不是可直接采信的事实。
type passwordAdmissionBody struct {
	TenantID, Account, Password string
}

// readPasswordAdmissionBody 严格解码恰三字段、无重复键、无附加值的报文。
// 报文字节上限与预算由公共契约分档给出，不在此另设上限。
// 解码结果只是待核验输入，不直接作为租户或账号事实。
func readPasswordAdmissionBody(w http.ResponseWriter, r *http.Request) (passwordAdmissionBody, int) {
	// 空结构体保证任何提前返回都不带部分解码结果。
	var body passwordAdmissionBody
	// 报文字节上限由具名常量给出，超长或非 UTF-8 直接拒绝。
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, PasswordMaxBodyBytes))
	if err != nil || !utf8.Valid(raw) {
		return body, specconst.CodeInvalidStructure
	}
	// 重复键、未知键、null 可选值与尾随数据均由同一判据拒绝。
	fields, ok := exactJSONObject(raw, passwordLoginFields...)
	if !ok {
		return body, specconst.CodeInvalidStructure
	}
	// 逐字段解码为字符串，非字符串值按报文结构不合法拒绝。
	targets := []*string{&body.TenantID, &body.Account, &body.Password}
	for index, name := range passwordLoginFields {
		if json.Unmarshal(fields[name], targets[index]) != nil {
			return body, specconst.CodeInvalidStructure
		}
	}
	return body, specconst.CodeSuccess
}

// validPasswordAdmissionFields 校验账号与密码长度，不解释账号语义。
func validPasswordAdmissionFields(body passwordAdmissionBody) bool {
	// 密码按字节精确比较，只做长度与空白边界检查、不做归一化。
	return len(body.Account) > 0 && len(body.Account) <= PasswordMaxAccountBytes &&
		strings.TrimSpace(body.Account) == body.Account &&
		len(body.Password) > 0 && len(body.Password) <= PasswordMaxPasswordBytes
}

// authenticate 完成证明核验、四维限流、脱敏复核与后端认证。
// 预算只约束本次入口，不跨请求、回调或异步任务续用。
// 证明核验结果不完整按内部异常收敛，不推测设备指纹。
func (a PasswordAdmission) authenticate(w http.ResponseWriter, r *http.Request,
	endpoint string, body passwordAdmissionBody) {
	// 预算从公共分档取得，超时不延长证明或会话有效期。
	req, cancel := withBudget(r)
	defer cancel()
	// 追踪上下文只用于诊断接续，泄露密码即失败关闭。
	ctx := req.Context()
	if !PasswordTraceClean(TraceContextFrom(ctx), r.Header, body.Password) {
		writePasswordFailure(w, specconst.CodeAuthorizationDown)
		return
	}
	// 证明按固定方法与受众核验，核验失败统一取码。
	proof, err := a.Verifier.VerifySessionExchange(ctx, first(r.Header.Values("DPoP")),
		http.MethodPost, endpoint)
	if err != nil {
		writePasswordFailure(w, passwordFailureCode(err))
		return
	}
	// 核验后的证明结论必须完整，设备指纹才可作为限流维度。
	if ValidateChallenge(proof.KeyThumbprint) != nil || proof.ProofID == "" ||
		len(proof.ProofID) > PasswordMaxAccountBytes || !proof.ReplayUntil.After(time.Now()) {
		writePasswordFailure(w, specconst.CodeInternalError)
		return
	}
	// 来源由可信装配解析器给出，格式不合规按依赖不可用拒绝。
	source := a.Source(r)
	if !identifier.MatchString(source) {
		writePasswordFailure(w, specconst.CodeAuthorizationDown)
		return
	}
	// 四维漏斗在后端认证之前消耗，超限不触达凭据校验。
	if err = a.Limiter.AdmitPasswordAttempt(ctx, PasswordRateScope{
		Tenant: body.TenantID, Account: body.Account,
		Device: proof.KeyThumbprint, Source: source,
	}); err != nil {
		writePasswordFailure(w, passwordFailureCode(err))
		return
	}
	if !PasswordOutboundClean(w.Header(), body.Password) {
		writePasswordFailure(w, specconst.CodeAuthorizationDown)
		return
	}
	// 后端只收到三字段业务输入、幂等键与已核验证明结论。
	session, err := a.Store.AuthenticatePassword(ctx, PasswordLoginInput{
		TenantID: body.TenantID, Account: body.Account, Password: body.Password,
		IdempotencyKey: first(r.Header.Values("Idempotency-Key")), Proof: proof,
	})
	if err != nil {
		writePasswordFailure(w, passwordFailureCode(err))
		return
	}
	if validatePlatformSession(session) != nil {
		writePasswordFailure(w, specconst.CodeInternalError)
		return
	}
	// 成功响应只带七字段会话结果，UTC 时点与 session-exchanges 同构。
	session.AccessExpiresAt = session.AccessExpiresAt.UTC()
	session.RefreshExpiresAt = session.RefreshExpiresAt.UTC()
	session.SessionExpiresAt = session.SessionExpiresAt.UTC()
	writeJSON(w, http.StatusOK, specconst.CodeSuccess, specconst.MessageSuccess, session)
}
