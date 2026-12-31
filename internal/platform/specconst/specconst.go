// Package specconst 集中登记公开契约的三字段信封、已登记六位错误码与同步状态等式。
// 本包只做静态登记与映射校验，不承担 HTTP 传输、授权判断或下游调用。
// 编号与描述来自 05 平台统一错误码规范 V1.2，不在此发明新编号。
package specconst

import "errors"

// 成功信封与状态等式、登记号段的边界固定值集中声明，避免业务魔幻数字散落。
const (
	CodeSuccess    = 0
	MessageSuccess = "success"

	StatusScale       = 1000
	MinRegisteredCode = 100000
	MaxRegisteredCode = 999999
	EnvelopeFields    = 3
)

// 已登记六位码以权威协议的中文描述命名；未登记编号不得自行占用。
// 编号按同步 HTTP 段分组，floor(code/1000) 即实际状态码。
// 候选编号与归档编号都不在本表内，避免提前冻结契约。
const (
	CodeInvalidStructure        = 400001
	CodeMissingParameter        = 400002
	CodeInvalidParameter        = 400003
	CodeUnauthenticated         = 401001
	CodeExpiredCredential       = 401002
	CodeForbidden               = 403001
	CodeNotFound                = 404001
	CodeDisclosedVersionMissing = 404002
	CodeStateConflict           = 409001
	CodeIdempotencyConflict     = 409002
	CodePreconditionFailed      = 412001
	CodeConcurrencyLimit        = 429001
	CodeRateLimit               = 429002
	CodeProjectQuotaExhausted   = 429003
	CodeOtherQuotaExhausted     = 429004
	CodeInternalError           = 500001
	CodeManagedConfigError      = 500002
	CodeUpstreamInvalidResponse = 502001
	CodeRequiredDatabaseDown    = 503001
	CodeAuthorizationDown       = 503002
	CodeDependencyUnavailable   = 503003
	CodeCapacityExhausted       = 503004
	CodeUpstreamTimeout         = 504001
)

var (
	// ErrUnregisteredCode 表示试图占用未登记编号或沿用旧五位号段。
	ErrUnregisteredCode = errors.New("未登记的六位错误码")
	// ErrStatusMismatch 表示为已登记编号改写 HTTP 状态。
	ErrStatusMismatch = errors.New("错误码与 HTTP 状态等式不符")
)

// registeredMessages 是登记码唯一的可安全展示描述来源，不含上游原文或凭据。
// 每次调用返回新映射，调用方改写不会影响其他层的选码判定。
// 描述必须可安全展示，诊断细节只保留在层间错误的原因链中。
func registeredMessages() map[int]string {
	// 4xx 段描述请求、凭据、权限与版本前置条件的拒绝语义。
	return map[int]string{
		CodeInvalidStructure:        "请求结构不合法",
		CodeMissingParameter:        "缺必填参数或请求头",
		CodeInvalidParameter:        "参数值不合法",
		CodeUnauthenticated:         "凭据缺失或无效",
		CodeExpiredCredential:       "凭据已确认过期",
		CodeForbidden:               "对象或动作权限不足",
		CodeNotFound:                "对象不存在或不可见",
		CodeDisclosedVersionMissing: "允许披露的资源版本不存在",
		CodeStateConflict:           "当前业务状态或确认输入不允许操作",
		CodeIdempotencyConflict:     "同一幂等键对应的请求内容不一致",
		CodePreconditionFailed:      "If-Match与当前版本不一致",
		CodeConcurrencyLimit:        "用户并发达到限制",
		CodeRateLimit:               "请求频率超限",
		CodeProjectQuotaExhausted:   "项目周期额度耗尽",
		CodeOtherQuotaExhausted:     "其他额度主体耗尽",
		// 5xx 段按内部异常、托管配置、上游与依赖不可用分别选码。
		CodeInternalError:           "服务内部异常",
		CodeManagedConfigError:      "托管配置错误",
		CodeUpstreamInvalidResponse: "上游响应不符合契约",
		CodeRequiredDatabaseDown:    "所需数据库确认不可用",
		CodeAuthorizationDown:       "身份或权限依赖不可用",
		CodeDependencyUnavailable:   "必需依赖不可用",
		CodeCapacityExhausted:       "服务容量耗尽",
		CodeUpstreamTimeout:         "等待上游超时",
	}
}

// RegisteredCodes 返回登记码与描述的副本，供目录核对和表驱动测试使用。
// 副本与内部表隔离，防止测试或目录代码意外改写已登记描述。
func RegisteredCodes() map[int]string {
	// 逐项复制而非返回内部表引用，保持登记源唯一。
	messages := make(map[int]string, len(registeredMessages()))
	for code, message := range registeredMessages() {
		messages[code] = message
	}
	return messages
}

// StatusOf 给出同步错误状态等式 floor(code/1000)；405 与 HEAD 等无正文例外由传输层处理。
// 异步执行与流式错误沿用语义分组，不用本函数反写已发送的 HTTP 状态。
func StatusOf(code int) int {
	// 千位段即 HTTP 状态，除法取整不引入额外映射表。
	return code / StatusScale
}

// Envelope 是业务响应顶层严格三字段，失败时 Data 必须为 nil。
// 成功码不是错误码，不参与 405 无正文等协议层例外。
type Envelope struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

// Success 构造成功信封；异步查询的业务失败码留在 data 中，不改变 HTTP 状态。
// 成功信封不允许附加诊断字段，避免客户端解析额外状态。
func Success(data any) Envelope {
	// 成功描述取固定常量，不因业务数据改写。
	return Envelope{Code: CodeSuccess, Message: MessageSuccess, Data: data}
}

// 登记描述是唯一的对外文案来源，传输层不得自行拼接或改写。
// 状态等式不成立时返回收敛响应，不把内部诊断错误写进正文。
// Failure 是统一异常映射：返回三字段失败信封、实际 HTTP 状态与内部诊断错误。
// 未登记编号或状态等式被改写时收敛为 500002，不新增正式码、不改登记码映射。
// 内部诊断错误只保留原因链，客户端看到的始终是可安全展示的码与描述。
func Failure(code, status int) (Envelope, int, error) {
	// 先核对编号是否已登记，未登记一律收敛为托管配置错误。
	message, ok := registeredMessages()[code]
	if !ok {
		return managedConfigEnvelope(), StatusOf(CodeManagedConfigError),
			Fail(CodeManagedConfigError, "", ErrUnregisteredCode)
	}
	// 再核对状态等式，杜绝为匹配编号自行改写 HTTP 状态。
	if status != StatusOf(code) {
		return managedConfigEnvelope(), StatusOf(CodeManagedConfigError),
			Fail(CodeManagedConfigError, "", ErrStatusMismatch)
	}
	// 合法映射才返回原码与登记描述，data 固定为空。
	return Envelope{Code: code, Message: message, Data: nil}, status, nil
}

// managedConfigEnvelope 只用于拒绝非法映射，失败响应仍带码、描述与 data:null。
// 该函数不代表业务判定，只阻止未登记编号或状态等式漂移进入响应。
func managedConfigEnvelope() Envelope {
	// 描述仍取登记表唯一来源，避免两处安全文案不一致。
	return Envelope{Code: CodeManagedConfigError,
		Message: registeredMessages()[CodeManagedConfigError], Data: nil}
}
