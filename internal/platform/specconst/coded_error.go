package specconst

import (
	"errors"
	"fmt"
)

// CodedError 是层间传递的具名错误：已登记六位码、可安全展示描述与可诊断原因链。
// Error() 只给码与安全文案，不透传上游原文、凭据或栈信息。
// 仓储、适配器、应用用例与传输层共用同一类型，避免第二套错误框架。
type CodedError struct {
	Code    int
	Message string
	Cause   error
}

// Error 让具名错误可直接作为 error 跨层传递，文本同时带码与描述。
func (e *CodedError) Error() string {
	// 只输出码与安全文案，原因链不进入错误文本。
	return fmt.Sprintf("%d: %s", e.Code, e.Message)
}

// Unwrap 保留原因链，供 errors.Is／errors.As 诊断与哨兵判定使用。
// 原因链只用于排障，不得写入响应正文或结构化日志的敏感字段。
func (e *CodedError) Unwrap() error {
	// 直接返回原始原因，保持哨兵与类型断言可用。
	return e.Cause
}

// Status 由错误码推导同步 HTTP 状态，不为编号另行改写状态。
func (e *CodedError) Status() int {
	// 复用登记等式，避免层间出现第二套状态码映射。
	return StatusOf(e.Code)
}

// Fail 构造层间具名错误；未登记编号收敛为 500002，不自行占用编号。
// message 必须可安全展示，cause 只承载诊断信息与原因链。
func Fail(code int, message string, cause error) error {
	// 编号未登记时收敛为托管配置错误，并把哨兵作为原因。
	text, ok := registeredMessages()[code]
	if !ok {
		return &CodedError{Code: CodeManagedConfigError,
			Message: registeredMessages()[CodeManagedConfigError], Cause: ErrUnregisteredCode}
	}
	// 空描述回落到登记表唯一文案，避免各处自造安全描述。
	if message == "" {
		message = text
	}
	// 原因链原样保留，供上层 Wrap 与结构化诊断使用。
	return &CodedError{Code: code, Message: message, Cause: cause}
}

// Wrap 把上游原因收敛到登记码并保留原因链；已有具名错误复用其码与描述。
// 跨层包装不得把下游错误码改写成另一业务的码。
func Wrap(code int, cause error) error {
	// 已有具名错误优先复用，避免二次包装丢失原选码结论。
	var existing *CodedError
	if errors.As(cause, &existing) && existing != nil {
		// 原因仍指向原错误，保持整条链可诊断。
		return &CodedError{Code: existing.Code, Message: existing.Message, Cause: cause}
	}
	// 裸错误按调用方给定的登记码收敛，描述取登记表文案。
	return Fail(code, "", cause)
}

// 原因链只用于 errors.Is／errors.As 诊断，不参与选码判定。
// 跨层包装沿用首个具名错误的码，避免下游结论被上游改写。
// CodeOf 提取层间错误携带的码与安全描述；无码错误返回 ok=false 与收敛值。
// 传输层只据此映射响应，不从文案猜测错误码。
func CodeOf(err error) (int, string, bool) {
	// 类型断言沿原因链查找，允许包装后的具名错误被识别。
	var coded *CodedError
	if errors.As(err, &coded) && coded != nil {
		// 返回登记码与可安全展示描述，原因链不外泄。
		return coded.Code, coded.Message, true
	}
	// 无码错误收敛为托管配置错误，并明确告知调用方不可用。
	return CodeManagedConfigError, registeredMessages()[CodeManagedConfigError], false
}
