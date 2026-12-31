package identity

import (
	"slices"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCD-04 承接 TaskBFF 目标签发与只读验真的机制层不变量。
// 权威基准为 API 分册 §3.5 与 openapi.background-task-identity-target.yaml。
// 签发与验真共用 8192 字节严格报文档，不与通用 64 KiB 档合并。
// 签发请求固定 access_token、audience、action 三字段，验真固定四字段。
// audience 恒为 taskBff，action 恒为 BACKGROUND_TASK_SUBMIT。
// 缺 action 的旧报文按 400002 拒绝，不宽松解码或补造字段。
// 目标验真必带 action、无幂等键、不消费凭据、不写业务状态。
// 只读验真不判断任务受理资格，也不把验真成功写成写已接通。
// 只读验真证书不得用于签发 BFF 凭据、登记任务来源或兑换网关令牌。
// 只读证书尝试任一写动作按 403001 失败关闭。
// 签发绑定原原生会话代次、用户、租户、环境、控制面身份与动作。
// 期限不超过 30 秒及原凭据截止的较早者。
// 服务令牌与委托成对使用，只经受信连接交付任务中心。
// 目标身份投影固定八字段，不回落试点投影或旧会话缓存。
// 核验失败按 400002／401001／403001 分别表达，不映射成任务不存在。
// 凭据无效、过期、受众不符是三类独立判定，不合并为 404001。
// 权威不可核验按 503001／503002 失败关闭，不伪造身份投影。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 候选受众迁移与 P0_BG_TARGET_V1 仍默认关闭、不注册路由。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺责任域联签与真实联验时目标入口无可用路由证据。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 签发与验真的字段集合分别登记，避免把四字段验真误套到签发。
// 回执五项与投影八项同样分别登记，不按试点响应裁剪。
// 只读验真成功只说明当前身份，不代表来源登记或兑换已接线。
// 目标分支不使用 Idempotency-Key，也不接受查询参数或二次解码路径。
// 证书固定值判权器由启动期装配注入，各服务 pin 互不重合。
// 写动作登记集合只用于拒绝判定，不是候选路由注册表。
// 缺字段、超时、未知、失败或回执不匹配都不进入后续受理。
// 凭据原文只留在层间，不进日志、追踪属性或诊断字段。
// 失败一律失败关闭，不返回部分投影或成功空回执。
// 目标档与试点线规差异只登记，不改写正式分册正文。
// 本期收敛只改变启用范围，不改变上述目标设计边界。

// TaskBFF 目标报文、分档与动作登记值集中声明。
const (
	TaskBFFTargetTTL         = 30 * time.Second
	TaskBFFIssueFieldCount   = 3
	TaskBFFVerifyFieldCount  = 4
	TaskBFFIssueReplyCount   = 5
	TaskBFFProjectionCount   = 8
	TaskBFFReadOnlyOperation = TaskBFFVerify
)

var (
	taskBFFIssueFields      = [...]string{"access_token", "audience", "action"}
	taskBFFVerifyFields     = [...]string{"service_token", "delegation", "audience", "action"}
	taskBFFIssueReplyFields = [...]string{
		"service_token", "delegation", "audience", "action", "expires_at",
	}
	// 只读验真证书不得触达的三类写动作，登记而非注册候选路由。
	taskBFFWriteOperations = [...]string{TaskBFFIssue, TaskLoginOriginOperation, WorkerExchangeOperation}
)

// TaskBFFIssueFields 返回签发严格三字段的登记副本。
func TaskBFFIssueFields() []string {
	out := make([]string, len(taskBFFIssueFields))
	copy(out, taskBFFIssueFields[:])
	return out
}

// TaskBFFVerifyFields 返回验真严格四字段的登记副本。
func TaskBFFVerifyFields() []string {
	out := make([]string, len(taskBFFVerifyFields))
	copy(out, taskBFFVerifyFields[:])
	return out
}

// ValidateTaskBFFIssueRequest 核对签发严格报文、载荷档、受众与动作。
func ValidateTaskBFFIssueRequest(fields []string, bodyBytes int64, audience, action string) int {
	// 载荷档与字段集合先于业务判定，超长或补造字段不进入验真。
	if bodyBytes > MaxTaskBFFBody || len(fields) != TaskBFFIssueFieldCount {
		return specconst.CodeInvalidStructure
	}
	for index, name := range taskBFFIssueFields {
		if fields[index] != name {
			return specconst.CodeInvalidStructure
		}
	}
	if action != TargetLineAction {
		// 缺 action 的试点旧报文按缺参数拒绝，不补造常量。
		if action == "" {
			return specconst.CodeMissingParameter
		}
		return specconst.CodeInvalidParameter
	}
	if audience != TaskBFFAudience {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// TaskBFFVerifyCall 登记只读验真的调用形状与副作用断言。
type TaskBFFVerifyCall struct {
	Fields                                []string
	BodyBytes                             int64
	Action, Audience                      string
	HasIdempotencyKey, ConsumesCredential bool
	WritesBusinessState                   bool
	JudgesTaskEligibility                 bool
}

// ValidateTaskBFFVerifyCall 断言验真必带 action、无幂等键且不消费凭据。
func ValidateTaskBFFVerifyCall(c TaskBFFVerifyCall) int {
	if c.BodyBytes > MaxTaskBFFBody || len(c.Fields) != TaskBFFVerifyFieldCount {
		return specconst.CodeInvalidStructure
	}
	for index, name := range taskBFFVerifyFields {
		if c.Fields[index] != name {
			return specconst.CodeInvalidStructure
		}
	}
	if c.Action == "" {
		return specconst.CodeMissingParameter
	}
	if c.Action != TargetLineAction || c.Audience != TaskBFFAudience {
		return specconst.CodeForbidden
	}
	if c.HasIdempotencyKey || c.ConsumesCredential || c.WritesBusinessState || c.JudgesTaskEligibility {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// ValidateTaskBFFReadOnlyPeer 拒绝只读验真证书执行签发、登记或兑换。
func ValidateTaskBFFReadOnlyPeer(operation string) int {
	// 只读操作与写入操作按登记集合区分，不做跨档兼容解码。
	if operation == TaskBFFReadOnlyOperation {
		return specconst.CodeSuccess
	}
	if slices.Contains(taskBFFWriteOperations[:], operation) {
		return specconst.CodeForbidden
	}
	return specconst.CodeForbidden
}

// ValidateTaskBFFIssueDeadline 断言期限取 30 秒与原凭据截止的较早者。
func ValidateTaskBFFIssueDeadline(now, issued, originalCredentialEnd time.Time) int {
	// 原凭据截止缺失时不按本地 TTL 折算，也不签发未来有效许可。
	if now.IsZero() || originalCredentialEnd.IsZero() || !issued.After(now) {
		return specconst.CodeInvalidParameter
	}
	limit := now.Add(TaskBFFTargetTTL)
	if originalCredentialEnd.Before(limit) {
		limit = originalCredentialEnd
	}
	if !issued.Equal(limit) {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// TaskBFFVerifyFailure 把核验失败映射到正式码，不映射成任务不存在。
func TaskBFFVerifyFailure(reason string) int {
	switch reason {
	case "missing_action":
		return specconst.CodeMissingParameter
	case "invalid_credential":
		return specconst.CodeUnauthenticated
	case "expired_credential":
		return specconst.CodeExpiredCredential
	case "audience_mismatch":
		return specconst.CodeForbidden
	case "authority_down":
		return specconst.CodeAuthorizationDown
	default:
		// 未知原因失败关闭，绝不回落为任务不存在或部分投影。
		return specconst.CodeAuthorizationDown
	}
}
