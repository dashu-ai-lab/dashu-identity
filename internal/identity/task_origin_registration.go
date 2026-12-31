package identity

import (
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCD-05 承接任务来源登记与不可变 origin_ref 的机制层不变量。
// 权威基准为 API 分册 §3.5 与 openapi.background-task-identity-target.yaml。
// recordTaskLoginOrigin 以 Task Authority 独立专用授权 mTLS 证书受理。
// 证书固定值判权器由启动期装配注入，不与验真或试点证书共用。
// 请求共用 8192 字节严格报文档，字段集合固定且 additionalProperties 为 false。
// audience 恒为 taskBff，action 恒为 BACKGROUND_TASK_SUBMIT。
// 按租户、环境及稳定 task_id 固定提交时的认证来源。
// origin_ref 是服务端给出的非空不可变引用，不由客户端自报或补造。
// 成功回执 data 恰含 task_id 与 origin_ref 两个登记字段。
// 单字段旧回执按结构不合法拒绝，任务中心不得受理或入队。
// 缺字段、超时、未知、失败或回执不匹配一律不得入队。
// 回执不匹配按状态冲突拒绝，不把单字段回执宽松解码成目标格式。
// LOCAL 交办不走来源登记，也不要求 origin_ref。
// BACKGROUND 交办缺 origin_ref 不得受理，不回落试点单字段回执。
// 只读验真成功不是来源登记写已接通的证明。
// 来源对应的登录来源被停用时应标记 withdrawn_at。
// 停用同时写入委托级撤权事实，使对应任务不可再签发委托。
// 策略切换时存在未归类且仍有效的员工委托则拒绝切换。
// 权威不可用失败关闭，不推定来源仍可用或登记已完成。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 目标回执与试点单字段回执的差异只登记，不改写分册正文。
// 候选受众迁移与 P0_BG_TARGET_V1 仍默认关闭、不注册路由。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部 DSN 时真实登记事务、来源停用与委托级撤权未实测。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 目标档与试点线规差异逐条登记，不以代码现状宣称规范已改。
// 缺字段、超时、未知与回执不匹配的状态与副作用分开判定。
// 回执只保留引用，不记录服务令牌、委托或证明原文。
// 失败一律失败关闭，不返回部分回执或成功空列表。
// 目标分支不接受查询参数、二次解码路径或自报租户断言。
// 本期收敛只改变启用范围，不改变上述目标设计边界。
// 每类拒绝都由登记码表达，传输层不从文案猜测失败类别。

// 来源登记模式、字段数与回执字段的登记值集中声明。
const (
	TaskOriginLocalMode      = "LOCAL"
	TaskOriginBackgroundMode = "BACKGROUND"
	TaskOriginFieldCount     = 8
	TaskOriginReceiptCount   = 2
)

var taskOriginRequestFields = [...]string{
	"service_token", "delegation", "audience", "action",
	"task_id", "tenant_id", "environment_ref", "employee_id",
}

// TaskOriginRequestFields 返回严格八字段的登记副本。
func TaskOriginRequestFields() []string {
	out := make([]string, len(taskOriginRequestFields))
	copy(out, taskOriginRequestFields[:])
	return out
}

// TaskOriginRequest 登记专用证书、严格报文与调用边界。
type TaskOriginRequest struct {
	Fields                   []string
	BodyBytes                int64
	Audience, Action, TaskID string
	DedicatedPeerPinned      bool
	ReadOnlyVerifySucceeded  bool
	IdempotencyKeyPresent    bool
}

// ValidateTaskOriginRequest 核对专用授权证书与严格报文。
func ValidateTaskOriginRequest(r TaskOriginRequest) int {
	// 专用证书判权先于任何报文读取与业务调用。
	if !r.DedicatedPeerPinned {
		return specconst.CodeAuthorizationDown
	}
	if r.BodyBytes > MaxTaskBFFBody || len(r.Fields) != TaskOriginFieldCount {
		return specconst.CodeInvalidStructure
	}
	for index, name := range taskOriginRequestFields {
		if r.Fields[index] != name {
			return specconst.CodeInvalidStructure
		}
	}
	if r.Action != TargetLineAction || r.Audience != TaskBFFAudience {
		return specconst.CodeMissingParameter
	}
	if r.TaskID == "" || r.TaskID == "." || r.TaskID == ".." || !identifier.MatchString(r.TaskID) {
		return specconst.CodeInvalidParameter
	}
	// 目标登记不使用幂等键，只读验真成功也不证明写已接通。
	if r.IdempotencyKeyPresent || r.ReadOnlyVerifySucceeded {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// ValidateTaskOriginReceipt 断言目标回执恰含两字段且引用不可变。
func ValidateTaskOriginReceipt(data map[string]string, expectedOriginRef string) int {
	if code := ValidateTargetOriginReceipt(data); code != specconst.CodeSuccess {
		return code
	}
	// origin_ref 由服务端给出，等值校验防止漂移而非采信自报值。
	if expectedOriginRef == "" || data["origin_ref"] != expectedOriginRef {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// TaskOriginEnqueue 登记入队前的状态与副作用断言。
type TaskOriginEnqueue struct {
	Mode, TaskID, OriginRef string
	Receipt                 map[string]string
	TimedOut, ResultUnknown bool
	Queued                  bool
	RequestedAt, Deadline   time.Time
}

// ValidateTaskOriginEnqueue 断言缺字段／超时／未知／回执不匹配均不入队。
func ValidateTaskOriginEnqueue(e TaskOriginEnqueue) int {
	// LOCAL 不走登记，也不得要求或携带目标来源引用。
	if e.Mode == TaskOriginLocalMode {
		if e.Queued || e.OriginRef != "" || len(e.Receipt) != 0 {
			return specconst.CodeStateConflict
		}
		return specconst.CodeSuccess
	}
	if e.Mode != TaskOriginBackgroundMode {
		return specconst.CodeInvalidParameter
	}
	if e.TimedOut || e.ResultUnknown || e.RequestedAt.IsZero() || !e.Deadline.After(e.RequestedAt) {
		return specconst.CodeAuthorizationDown
	}
	if code := ValidateTaskOriginReceipt(e.Receipt, e.OriginRef); code != specconst.CodeSuccess {
		return code
	}
	if e.Receipt["task_id"] != e.TaskID {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// TaskOriginWithdrawal 登记来源停用与委托级撤权的副作用。
type TaskOriginWithdrawal struct {
	OriginMarkedWithdrawn, DelegationRevocationWritten bool
	PolicySwitchAllowed, UnclassifiedDelegationActive  bool
	AuthorityAvailable                                 bool
}

// ValidateTaskOriginWithdrawal 断言停用写撤权、未归类有效委托拒绝策略切换。
func ValidateTaskOriginWithdrawal(w TaskOriginWithdrawal) int {
	if !w.AuthorityAvailable {
		return specconst.CodeAuthorizationDown
	}
	if !w.OriginMarkedWithdrawn || !w.DelegationRevocationWritten {
		return specconst.CodeStateConflict
	}
	// 存在未归类且仍有效的员工委托时策略切换必须被拒绝。
	if w.UnclassifiedDelegationActive && w.PolicySwitchAllowed {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}
