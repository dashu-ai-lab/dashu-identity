package identity

import (
	"strings"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCD-06／IDCD-07 承接工作负载分受众与凭据脱敏的机制层不变量。
// 权威基准为 API 分册 §3.4.1 与身份认证服务技术方案 §5／§6。
// 身份服务按 contract_profile 与登记受众把工作负载凭据分档。
// WORKER/TASK、WORKFLOW/TASK、INPUT_READ、DEBUG/RELEASE、目录与成果互不共用。
// 每枚凭据只绑定一个登记受众与一个登记动作，不跨档兼容解码。
// 用 taskRecovery 受众凭据读 runtimeRead 事实属于跨受众互用。
// 以 DEBUG 档凭据请求 RELEASE 档受众属于跨档请求，一律按 403001 拒绝。
// 跨受众互用不回退旧受众，也不作宽松解码或部分投影。
// 候选 worker.execution-read.issue 与 worker.claim-admission.issue 默认关闭。
// P0_BG_TARGET_V1 分支与 governance:INPUT_READ → dashu-task:INPUT_READ 迁移默认关闭。
// 未联签时保持 JOINT_REVIEW_REQUIRED／GATE_PENDING，不注册路由。
// 配置试图启用候选受众时开关被忽略，台账不提级。
// 网关令牌、服务令牌、兑换码与证明只用于可信执行边界。
// 凭据 MUST NOT 交给 React、提示词、流程变量、普通日志或审计全文。
// 结构化诊断日志只以登记关联字段定位，不输出凭据原文。
// 令牌、验证码、证明原文、回跳查询串与密钥引用不进日志或追踪属性。
// 密钥与秘密引用由服务端管理，密钥轮换须经可验证重新绑定。
// 客户端提交应用密钥、上游地址或已解码令牌原文一律拒绝且不记录原文。
// 适配器只提供经过验证的外部身份事实，不开业务权限、不发平台令牌。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 正式 SQL 基线与 OpenAPI 评审稿保持只读，不新增别名。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺责任域签认与真实联验时候选受众无可用路由证据。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 分档登记与正式路由表分离，登记不等于已启用或已部署。
// 候选恢复启用须按门禁、责任域签认与真实联验另行评审。
// 失败一律失败关闭，不返回部分身份事实或成功空回执。
// 诊断字段清单只取登记关联值，不承载凭据或秘密引用。
// 每类拒绝都由登记码表达，传输层不从文案猜测失败类别。
// 本期收敛只改变启用范围，不改变上述目标设计边界。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 分受众登记表是唯一代码侧登记源，不由请求形状扩档。
// 每次返回副本，避免调用方改写登记源或默认关闭状态。
// 未知受众与未登记动作同样按权限不足失败关闭。
// 候选受众启用尝试被忽略，返回的已注册入口恒为空。
// 静态断言核对既有台账、评审稿与路由表的只读一致性。
// 诊断字段清单与凭据字段清单分开登记，不互相顶替。
// 密钥轮换须经可验证重新绑定，不以旧凭据继续放行。
// 外部身份事实与业务权限发放是两类结论，不互相推导。
// 选码只取登记表，传输层不从错误文案猜测失败类别。
// 正式方案、分册与评审稿正文保持只读，不新增别名。
// 门禁首份交付物仍由责任域签认方给出，不代签、不提级。

// contract_profile、门禁状态与候选动作的登记值集中声明。
const (
	WorkloadProfileWorkerTask    = "P0-BG/WORKER_TASK"
	WorkloadProfileWorkflowTask  = "P0-BG/WORKFLOW_TASK"
	WorkloadProfileInputRead     = "W1/INPUT_READ"
	WorkloadProfileDebug         = "W2/DEBUG"
	WorkloadProfileRelease       = "W2/RELEASE"
	WorkloadProfileDirectory     = "DIRECTORY"
	WorkloadProfileOutcome       = "OUTCOME"
	JointReviewRequired          = "JOINT_REVIEW_REQUIRED"
	WorkloadCandidateAction      = "worker.execution-read.issue"
	WorkloadClaimAction          = "worker.claim-admission.issue"
	WorkloadInputReadMigration   = "dashu-task:INPUT_READ"
	WorkloadDiagnosticFieldCount = 8
)

// WorkloadAudienceAction 是分受众登记的只读装配点，不含处理器或路由。
type WorkloadAudienceAction struct {
	Profile, Audience, Action string
	Gate                      CandidateID
	Status                    string
	Enabled                   bool
}

var (
	workloadAudienceActions = [...]WorkloadAudienceAction{
		{WorkloadProfileWorkerTask, string(WorkerTaskRecovery), WorkloadCandidateAction,
			CandidateP0BGTargetV1, JointReviewRequired, false},
		{WorkloadProfileWorkflowTask, string(WorkerRuntimeRead), WorkloadClaimAction,
			CandidateWorkerClaim, JointReviewRequired, false},
		{WorkloadProfileInputRead, WorkflowInputAudience, WorkloadInputReadMigration,
			CandidateW1Audience, JointReviewRequired, false},
		{WorkloadProfileDebug, WorkflowDebugObjectAudience, workflowDebugObjectAction,
			CandidateP0BGTargetV1, JointReviewRequired, false},
		{WorkloadProfileRelease, WorkflowDebugAudience, "RELEASE_VERSION_READ",
			CandidateReleaseOrder, JointReviewRequired, false},
		{WorkloadProfileDirectory, ResourceCatalogAudience, "DIRECTORY_READ",
			CandidateDirectoryGroup, JointReviewRequired, false},
		{WorkloadProfileOutcome, UsageReportAudience, "OUTCOME_READ",
			CandidateW1Audience, JointReviewRequired, false},
	}
	// 结构化诊断只允许登记关联字段，诊断职责不由凭据字段承担。
	workloadDiagnosticFields = [...]string{
		"request_id", "trace_id", "span_id", "login_transaction_id",
		"session_id", "delegation_ref", "attempt_id", "revocation_id",
	}
	// 凭据与秘密字段名禁止出现在普通日志、追踪属性或审计全文。
	workloadCredentialFields = [...]string{
		"access_token", "service_token", "refresh_token", "exchange_code", "code_verifier",
		"dpop", "proof", "proof_jwt", "callback_query", "app_secret", "upstream_url",
		"secret_ref", "delegation", "idempotency_key", "origin_ref",
	}
)

// RegisteredWorkloadAudiences 返回分受众登记副本，供测试与目录核对。
func RegisteredWorkloadAudiences() []WorkloadAudienceAction {
	out := make([]WorkloadAudienceAction, len(workloadAudienceActions))
	copy(out, workloadAudienceActions[:])
	return out
}

// RegisteredWorkloadDiagnosticFields 返回诊断关联字段登记副本。
func RegisteredWorkloadDiagnosticFields() []string {
	out := make([]string, len(workloadDiagnosticFields))
	copy(out, workloadDiagnosticFields[:])
	return out
}

// WorkloadCredentialAction 是凭据使用请求的分档申报。
type WorkloadCredentialAction struct {
	Profile, Audience, Action string
	OldAudienceFallback       bool
	LenientDecode             bool
}

// ValidateWorkloadAudienceAction 断言受众与动作恰为登记的同一档。
func ValidateWorkloadAudienceAction(in WorkloadCredentialAction) int {
	// 跨档回落与宽松解码在进入权威之前一律拒绝。
	if in.OldAudienceFallback || in.LenientDecode {
		return specconst.CodeForbidden
	}
	for _, registered := range workloadAudienceActions {
		if registered.Profile == in.Profile && registered.Audience == in.Audience &&
			registered.Action == in.Action {
			return specconst.CodeSuccess
		}
		// 受众相同但动作属于另一档时按跨受众互用拒绝。
		if registered.Audience == in.Audience && registered.Action != in.Action {
			return specconst.CodeForbidden
		}
	}
	return specconst.CodeForbidden
}

// ValidateWorkloadCandidateJoin 断言候选受众未联签时不注册、不提级。
func ValidateWorkloadCandidateJoin(ops []WorkloadAudienceAction) int {
	if len(ops) != len(workloadAudienceActions) || len(CandidateRoutes()) != 0 {
		return specconst.CodeStateConflict
	}
	for index, op := range ops {
		want := workloadAudienceActions[index]
		if op != want || op.Status != JointReviewRequired || op.Enabled {
			return specconst.CodeStateConflict
		}
		if CandidateEnabled(op.Gate, true) {
			return specconst.CodeStateConflict
		}
	}
	return specconst.CodeSuccess
}

// WorkloadDiagnosticLog 登记结构化诊断字段与出口边界。
type WorkloadDiagnosticLog struct {
	OrdinaryLogFields, TraceAttributes, AuditFullText []string
	CredentialsToReact, CredentialsToPrompt           bool
	CredentialsToFlowVariable                         bool
}

// ValidateWorkloadDiagnosticLog 断言凭据与秘密引用不进日志或追踪属性。
func ValidateWorkloadDiagnosticLog(log WorkloadDiagnosticLog) int {
	if log.CredentialsToReact || log.CredentialsToPrompt || log.CredentialsToFlowVariable {
		return specconst.CodeStateConflict
	}
	for _, fields := range [][]string{log.OrdinaryLogFields, log.TraceAttributes, log.AuditFullText} {
		if workloadCleanFields(fields) != specconst.CodeSuccess {
			return specconst.CodeInvalidStructure
		}
	}
	return specconst.CodeSuccess
}

// workloadCleanFields 精确拒绝凭据字段，并只认登记的诊断关联字段。
func workloadCleanFields(fields []string) int {
	for _, field := range fields {
		for _, credential := range workloadCredentialFields {
			if field == credential {
				return specconst.CodeInvalidStructure
			}
		}
		found := false
		for _, diagnostic := range workloadDiagnosticFields {
			if field == diagnostic {
				found = true
				break
			}
		}
		if !found {
			return specconst.CodeInvalidStructure
		}
	}
	return specconst.CodeSuccess
}

// ValidateVendorSecretInbound 拒绝厂商密钥、上游地址与已解码令牌原文入站。
func ValidateVendorSecretInbound(fields []string) int {
	for _, field := range fields {
		// 原文不记录，适配器只提供经过验证的外部身份事实。
		if strings.Contains(field, "app_secret") || strings.Contains(field, "upstream_url") ||
			strings.Contains(field, "access_token") {
			return specconst.CodeForbidden
		}
	}
	return specconst.CodeSuccess
}
