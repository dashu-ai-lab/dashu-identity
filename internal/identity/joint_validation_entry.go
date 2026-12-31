package identity

import (
	"strings"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDHA-07 与 04 §3.1 只交付可重复联调入口的机制层不变量。
// 权威基准是自动化联调测试规范的强制项与四级验收证据口径。
// 统一入口依次执行环境准备、数据注册、标识回读、前置补齐、
// 业务调用、状态回读与断言、同条件复测、资源回收与收尾。
// 隔离环境必须带专用范围标识，不得改动无关常驻环境或指向正式环境。
// 测试数据只能用对象所属服务的正式管理接口或已声明初始化入口创建。
// 禁止跨域直写业务表，禁止以固定成功响应代替真实回执。
// 前置流程按依赖顺序调用并等待各自真实成功回执，不得跳过缺步骤。
// 注册、发布与提交遵守各自幂等契约，重跑先核对已有对象与版本状态。
// 结果未知的副作用请求不得自动重发，也不得无条件重复创建对象。
// 联调覆盖正常、无权、撤权、过期、重复与相关失败边界六类用例。
// 同一真实业务对象及关联标识贯穿准备、调用、回读、断言与复测。
// 证据按模拟、真实组件集成、隔离端到端、正式环境验收四级单独标注。
// 内存 fake、夹具与静态校验不得写成真实组件集成、隔离端到端或正式验收。
// 报告登记环境、候选版本、注册数据标识、步骤回执、预期与实际结果、
// 拒绝副作用断言及清理结果，缺条件时精确登记阻塞与所需条件。
// 密钥明文不得进入文档、代码、日志或测试报告，只登记来源变量名。
// 进程就绪不等于业务通过，静态门禁不等于联签、真实联验或放行。
// 本期企业侧能力按 D14 延期，入口不注册、不调用企业连接或目录核验接口。
// 候选开关保持默认关闭，入口不注册候选路由、不提级 GATE_PENDING。
// 领域层不持有数据库句柄、不监听端口、不发起跨服务调用。
// 层间判定只取已登记码与安全描述，原因链不进联调报告正文。
// 静态接线与领域用例是开发线证据，不写成正式验收等级结论。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 缺外部 DSN、运行环境与就绪确认时真实组件集成与隔离端到端未实测。
// 首份门禁交付物仍由责任域签认方给出，本文件不代签、不放行。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 环境准备按顺序核对隔离范围、依赖就绪、专用身份与信任关系。
// 已通过就绪检查的兼容依赖可复用，无关常驻环境不得被本轮改动。
// 数据登记用正式业务用例创建账号、事务、会话与必要的策略版本。
// 回读必须拿到对象所属服务返回的实际标识、状态与版本，不接受自造编号。
// 前置补齐覆盖注册、发布、授权、审批与受理等本轮适用步骤。
// 每一步骤只在上一步真实成功回执到位后才推进，不并发跳过依赖。
// 缺少实现或装配的必要能力先登记规范与验收用例缺口，不伪造步骤回执。
// 实际业务调用贯穿同一对象及关联标识，状态回读与断言不可拆分到别的对象。
// 拒绝后副作用断言覆盖不新增会话、不扩大权限、不重复扣减与不改写终态。
// 同条件复测须复用原范围与原幂等键，定位根因后按原条件重跑。
// 可重入要求重跑先核对已存在对象的版本、权限与状态，再决定是否创建。
// 结果未知的请求只能按原键查证，不得换键重做或自动重发副作用。
// 测试账号与额度只在批准的隔离范围有效，收尾按既定生命周期回收。
// 授权与审批由相应权威主体或测试专用角色按真实流程办理并保留审计。
// 缺外部授权、付费额度、外部服务接入或基础设施时精确登记阻塞。
// 阻塞登记写明所需条件、已完成步骤与后续可继续推进的不受阻塞工作。
// 四级标注中模拟级包含静态计划、机制层不变量与入口自检。
// 真实组件集成级要求真实协议与已声明依赖的组件回执。
// 隔离端到端级要求隔离环境内完整业务闭环与逐项断言。
// 正式环境验收级只由责任域签认方给出，入口不自动提级。
// 报告字段登记环境、候选版本、注册标识、步骤回执与预期实际对照。
// 报告还登记拒绝副作用断言、清理结果与精确阻塞，不写凭据明文。
// 请求头、日志、追踪属性与报告只出现来源变量名与脱敏诊断字段。
// 四级证据之间不互相替代，静态脚本通过不代替真实联验记录。
// 门禁首份交付物与五组送审签认单仍由责任域给出，开发线不代签。
// GATE_PENDING 台账不因入口脚本交付而提级、勾选或解除。
// 本期统一采用 localaccount 与默认个人租户，不改协议操作与字段。
// 候选 Web §1A、企业连接与目录核验接口不在本轮联调范围内。
// 正式业务用例只取已登记路由表，不注册处理器、不生成生产客户端。
// 静态接线断言核对脚本、机制层登记、路由台账与门禁台账的一致性。
// 表驱动反例覆盖顺序错乱、直写业务表、固定成功响应与等级误标。
// 表驱动反例还覆盖缺回读、缺幂等键、结果未知重发与阻塞未登记。
// 所有反例只证明开发线机制层判定，不证明真实组件已连通。
// 入口脚本的 --check 输出计划与阻塞，--run 才在条件齐备时走真实链路。
// 条件缺失时 --run 精确阻塞退出，不返回成功空报告或部分回执。
// 开发线证据按模拟与隔离组件级标注，不写成正式验收等级结论。

// 阶段、四级证据、六类边界与前置条件的登记值集中声明。
const (
	JointStagePrepare      = "prepare_environment"
	JointStageRegister     = "register_test_data"
	JointStageReadback     = "readback_identifiers"
	JointStagePrerequisite = "complete_prerequisites"
	JointStageInvoke       = "invoke_business"
	JointStageAssert       = "assert_state"
	JointStageRetest       = "retest"
	JointStageCleanup      = "cleanup"

	JointLevelSimulation = "simulation"
	JointLevelComponent  = "component_integration"
	JointLevelIsolated   = "isolated_e2e"
	JointLevelFormal     = "formal_acceptance"

	JointCaseNormal       = "normal"
	JointCaseUnauthorized = "unauthorized"
	JointCaseRevoked      = "revoked"
	JointCaseExpired      = "expired"
	JointCaseRepeated     = "repeated"
	JointCaseFailure      = "failure_boundary"

	JointConditionScope    = "IDENTITY_JOINT_SCOPE_ID"
	JointConditionBaseURL  = "IDENTITY_JOINT_BASE_URL"
	JointConditionReady    = "IDENTITY_JOINT_READY"
	JointConditionDSN      = "IDENTITY_JOINT_POSTGRES_DSN"
	JointConditionAdminRef = "IDENTITY_JOINT_ADMIN_CREDENTIAL_REF"
)

var (
	jointStages = [...]string{
		JointStagePrepare, JointStageRegister, JointStageReadback, JointStagePrerequisite,
		JointStageInvoke, JointStageAssert, JointStageRetest, JointStageCleanup,
	}
	jointEvidenceLevels = [...]string{
		JointLevelSimulation, JointLevelComponent, JointLevelIsolated, JointLevelFormal,
	}
	jointBoundaryCases = [...]string{
		JointCaseNormal, JointCaseUnauthorized, JointCaseRevoked,
		JointCaseExpired, JointCaseRepeated, JointCaseFailure,
	}
	jointConditions = [...]string{
		JointConditionScope, JointConditionBaseURL, JointConditionReady,
		JointConditionDSN, JointConditionAdminRef,
	}
	jointReportFields = [...]string{
		"environment", "candidate_version", "registered_ids", "step_receipts",
		"expected_actual", "side_effect_assertions", "cleanup_result", "blockers",
	}
	jointForbiddenPlaintext = [...]string{
		"password", "api_key", "private_key", "secret_value",
		"refresh_token", "code_verifier", "token_value",
	}
)

// JointStages 返回统一入口八阶段的登记副本。
func JointStages() []string {
	out := make([]string, len(jointStages))
	copy(out, jointStages[:])
	return out
}

// JointEvidenceLevels 返回四级证据标注的登记副本。
func JointEvidenceLevels() []string {
	out := make([]string, len(jointEvidenceLevels))
	copy(out, jointEvidenceLevels[:])
	return out
}

// JointBoundaryCases 返回六类边界用例的登记副本。
func JointBoundaryCases() []string {
	out := make([]string, len(jointBoundaryCases))
	copy(out, jointBoundaryCases[:])
	return out
}

// JointConditions 返回外部前置条件的变量名登记副本，不含变量值。
func JointConditions() []string {
	out := make([]string, len(jointConditions))
	copy(out, jointConditions[:])
	return out
}

// jointRegistered 判定登记值是否属于只读清单，不按文案猜测类别。
func jointRegistered(value string, registry []string) bool {
	for _, item := range registry {
		if item == value {
			return true
		}
	}
	return false
}

// JointEnvironment 登记隔离环境、范围标识与条件就绪状态。
type JointEnvironment struct {
	Isolated, SharedOrProduction, CandidateGateOpen, SecretValueInConfig bool
	ScopeID                                                              string
	ReadyConditions, RequiredConditions                                  int
}

// ValidateJointEnvironment 断言只用隔离环境且条件齐备，缺条件按参数不合法失败关闭。
func ValidateJointEnvironment(e JointEnvironment) int {
	// 常驻或正式环境、候选提级与配置内密钥明文一律拒绝。
	if e.SharedOrProduction || e.CandidateGateOpen || e.SecretValueInConfig {
		return specconst.CodeForbidden
	}
	// 缺隔离、专用范围或任一声明条件时不得启动真实联调。
	if !e.Isolated || e.ScopeID == "" || e.RequiredConditions <= 0 ||
		e.ReadyConditions < e.RequiredConditions {
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// JointStageResult 登记一步骤的接口来源、回读、真实回执与可重入性质。
type JointStageResult struct {
	Stage                                               string
	Order, ExpectedOrder                                int
	RegistrationStage, PrerequisiteStage                bool
	FormalManagementInterface, DirectTableWrite         bool
	ReadbackActualID, ReadbackState, RealSuccessReceipt bool
	FixedSuccessResponse, SkippedPrerequisite           bool
	IdempotencyKey                                      string
	UnconditionalRecreate, UnknownResultRetried         bool
	Blocked                                             bool
	Blocker                                             string
}

// ValidateJointStage 断言顺序、正式接口回读、真实回执与精确阻塞登记。
func ValidateJointStage(s JointStageResult) int {
	if !jointRegistered(s.Stage, jointStages[:]) || s.Order != s.ExpectedOrder {
		return specconst.CodeStateConflict
	}
	// 直写业务表、固定成功响应与跳过前置流程破坏可核验结论。
	if s.DirectTableWrite || s.FixedSuccessResponse || s.SkippedPrerequisite {
		return specconst.CodeInvalidStructure
	}
	// 无条件重复创建与结果未知自动重发破坏可重入口径。
	if s.UnconditionalRecreate || s.UnknownResultRetried {
		return specconst.CodeStateConflict
	}
	// 阻塞须精确登记，且不得同时宣称拿到真实回执或实际标识。
	if s.Blocked {
		if s.Blocker == "" || s.RealSuccessReceipt || s.ReadbackActualID {
			return specconst.CodeStateConflict
		}
		return specconst.CodeSuccess
	}
	// 注册步骤必须走正式管理接口并回读实际标识与状态。
	if s.RegistrationStage && (!s.FormalManagementInterface || !s.ReadbackActualID ||
		!s.ReadbackState || s.IdempotencyKey == "") {
		return specconst.CodeMissingParameter
	}
	// 前置补齐必须等待真实成功回执，不能用模拟响应顶替。
	if s.PrerequisiteStage && !s.RealSuccessReceipt {
		return specconst.CodeMissingParameter
	}
	return specconst.CodeSuccess
}

// JointEvidenceReport 登记四级证据标注、六类边界与报告必填字段。
type JointEvidenceReport struct {
	Level                                              string
	SimulatedOnly, RealComponents, IsolatedEndToEnd    bool
	FormalAcceptance, SecretPlaintext, GatePromoted    bool
	Blocked, BlockersRecorded                          bool
	CoveredCases                                       []string
	Environment, CandidateVersion, RegisteredIDs       bool
	StepReceipts, ExpectedActual, SideEffectAssertions bool
	CleanupRecorded                                    bool
}

// ValidateJointEvidenceReport 断言等级不误标、报告字段齐全且阻塞精确登记。
func ValidateJointEvidenceReport(r JointEvidenceReport) int {
	if r.GatePromoted || r.SecretPlaintext {
		return specconst.CodeForbidden
	}
	if !jointRegistered(r.Level, jointEvidenceLevels[:]) {
		return specconst.CodeInvalidParameter
	}
	// 六类边界与八项报告字段缺一即不作证据等级判定。
	for _, item := range jointBoundaryCases {
		if !jointRegistered(item, r.CoveredCases) {
			return specconst.CodeMissingParameter
		}
	}
	if !r.Environment || !r.CandidateVersion || !r.RegisteredIDs || !r.StepReceipts ||
		!r.ExpectedActual || !r.SideEffectAssertions || !r.CleanupRecorded {
		return specconst.CodeMissingParameter
	}
	// 模拟级或仅夹具不得冒充更高等级，登记也不等于提级。
	if (r.SimulatedOnly || r.Level == JointLevelSimulation) &&
		(r.RealComponents || r.IsolatedEndToEnd || r.FormalAcceptance) {
		return specconst.CodeStateConflict
	}
	if r.Blocked && !r.BlockersRecorded {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// JointCleanupResult 登记资源回收、证据保留与收尾副作用。
type JointCleanupResult struct {
	ResourcesRecycled, EvidenceRetained                      bool
	LeftoverResources, SecretPlaintext, UnknownResultRetried bool
}

// ValidateJointCleanup 断言按既定生命周期回收资源并保留必要证据。
func ValidateJointCleanup(c JointCleanupResult) int {
	if c.SecretPlaintext || c.UnknownResultRetried {
		return specconst.CodeForbidden
	}
	if !c.ResourcesRecycled || !c.EvidenceRetained || c.LeftoverResources {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// ValidateJointRedaction 断言报告字段名不含凭据明文字段，只保留来源变量名。
func ValidateJointRedaction(fields []string) int {
	for _, field := range fields {
		name := strings.ToLower(field)
		for _, banned := range jointForbiddenPlaintext {
			if strings.Contains(name, banned) {
				return specconst.CodeForbidden
			}
		}
	}
	return specconst.CodeSuccess
}
