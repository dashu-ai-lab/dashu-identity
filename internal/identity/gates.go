package identity

// 本文件登记未冻结候选与门禁的代码侧清单，与 docs/gate-pending.md 一一对应。
// 清单只描述登记状态，不代表责任域签认、契约冻结、真实联验或生产放行。
// 代码交付、静态校验与隔离测试都不得把任一候选提级为已启用。
// 技术方案文档定目标行为，清单定状态；代码只作适配，不反推规范。

// GatePendingStatus 是门禁台账的固定状态值。
const GatePendingStatus = "GATE_PENDING"

// CandidateID 是未冻结候选的稳定标识，用于台账与断言对齐。
type CandidateID string

// 候选标识集中声明，避免在多处以字符串字面量散落。
// 每个标识都能在 docs/gate-pending.md 找到同名条目与责任域。
// 标识按「企业 Web／目录」「工作负载受众」「门禁与放行」三组归类。
// 新增标识必须同时在台账、代码清单与断言三处落地，缺一不可。
const (
	// 企业 Web 与目录候选：浏览器会话、页面上下文、租户类型与目录归并。
	CandidateWebAdmin1A       CandidateID = "WEB_ADMIN_1A"
	CandidateWebContext409003 CandidateID = "WEB_CONTEXT_409003"
	CandidateTenantKind       CandidateID = "TENANT_KIND"
	CandidateMultiDirectory   CandidateID = "MULTI_DIRECTORY_MERGE"
	CandidateDirectoryGroup   CandidateID = "DIRECTORY_CANDIDATES"
	// 工作负载受众与目标评审档候选。
	CandidateP0BGTargetV1 CandidateID = "P0_BG_TARGET_V1"
	CandidateWorkerClaim  CandidateID = "WORKER_CLAIM_ADMISSIONS"
	CandidateW1Audience   CandidateID = "W1_AUDIENCE_MIGRATION"
	// 数据库、协议、保留期、撤权边界与审计承载门禁候选。
	CandidateIDGGates CandidateID = "ID_G_GATES"
	CandidateERR01    CandidateID = "ERR_01"
	CandidateIDEM02   CandidateID = "IDEM_02"
	CandidateREV03    CandidateID = "REV_03"
	CandidateSSE04    CandidateID = "SSE_04"
	CandidateAUD05    CandidateID = "AUD_05"
	// 待决问题、放行顺序与正式撤权装配候选。
	CandidateIDQQuestions      CandidateID = "ID_Q_QUESTIONS"
	CandidateReleaseOrder      CandidateID = "RELEASE_ORDER"
	CandidateProductionRevoker CandidateID = "PRODUCTION_REVOKER"
)

// Candidate 是一条候选登记：状态固定且默认关闭。
// 结构体不含可写开关，避免调用方在运行时改变候选状态。
type Candidate struct {
	ID      CandidateID
	Status  string
	Enabled bool
}

// candidates 是唯一代码侧登记源，新增候选须同步 docs/gate-pending.md。
// 所有条目的 Enabled 取零值 false，即候选一律默认关闭。
// 表内不保存路由或装配函数，避免登记行为被误当作候选启用。
// 状态列统一取固定常量，任何单独改写都会被子测试判定为越权提级。
var candidates = [...]Candidate{
	{ID: CandidateWebAdmin1A, Status: GatePendingStatus},
	{ID: CandidateWebContext409003, Status: GatePendingStatus},
	{ID: CandidateTenantKind, Status: GatePendingStatus},
	{ID: CandidateMultiDirectory, Status: GatePendingStatus},
	{ID: CandidateDirectoryGroup, Status: GatePendingStatus},
	{ID: CandidateP0BGTargetV1, Status: GatePendingStatus},
	{ID: CandidateWorkerClaim, Status: GatePendingStatus},
	{ID: CandidateW1Audience, Status: GatePendingStatus},
	{ID: CandidateIDGGates, Status: GatePendingStatus},
	{ID: CandidateERR01, Status: GatePendingStatus},
	{ID: CandidateIDEM02, Status: GatePendingStatus},
	{ID: CandidateREV03, Status: GatePendingStatus},
	{ID: CandidateSSE04, Status: GatePendingStatus},
	{ID: CandidateAUD05, Status: GatePendingStatus},
	{ID: CandidateIDQQuestions, Status: GatePendingStatus},
	{ID: CandidateReleaseOrder, Status: GatePendingStatus},
	{ID: CandidateProductionRevoker, Status: GatePendingStatus},
}

// Candidates 返回登记副本，调用方不能修改默认关闭状态。
// 副本用于测试与台账核对，不作为启用候选的依据。
func Candidates() []Candidate {
	// 逐条复制而非返回数组引用，避免外部写入登记表。
	out := make([]Candidate, len(candidates))
	copy(out, candidates[:])
	return out
}

// CandidateEnabled 返回登记表中的默认关闭状态；显式启用请求不改变该状态。
// 第二个参数保留给配置读取方，避免把配置写成契约已冻结的事实。
func CandidateEnabled(id CandidateID, _ bool) bool {
	// 按标识线性查表，登记规模固定且很小，无需额外索引。
	for _, c := range candidates {
		if c.ID == id {
			return c.Enabled
		}
	}
	// 未登记的候选一律视作关闭，不因未知标识放通。
	return false
}

// CandidateRoutes 返回已注册的候选入口；候选默认关闭时恒为空。
// 该函数供架构红线测试断言「无候选路由注册」使用。
func CandidateRoutes() []string {
	// 仅启用项才登记为入口，未冻结候选不会进入结果。
	routes := make([]string, 0)
	for _, c := range candidates {
		if c.Enabled {
			routes = append(routes, string(c.ID))
		}
	}
	return routes
}
