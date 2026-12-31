package identity

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCD-01 承接运行委托签发的机制层不变量。
// 权威基准为 API 分册 §3.2 与 openapi.worker-credentials-pilot.yaml 评审稿。
// issueRuntimeDelegation 以 mTLS 服务身份与 Idempotency-Key 受理。
// 正文严格三字段，只给执行主体、任务上下文与目标三类申报。
// 员工标识、受众、授权引用、运行配置引用与资源版本引用均由服务端读回。
// authorization_ref 由各自权威域发出并由身份域读回，不等于网关令牌。
// runtime_config_ref 与 resource_version_ref 是权威事实，不接受正文自报。
// 自报 employee_id 属于报文结构不合规，按登记码 400001 拒绝。
// 自报 audience 属于扩大受众范围，按登记码 403001 拒绝。
// 目标受众由服务端按登记边界解析，回执等值校验不构成对自报值的采信。
// policy_revision 取自当前在线授权决定，不从委托回执或请求参数抄写。
// 模型恰一确切版本要求 id、version_id 与 digest 全等，不能只比模型名。
// 多个模型版本、版本区间、通配符或模糊版本一律按扩大版本范围拒绝。
// MCP 目标只允许空数组，nil 与含模型元素的数组都不算合规范围。
// 委托截止不得晚于任务截止，也不得把签名 TTL 当作在线判定结论。
// 精确授权先核对持有者、任务领取栅栏、有效运行配置与目标子集。
// 目标资源只能是授权证明中的明确子集，省略不扩大权限。
// 同键有效重放返回原 delegation_ref 与原 expires_at，不改写或续期。
// 同键异参按 409002 拒绝，不覆盖首次提交的授权证据。
// 确知委托已过期且调用方仍有权时按 409001 拒绝，不恢复终态。
// 过期重放不得延长原截止、不得签发新引用、不得复活已撤销委托。
// 未确定首笔结果时保留原键查证，不换键重做、不伪造成功。
// 权威不可用按 503002 失败关闭，不返回部分投影或成功空回执。
// 回执精确九字段，附加密钥、令牌或证明原文都属结构违规。
// 委托响应不含令牌，凭据兑换与目标验真是另外的独立入口。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 原键查证只经窄端口读回已持久事实，不直接更新账本。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 领域判定与传输层响应共用同一登记码表，不新增编号。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 不改两份 SQL 基线与十份 OpenAPI 评审稿，也不新增兼容别名。
// 候选受众迁移与 P0_BG_TARGET_V1 仍默认关闭、不注册路由。
// 门禁台账状态与候选开关不因本文件的实现发生提级。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部 DSN 时真实联库同键重放与并发签发不实测，归入阻塞项。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。

// 委托签发操作、主体、上下文与回执字段数量集中登记。
const (
	RuntimeDelegationIssueOperation  = "issueRuntimeDelegation"
	RuntimeDelegationSubject         = "WORKER"
	RuntimeDelegationContextKind     = "TASK"
	RuntimeDelegationIssueFieldCount = 3
	RuntimeDelegationReceiptCount    = 9
	RuntimeDelegationExactModelCount = 1
	runtimeDelegationEmployeeField   = "employee_id"
	runtimeDelegationAudienceField   = "audience"
	runtimeDelegationModelTarget     = runtimeModel
	runtimeDelegationMCPTarget       = runtimeMCP
)

var (
	// 评审稿 IssueRequest 的 additionalProperties 为 false，字段集合固定。
	runtimeDelegationIssueFields = [...]string{"execution_subject", "context", "target"}
	// DelegationReceipt 的精确九字段，顺序与评审稿 required 一致。
	runtimeDelegationReceiptFields = [...]string{
		"delegation_ref", "execution_subject", "audience", "environment_ref",
		"context", "target", "model_refs", "expires_at", "policy_revision",
	}
	// 四类服务端解析值不得以正文自报方式进入签发请求。
	runtimeDelegationResolvedFields = [...]string{
		"authorization_ref", "runtime_config_ref", "resource_version_ref", "policy_revision",
	}
)

// RuntimeDelegationIssueFields 返回严格三字段登记副本，供测试与目录核对。
func RuntimeDelegationIssueFields() []string {
	out := make([]string, len(runtimeDelegationIssueFields))
	copy(out, runtimeDelegationIssueFields[:])
	return out
}

// RuntimeDelegationReceiptFields 返回精确九字段登记副本。
func RuntimeDelegationReceiptFields() []string {
	out := make([]string, len(runtimeDelegationReceiptFields))
	copy(out, runtimeDelegationReceiptFields[:])
	return out
}

// ValidateRuntimeDelegationIssueFields 拒绝自报员工、自报受众与服务端解析字段。
// 自报受众按权限范围扩大判为身份拒绝，其余结构违规判为参数不合法。
func ValidateRuntimeDelegationIssueFields(fields []string) int {
	// 自报受众先于结构判定，额外字段不能把它掩护成参数不合法。
	for _, field := range fields {
		if field == runtimeDelegationAudienceField {
			return specconst.CodeForbidden
		}
	}
	if len(fields) != RuntimeDelegationIssueFieldCount {
		return specconst.CodeInvalidStructure
	}
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		// 授权、配置、版本与策略引用须由权威读回，不能由正文补造。
		if slices.Contains(runtimeDelegationResolvedFields[:], field) {
			return specconst.CodeInvalidStructure
		}
		// 员工标识与未知字段都不在三字段登记表内，重复字段同样拒绝。
		if field == runtimeDelegationEmployeeField {
			return specconst.CodeInvalidStructure
		}
		if !slices.Contains(runtimeDelegationIssueFields[:], field) || seen[field] {
			return specconst.CodeInvalidStructure
		}
		seen[field] = true
	}
	return specconst.CodeSuccess
}

// RuntimeDelegationBinding 是服务端读回的精确授权事实，不是请求正文投影。
type RuntimeDelegationBinding struct {
	ServiceIdentityVerified                                bool
	IdempotencyKey                                         string
	AuthorizationRef, RuntimeConfigRef, ResourceVersionRef string
	ServerAudience, PolicyRevision                         string
	ExecutionSubject, ContextKind                          string
	TaskClaim                                              WorkerClaim
	Target                                                 WorkerTarget
	TaskExpiresAt                                          time.Time
}

// ValidateRuntimeDelegationBinding 核对 mTLS、幂等键、六类绑定与任务截止。
// 任一权威事实缺失都失败关闭，不按请求参数补造绑定。
func ValidateRuntimeDelegationBinding(b RuntimeDelegationBinding, now time.Time) int {
	// 证书链验证发生在传输层，本判定只读已核验服务身份结论。
	if !b.ServiceIdentityVerified {
		return specconst.CodeUnauthenticated
	}
	// 幂等键缺失与格式不合法分属两类参数错误，不合并判定。
	if b.IdempotencyKey == "" {
		return specconst.CodeMissingParameter
	}
	if !workerCommandKey.MatchString(b.IdempotencyKey) {
		return specconst.CodeInvalidParameter
	}
	if b.ExecutionSubject != RuntimeDelegationSubject || b.ContextKind != RuntimeDelegationContextKind {
		return specconst.CodeForbidden
	}
	// 授权引用、运行配置引用、资源版本引用、受众与策略版本须由权威给出。
	if !runtimeIDs(b.AuthorizationRef, b.RuntimeConfigRef, b.ResourceVersionRef,
		b.ServerAudience, b.PolicyRevision) {
		return specconst.CodeInvalidParameter
	}
	if !b.TaskClaim.valid() || !b.Target.valid() {
		return specconst.CodeInvalidParameter
	}
	// 有效运行配置引用必须与目标配置完全一致，不允许另行扩档。
	if b.Target.Config.ID != b.RuntimeConfigRef {
		return specconst.CodeForbidden
	}
	// 任务截止已过时不签发委托，也不以当前 TTL 折算新截止。
	if !b.TaskExpiresAt.After(now) {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// RuntimeDelegationReceiptCheck 登记签发回执应与权威决定逐项相等的字段。
type RuntimeDelegationReceiptCheck struct {
	Fields                                                           []string
	Receipt                                                          WorkerDelegationReceipt
	ExpectedModel                                                    WorkerRef
	ExpectedAudience, ExpectedPolicy, ExpectedEnvironment, Bootstrap string
	ExpectedContext                                                  WorkerContext
	ExpectedTarget                                                   WorkerTarget
	TaskDeadline, Now                                                time.Time
}

// validateRuntimeDelegationReceiptFields 核对精确九字段与结构体标签。
func validateRuntimeDelegationReceiptFields(fields []string) int {
	if len(fields) != RuntimeDelegationReceiptCount ||
		reflect.TypeOf(WorkerDelegationReceipt{}).NumField() != RuntimeDelegationReceiptCount {
		return specconst.CodeInvalidStructure
	}
	typ := reflect.TypeOf(WorkerDelegationReceipt{})
	for index, name := range runtimeDelegationReceiptFields {
		// 宽松包含匹配会把附加令牌字段误判为合规响应，故逐项比对。
		if fields[index] != name || typ.Field(index).Tag.Get("json") != name {
			return specconst.CodeInvalidStructure
		}
	}
	return specconst.CodeSuccess
}

// validateRuntimeDelegationModelScope 断言恰一确切模型版本或 MCP 空数组。
func validateRuntimeDelegationModelScope(c RuntimeDelegationReceiptCheck) int {
	models := c.Receipt.Models
	if c.ExpectedTarget.Kind == runtimeDelegationMCPTarget {
		// MCP 目标必须显式给空数组，nil 与含模型元素都不算精确范围。
		if models == nil || len(models) != 0 {
			return specconst.CodeForbidden
		}
		return specconst.CodeSuccess
	}
	if c.ExpectedTarget.Kind != runtimeDelegationModelTarget || !c.ExpectedModel.valid() {
		return specconst.CodeInvalidStructure
	}
	if len(models) != RuntimeDelegationExactModelCount {
		// 多版本、版本区间与空数组都是扩大版本范围的申报形式。
		return specconst.CodeForbidden
	}
	if models[0] != c.ExpectedModel {
		// 确切版本要求 id、version_id 与 digest 全等，不按模型名放宽。
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// ValidateRuntimeDelegationReceipt 核对服务端解析受众、策略版本与截止上界。
func ValidateRuntimeDelegationReceipt(c RuntimeDelegationReceiptCheck) int {
	if validateRuntimeDelegationReceiptFields(c.Fields) != specconst.CodeSuccess {
		return specconst.CodeInvalidStructure
	}
	v := c.Receipt
	// 受众等值只防止回执漂移，不作为采信自报受众的依据。
	if v.Audience != c.ExpectedAudience || v.Policy != c.ExpectedPolicy {
		return specconst.CodeForbidden
	}
	if code := validateRuntimeDelegationModelScope(c); code != specconst.CodeSuccess {
		return code
	}
	if v.Subject != RuntimeDelegationSubject || v.Environment != c.ExpectedEnvironment ||
		v.Context != c.ExpectedContext || !sameWorkerTarget(v.Target, c.ExpectedTarget) ||
		!runtimeIDs(v.Ref, v.Audience, v.Policy) || v.Ref == c.Bootstrap {
		return specconst.CodeInvalidStructure
	}
	// 委托截止必须在未来且不晚于任务截止，不以签名 TTL 代替在线判定。
	if !v.Expires.After(c.Now) || v.Expires.After(c.TaskDeadline) {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// RuntimeDelegationReplay 是原键查证读回的持久化事实与候选结论。
type RuntimeDelegationReplay struct {
	Key, StoredKey                                    string
	OriginalRef, ReturnedRef                          string
	OriginalExpires, ReturnedExpires                  time.Time
	InputDigestEqual, CallerStillAuthorized           bool
	FirstResultUnknown, KeyChanged, FabricatedSuccess bool
	TerminalRecovered, DeadlineExtended               bool
}

// runtimeDelegationReplayStable 断言重放只回原引用与原截止。
func runtimeDelegationReplayStable(r RuntimeDelegationReplay) bool {
	return r.ReturnedRef != "" && r.ReturnedRef == r.OriginalRef &&
		r.ReturnedExpires.Equal(r.OriginalExpires)
}

// ValidateRuntimeDelegationReplay 判定同键重放，确知过期重放返回 409001。
// 不延长原截止、不恢复终态委托、不换键重做或伪造成功。
func ValidateRuntimeDelegationReplay(r RuntimeDelegationReplay, now time.Time) int {
	// 首笔结果未知时只按原键查证，换键或伪造成功都失败关闭。
	if r.FirstResultUnknown && (r.KeyChanged || r.FabricatedSuccess) {
		return specconst.CodeAuthorizationDown
	}
	if r.Key == "" || r.StoredKey != r.Key || r.KeyChanged {
		return specconst.CodeIdempotencyConflict
	}
	if !r.InputDigestEqual {
		return specconst.CodeIdempotencyConflict
	}
	// 确知过期且调用方仍有权：终态不恢复、原截止不延长。
	if !r.OriginalExpires.After(now) && r.CallerStillAuthorized {
		return specconst.CodeStateConflict
	}
	if r.TerminalRecovered || r.DeadlineExtended || !runtimeDelegationReplayStable(r) {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// RuntimeDelegationIssueStore 是原键查证的窄端口，只返回已持久化的原事实。
type RuntimeDelegationIssueStore interface {
	ReadRuntimeDelegationIssue(context.Context, string) (RuntimeDelegationReplay, error)
}

// RuntimeDelegationIssueAdmission 协调原键读回与重放判定，缺权威即失败关闭。
type RuntimeDelegationIssueAdmission struct {
	Store RuntimeDelegationIssueStore
}

// Replay 按原键读取持久事实；失败时返回零值事实，不据此继续放行。
func (a *RuntimeDelegationIssueAdmission) Replay(
	ctx context.Context, key string, now time.Time,
) (RuntimeDelegationReplay, int) {
	var empty RuntimeDelegationReplay
	if a == nil || a.Store == nil || !workerCommandKey.MatchString(key) {
		return empty, specconst.CodeAuthorizationDown
	}
	replay, err := a.Store.ReadRuntimeDelegationIssue(ctx, key)
	if err != nil {
		return empty, runtimeDelegationIssueFailureCode(err)
	}
	// 查证键只由入口给出，不采信仓储回执中的键字段。
	replay.Key = key
	if code := ValidateRuntimeDelegationReplay(replay, now); code != specconst.CodeSuccess {
		return empty, code
	}
	return replay, specconst.CodeSuccess
}

// runtimeDelegationIssueFailureCode 把哨兵与带码错误统一映射为登记码。
func runtimeDelegationIssueFailureCode(err error) int {
	// 同键异参由权威哨兵表达，裸错误收敛为身份依赖不可用。
	if errors.Is(err, ErrRequestMismatch) {
		return specconst.CodeIdempotencyConflict
	}
	code, _, ok := specconst.CodeOf(err)
	if !ok || code == specconst.CodeSuccess {
		return specconst.CodeAuthorizationDown
	}
	return code
}
