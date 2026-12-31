package identity

import (
	"reflect"
	"strings"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDRE-04 承接撤权事件信封、发件箱投递与消费方去重的机制层不变量。
// 权威基准为 API 分册 §2.9 与身份认证服务技术方案 §6。
// 事件类型固定为 identity.revocation-committed.v1。
// schema_version 固定为 1，不按消费方能力协商版本。
// 信封字段固定十项，附加密密字段或审计全文都不合规。
// event_id、source、tenant_id、environment、aggregate_id、correlation_id 精确登记。
// occurred_at 由服务端给出，不接受消费方自报时间推进版本。
// payload 只含最小必要业务字段，不含令牌、验证码或证明原文。
// 事件随业务事务写入发件箱并至少一次投递。
// 发件箱投递与消费方去重是两类职责，不互相顶替。
// 消费方按 source + event_id 去重，不按消息正文或抵达顺序猜重。
// 同一 event_id 重复投递不重复撤销、不重复写审计结论。
// 事件不替代新调用在线验权，不承诺全局顺序。
// 未采样追踪时仍可凭 X-Request-ID 在诊断索引定位权威结论。
// 追踪元数据放消息元数据或另开 Trace 的 Span Link。
// 追踪元数据不参与授权、幂等或去重判定。
// 权威不可用失败关闭，不把未投递推定为已撤销。
// 领域层不持有数据库句柄、不监听端口、不缓存正向许可。
// 层间错误只取已登记码与安全描述，原因链不进响应正文。
// 静态接线与领域用例是开发线证据，不写成联签、真实联验或放行。
// 不改正式协议的方法、路径、operationId、字段与状态语义。
// 候选事件入口仍默认关闭、不注册路由、不提级 GATE_PENDING。
// 具名常量避免业务数字散落在判定分支，状态等式由 specconst 给出。
// 缺外部消息通道时真实至少一次投递与消费方去重未实测。
// 权威事实读回与领域判定分离，便于按开发线门禁逐项复验。
// 失败一律失败关闭，不返回部分事件结论或成功空回执。
// 开发线证据按模拟／隔离组件级标注，不写成放行结论。
// 本期收敛只改变启用范围，不改变上述目标设计边界。
// 每类拒绝都由登记码表达，传输层不从文案猜测失败类别。

// 事件类型、版本与信封字段的登记值集中声明。
const (
	RevocationEventType          = "identity.revocation-committed.v1"
	RevocationEventSchemaVersion = 1
	RevocationEventFieldCount    = 10
)

var (
	revocationEventFields = [...]string{
		"event_id", "type", "schema_version", "source", "tenant_id",
		"environment", "aggregate_id", "occurred_at", "correlation_id", "payload",
	}
	// 事件与消息元数据禁止承载的凭据和秘密字段名。
	revocationEventSecretFields = [...]string{
		"access_token", "refresh_token", "exchange_code", "code_verifier",
		"proof_jwt", "app_secret", "secret_ref", "callback_query",
	}
)

// RevocationEventEnvelope 是最小必要信封，Payload 只登记字段名。
type RevocationEventEnvelope struct {
	EventID       string   `json:"event_id"`
	Type          string   `json:"type"`
	SchemaVersion int      `json:"schema_version"`
	Source        string   `json:"source"`
	TenantID      string   `json:"tenant_id"`
	Environment   string   `json:"environment"`
	AggregateID   string   `json:"aggregate_id"`
	OccurredAt    string   `json:"occurred_at"`
	CorrelationID string   `json:"correlation_id"`
	Payload       []string `json:"payload"`
}

// RevocationEventFields 返回固定十字段登记副本。
func RevocationEventFields() []string {
	out := make([]string, len(revocationEventFields))
	copy(out, revocationEventFields[:])
	return out
}

// ValidateRevocationEventEnvelope 核对信封字段、版本与最小必要 payload。
func ValidateRevocationEventEnvelope(e RevocationEventEnvelope, fields []string) int {
	if len(fields) != RevocationEventFieldCount ||
		reflect.TypeOf(RevocationEventEnvelope{}).NumField() != RevocationEventFieldCount {
		return specconst.CodeInvalidStructure
	}
	typ := reflect.TypeOf(RevocationEventEnvelope{})
	for index, name := range revocationEventFields {
		if fields[index] != name || typ.Field(index).Tag.Get("json") != name {
			return specconst.CodeInvalidStructure
		}
	}
	if e.Type != RevocationEventType || e.SchemaVersion != RevocationEventSchemaVersion {
		return specconst.CodeInvalidStructure
	}
	if !runtimeIDs(e.EventID, e.Source, e.TenantID, e.Environment, e.AggregateID, e.CorrelationID) ||
		e.OccurredAt == "" {
		return specconst.CodeInvalidParameter
	}
	// 最小必要 payload 逐项拒绝凭据与秘密，不把审计全文当作业务字段。
	for _, field := range e.Payload {
		for _, secret := range revocationEventSecretFields {
			if strings.Contains(field, secret) {
				return specconst.CodeInvalidStructure
			}
		}
	}
	return specconst.CodeSuccess
}

// RevocationDelivery 登记至少一次投递、去重与诊断定位的状态与副作用。
type RevocationDelivery struct {
	Source, EventID, DedupKey           string
	AtLeastOnce, RepeatedDelivery       bool
	DuplicateRevocation, DuplicateAudit bool
	EventSubstitutesOnlineCheck         bool
	ClaimsGlobalOrder                   bool
	TraceSampled, RequestIDIndexed      bool
	TraceMetadataInMessage, SpanLink    bool
	AuthorityAvailable                  bool
}

// ValidateRevocationDelivery 断言 source + event_id 去重且不重复撤销或审计。
func ValidateRevocationDelivery(d RevocationDelivery) int {
	if !d.AuthorityAvailable {
		return specconst.CodeAuthorizationDown
	}
	// 去重键只由来源与事件编号组成，不按抵达顺序或正文猜重。
	if d.Source == "" || d.EventID == "" || d.DedupKey != d.Source+"+"+d.EventID ||
		!d.AtLeastOnce {
		return specconst.CodeStateConflict
	}
	if d.DuplicateRevocation || d.DuplicateAudit || d.EventSubstitutesOnlineCheck ||
		d.ClaimsGlobalOrder {
		return specconst.CodeStateConflict
	}
	// 未采样时仍须凭请求号定位权威结论，追踪只作元数据或 Span Link。
	if !d.RequestIDIndexed || (!d.TraceSampled && !d.TraceMetadataInMessage && !d.SpanLink) {
		return specconst.CodeInvalidStructure
	}
	return specconst.CodeSuccess
}
