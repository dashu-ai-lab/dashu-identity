package identity

import (
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.3 的领域用例只覆盖机制层不变量与事件投递反例，不联库、不注册候选路由。

func revocationEventFixture() (RevocationEventEnvelope, []string) {
	return RevocationEventEnvelope{EventID: "event-0001", Type: RevocationEventType,
		SchemaVersion: RevocationEventSchemaVersion, Source: "identity", TenantID: "tenant",
		Environment: "env", AggregateID: "revocation-0001", OccurredAt: "2026-12-30T00:00:00Z",
		CorrelationID: "request-0001",
		Payload:       []string{"revocation_id", "target_kind", "revoked_at"}}, RevocationEventFields()
}

// TestValidateRevocationEventEnvelope 覆盖信封字段、版本与秘密字段。
func TestValidateRevocationEventEnvelope(t *testing.T) {
	cases := []struct {
		name   string
		change func(*RevocationEventEnvelope, []string) []string
		want   int
	}{
		{"最小必要信封", nil, specconst.CodeSuccess},
		{"类型改写", func(e *RevocationEventEnvelope, f []string) []string {
			e.Type = "identity.revocation-committed.v2"
			return f
		}, specconst.CodeInvalidStructure},
		{"版本改写", func(e *RevocationEventEnvelope, f []string) []string {
			e.SchemaVersion++
			return f
		}, specconst.CodeInvalidStructure},
		{"附加字段", func(_ *RevocationEventEnvelope, f []string) []string {
			return append(f, "trace_token")
		}, specconst.CodeInvalidStructure},
		{"字段顺序漂移", func(_ *RevocationEventEnvelope, f []string) []string {
			f[0], f[1] = f[1], f[0]
			return f
		}, specconst.CodeInvalidStructure},
		{"缺事件编号", func(e *RevocationEventEnvelope, f []string) []string {
			e.EventID = ""
			return f
		}, specconst.CodeInvalidParameter},
		{"缺发生时刻", func(e *RevocationEventEnvelope, f []string) []string {
			e.OccurredAt = ""
			return f
		}, specconst.CodeInvalidParameter},
		{"payload 含令牌", func(e *RevocationEventEnvelope, f []string) []string {
			e.Payload = []string{"access_token"}
			return f
		}, specconst.CodeInvalidStructure},
		{"payload 含证明原文", func(e *RevocationEventEnvelope, f []string) []string {
			e.Payload = []string{"proof_jwt"}
			return f
		}, specconst.CodeInvalidStructure},
		{"payload 含秘密引用", func(e *RevocationEventEnvelope, f []string) []string {
			e.Payload = []string{"secret_ref"}
			return f
		}, specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, fields := revocationEventFixture()
			if tc.change != nil {
				fields = tc.change(&e, fields)
			}
			if got := ValidateRevocationEventEnvelope(e, fields); got != tc.want {
				t.Fatalf("信封判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationDelivery 覆盖重复投递去重与未采样定位。
func TestValidateRevocationDelivery(t *testing.T) {
	cases := []struct {
		name   string
		change func(*RevocationDelivery)
		want   int
	}{
		{"首次投递", nil, specconst.CodeSuccess},
		{"重复投递幂等", func(d *RevocationDelivery) { d.RepeatedDelivery = true },
			specconst.CodeSuccess},
		{"重复撤销", func(d *RevocationDelivery) { d.DuplicateRevocation = true },
			specconst.CodeStateConflict},
		{"重复写审计", func(d *RevocationDelivery) { d.DuplicateAudit = true },
			specconst.CodeStateConflict},
		{"事件替代在线验权", func(d *RevocationDelivery) { d.EventSubstitutesOnlineCheck = true },
			specconst.CodeStateConflict},
		{"宣称全局顺序", func(d *RevocationDelivery) { d.ClaimsGlobalOrder = true },
			specconst.CodeStateConflict},
		{"去重键按正文猜重", func(d *RevocationDelivery) { d.DedupKey = "payload-digest" },
			specconst.CodeStateConflict},
		{"非至少一次投递", func(d *RevocationDelivery) { d.AtLeastOnce = false },
			specconst.CodeStateConflict},
		{"未采样且无请求号索引", func(d *RevocationDelivery) {
			d.TraceSampled, d.RequestIDIndexed = false, false
		}, specconst.CodeInvalidStructure},
		{"未采样且无追踪元数据或 Span Link", func(d *RevocationDelivery) {
			d.TraceSampled, d.TraceMetadataInMessage, d.SpanLink = false, false, false
		}, specconst.CodeInvalidStructure},
		{"权威不可用", func(d *RevocationDelivery) { d.AuthorityAvailable = false },
			specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := RevocationDelivery{Source: "identity", EventID: "event-0001",
				DedupKey: "identity+event-0001", AtLeastOnce: true, RequestIDIndexed: true,
				TraceSampled: true, AuthorityAvailable: true}
			if tc.change != nil {
				tc.change(&d)
			}
			if got := ValidateRevocationDelivery(d); got != tc.want {
				t.Fatalf("投递判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}
