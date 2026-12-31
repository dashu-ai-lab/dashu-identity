package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.3 的静态接线断言：固定信封、source + event_id 去重、
// 至少一次投递与既有发件箱／请求号／追踪口径的只读一致性。

// TestRevocationEventWiring 断言机制层与既有装配共用同一口径。
func TestRevocationEventWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "revocation_event.go")
	schema := passwordSource(t, "..", "database", "identity_auth", "schema.sql")
	http := passwordSource(t, "..", "internal", "identity", "http.go")
	store := passwordSource(t, "..", "internal", "pgstore", "revocation.go")
	state := passwordSource(t, "..", "internal", "identity", "platform_session_state.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"信封判定", domain, "func ValidateRevocationEventEnvelope", true},
		{"投递去重判定", domain, "func ValidateRevocationDelivery", true},
		{"事件类型", domain, `RevocationEventType          = "identity.revocation-committed.v1"`, true},
		{"模式版本", domain, "RevocationEventSchemaVersion = 1", true},
		{"信封字段数", domain, "RevocationEventFieldCount    = 10", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有发件箱与收件箱的登记口径。
		{"发件箱表", schema, "CREATE TABLE identity_auth.identity_outbox", true},
		{"消费端去重口径", schema, "消费端按 source + event_id 去重", true},
		{"至少一次投递", schema, "至少一次投递且消费端去重", true},
		{"秘密不入载荷", schema, "不带秘密且不承诺全局顺序", true},
		{"收件箱去重主键", schema, "PRIMARY KEY (source_scope, event_id)", true},
		{"关联标识 Span Link", schema, "用于追踪与异步 Span Link", true},
		// 既有请求号与诊断脱敏。
		{"每入口请求号", http, `w.Header().Set("X-Request-ID"`, true},
		{"不采信自报请求号", http, `r.Header.Values("X-Request-ID")`, true},
		{"诊断字段清单", state, "func validateDiagnosticFields", true},
		{"候选原子提交", store, "identity_auth.submit_identity_revocation", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestRevocationEventWiringCodes 核对登记码与门禁状态不提级。
func TestRevocationEventWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构不合法", specconst.CodeInvalidStructure, 400001},
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"去重或顺序冲突", specconst.CodeStateConflict, 409001},
		{"权威不可用", specconst.CodeAuthorizationDown, 503002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || len(CandidateRoutes()) != 0 ||
		len(RevocationEventFields()) != RevocationEventFieldCount {
		t.Fatal("7.3 实现不得提级候选门禁或改写事件信封登记")
	}
}
