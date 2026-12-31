package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.4 的静态接线断言：先验来源与连接归属、持久后确认、
// 水位／权威版本／补偿队列与既有收件箱／检查点的只读一致性。

// TestProviderEventInboxWiring 断言机制层与既有装配共用同一口径。
func TestProviderEventInboxWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "provider_event_inbox.go")
	schema := passwordSource(t, "..", "database", "identity_auth", "schema.sql")
	checkpoint := passwordSource(t, "..", "internal", "directorycheckpoint", "source.go")
	runner := passwordSource(t, "..", "internal", "directorycheckpoint", "runner.go")
	admission := passwordSource(t, "..", "internal", "identity", "binding_sync_admission.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"收件箱判定", domain, "func ValidateProviderEventIngress", true},
		{"目录对账判定", domain, "func ValidateProviderDirectoryRecovery", true},
		{"权威版本下界", domain, "ProviderEventMinRevision    = 1", true},
		{"水位下界", domain, "ProviderEventMinWatermark   = 0", true},
		{"新鲜度预算", domain, "ProviderFreshnessBudget     = 5 * time.Minute", true},
		{"全量对档", domain, `ProviderFullReconciliation  = "FULL"`, true},
		{"增量恢复档", domain, `ProviderIncrementalRecovery = "INCREMENTAL"`, true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有收件箱表与去重／水位／版本约束。
		{"收件箱表", schema, "CREATE TABLE identity_auth.identity_event_inbox", true},
		{"收件箱去重主键", schema, "PRIMARY KEY (source_scope, event_id)", true},
		{"先验连接归属", schema, "先验来源与连接归属", true},
		{"持久后确认", schema, "验真并可靠持久接收后才确认", true},
		{"迟到不回退终态", schema, "重复/迟到事件不回退权威终态", true},
		{"水位约束", schema, "watermark >= 0", true},
		{"权威版本约束", schema, "authority_revision >= 1", true},
		{"水位索引", schema, "idx_identity_event_inbox_watermark", true},
		// 既有检查点与目录同步的失败关闭语义。
		{"检查点下一事件", checkpoint, "func (s *Source) NextBindingReplay", true},
		{"检查点确认", checkpoint, "func (s *Source) ConfirmBindingReplay", true},
		{"检查点重放循环", runner, "func Run(ctx context.Context", true},
		{"目录新鲜度", admission, "func ValidateBindingSyncFreshness", true},
		{"目录单调版本", admission, "func ValidateBindingSyncEvent", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestProviderEventInboxWiringCodes 核对登记码与门禁状态不提级。
func TestProviderEventInboxWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"来源或连接不符", specconst.CodeForbidden, 403001},
		{"版本或终态冲突", specconst.CodeStateConflict, 409001},
		{"权威不可用", specconst.CodeAuthorizationDown, 503002},
		{"验签或持久化失败", specconst.CodeDependencyUnavailable, 503003},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || len(CandidateRoutes()) != 0 {
		t.Fatal("7.4 实现不得提级候选门禁或注册候选路由")
	}
}
