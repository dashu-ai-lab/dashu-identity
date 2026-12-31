package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 4.6 的静态接线断言：专用 mTLS、比较并推进重放、条件写与单连接撤销。
// 本期企业侧能力仍为「延期」，新适配器不进组合根、不注册、不调用。
// 真实联库条件写、跨副本串行与提交未知注入仍按外部 DSN 阻塞登记。

// TestBindingSyncWiring 断言既有试点线与新增机制层共用同一口径。
func TestBindingSyncWiring(t *testing.T) {
	root := passwordSource(t, "..", "cmd", "identity-api", "main.go")
	domain := passwordSource(t, "..", "internal", "identity", "binding_sync_admission.go")
	adapter := passwordSource(t, "pgstore", "binding_sync_admission.go")
	pilot := passwordSource(t, "pgstore", "binding_sync.go")
	source := passwordSource(t, "directorycheckpoint", "source.go")
	runner := passwordSource(t, "directorycheckpoint", "runner.go")
	replay := passwordSource(t, "..", "internal", "identity", "binding_sync.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 目录同步专用 mTLS 身份与证书 pin 互斥。
		{"专用证书判权", root, "PinnedServicePeer(directoryPin, identity.BindingSyncOperation)", true},
		{"独立证书 pin", root, "IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", true},
		{"与控制面证书互斥", root, "strings.EqualFold(directoryPin", true},
		{"同步开关默认关闭", root, `flag.Bool("enable-directory-sync", false`, true},
		{"不装配新适配器", root, "DirectorySyncEventStore", false},
		// 领域层机制不变量与带码错误。
		{"专用 mTLS 校验", domain, "func ValidateDirectorySyncPeer", true},
		{"新鲜度失败关闭", domain, "func ValidateBindingSyncFreshness", true},
		{"水位决策", domain, "func DecideBindingSync", true},
		{"回执不变量", domain, "func ValidateBindingSyncOutcome", true},
		{"敏感准入闸门", domain, "func BindingSyncSensitiveAllowed", true},
		{"旧版本登记码", domain, "specconst.CodeStateConflict", true},
		{"同版本异参登记码", domain, "specconst.CodeIdempotencyConflict", true},
		{"失败关闭登记码", domain, "specconst.CodeAuthorizationDown", true},
		{"不写前置条件失败", domain, "specconst.CodePreconditionFailed", false},
		// 事务适配层的比较并推进与单连接撤销边界。
		{"编译期窄端口断言", adapter, "var _ identity.BindingSyncEventStore", true},
		{"事务行锁", adapter, "FOR UPDATE", true},
		{"原子建档", adapter, "ON CONFLICT DO NOTHING", true},
		{"成员引用锚点", adapter, "directory_member_key=$4", true},
		{"来源修订条件写", adapter, "AND source_revision=$9", true},
		{"单连接撤销", adapter, "AND s.connection_id=$3", true},
		{"其他连接计数", adapter, "AND binding_state='active'", true},
		{"终态拒绝", adapter, "errDirectorySyncTerminal", true},
		{"不写员工全局撤权", adapter, "submit_identity_revocation", false},
		// 既有试点线规与目录侧比较并推进检查点。
		{"既有旧版本哨兵", pilot, "ErrState", true},
		{"既有同版本异参哨兵", pilot, "ErrRequestMismatch", true},
		{"既有核验有效期", pilot, "verified_until", true},
		{"试点连接内撤销", pilot, "connection_id=$3", true},
		{"检查点比较并推进", source, "last_confirmed_position=$4", true},
		{"检查点首次登记", source, "ON CONFLICT (tenant_id,environment_ref,connection_id) DO NOTHING", true},
		{"检查点环境隔离", source, "ErrJournalGap", true},
		{"重放阻塞判据", runner, "ReplayBlocked", true},
		{"未知确认重读", runner, "return false", true},
		{"重放批量入口", replay, "func ReplayBindingBatch", true},
		{"回执精确匹配", replay, "func bindingReceiptMatches", true},
		{"冲突不推进水位", replay, "BindingSyncUnconfirmed", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestBindingSyncGateConstants 核对 4.6 的登记码状态等式与门禁状态。
func TestBindingSyncGateConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"旧版本状态", specconst.StatusOf(specconst.CodeStateConflict), 409},
		{"同版本异参状态", specconst.StatusOf(specconst.CodeIdempotencyConflict), 409},
		{"依赖不可用状态", specconst.StatusOf(specconst.CodeAuthorizationDown), 503},
		{"前置条件失败状态", specconst.StatusOf(specconst.CodePreconditionFailed), 412},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记状态 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || CandidateEnabled(CandidateDirectoryGroup, true) {
		t.Fatal("4.6 实现不得提级目录候选门禁")
	}
}
