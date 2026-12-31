package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 8.2 的静态接线断言：入口脚本、机制层登记、正式路由台账与门禁状态只读一致性。

// TestJointValidationEntryWiring 断言入口登记与既有装配共用同一口径。
func TestJointValidationEntryWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "joint_validation_entry.go")
	script := passwordSource(t, "..", "scripts", "joint_validation_entry.py")
	http := passwordSource(t, "..", "internal", "identity", "http.go")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	evidence := passwordSource(t, "..", "docs", "evidence-baseline.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"环境判定", domain, "func ValidateJointEnvironment", true},
		{"阶段判定", domain, "func ValidateJointStage", true},
		{"证据报告判定", domain, "func ValidateJointEvidenceReport", true},
		{"收尾判定", domain, "func ValidateJointCleanup", true},
		{"脱敏判定", domain, "func ValidateJointRedaction", true},
		{"阶段登记", domain, `JointStagePrepare      = "prepare_environment"`, true},
		{"模拟级登记", domain, `JointLevelSimulation = "simulation"`, true},
		{"正式验收登记", domain, `JointLevelFormal     = "formal_acceptance"`, true},
		{"边界用例登记", domain, `JointCaseFailure      = "failure_boundary"`, true},
		{"条件变量名登记", domain, `JointConditionAdminRef = "IDENTITY_JOINT_ADMIN_CREDENTIAL_REF"`, true},
		{"不注册处理器", domain, "http.Handler", false},
		{"不写业务表", domain, "database/sql", false},
		{"入口脚本阶段", script, `"prepare_environment", "register_test_data", "readback_identifiers"`, true},
		{"入口四级标注", script, `"component_integration": "真实组件集成：`, true},
		{"入口六类边界", script, `BOUNDARY_CASES = ["normal", "unauthorized", "revoked"`, true},
		{"入口条件只按变量名", script, "def condition_state()", true},
		{"入口精确阻塞", script, "def blockers(state", true},
		{"入口幂等键", script, "def idempotency_key(", true},
		{"入口回执脱敏", script, "def sanitize(data", true},
		{"入口真实请求", script, "urllib.request.urlopen", true},
		{"入口计划自检", script, "def plan_issues()", true},
		{"入口报告字段", script, `"expected_actual", "side_effect_assertions", "cleanup_result", "blockers"`, true},
		{"入口不改门禁", script, `"gate_status": "GATE_PENDING"`, true},
		{"入口不自动正式验收", script, `"formal_acceptance": "正式环境验收：仅由责任域签认方给出，入口不自动提级"`, true},
		{"入口不含 Web 候选路径", script, `"/api/v1/identity/web/session"`, false},
		{"入口不含密钥明文提示", script, "api_key =", false},
		{"正式密码会话路由", http, `Public + "/password-sessions"`, true},
		{"正式会话回读路由", http, `Public + "/sessions/{session_id}"`, true},
		{"正式兑换路由", http, `Public + "/session-exchanges"`, true},
		{"正式路由无 Web 候选", http, `Public + "/web/`, false},
		{"台账 GATE_PENDING", ledger, "GATE_PENDING", true},
		{"证据四级口径", evidence, "模拟／真实组件集成／隔离端到端／正式验收", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestJointValidationEntryWiringRegistries 断言脚本登记与 Go 登记表逐项一致。
func TestJointValidationEntryWiringRegistries(t *testing.T) {
	script := passwordSource(t, "..", "scripts", "joint_validation_entry.py")
	cases := []struct {
		name, fragment string
	}{
		{"准备环境", "prepare_environment"},
		{"注册数据", "register_test_data"},
		{"回读标识", "readback_identifiers"},
		{"补齐前置", "complete_prerequisites"},
		{"业务调用", "invoke_business"},
		{"状态断言", "assert_state"},
		{"同条件复测", "retest"},
		{"清理收尾", "cleanup"},
		{"模拟级", "simulation"},
		{"真实组件集成", "component_integration"},
		{"隔离端到端", "isolated_e2e"},
		{"正式验收", "formal_acceptance"},
		{"无权边界", "unauthorized"},
		{"撤权边界", "revoked"},
		{"过期边界", "expired"},
		{"重复边界", "repeated"},
		{"失败边界", "failure_boundary"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(script, tc.fragment) {
				t.Fatalf("入口脚本缺少登记值 %q", tc.fragment)
			}
			registered := jointRegistered(tc.fragment, append(JointStages(),
				append(JointEvidenceLevels(), JointBoundaryCases()...)...))
			if !registered {
				t.Fatalf("机制层缺少登记值 %q", tc.fragment)
			}
		})
	}
}

// TestJointValidationEntryWiringCodes 核对入口判定沿用已登记码，不自行编号。
func TestJointValidationEntryWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构不合法", specconst.CodeInvalidStructure, 400001},
		{"缺参数或回执", specconst.CodeMissingParameter, 400002},
		{"参数值不合法", specconst.CodeInvalidParameter, 400003},
		{"权限不足", specconst.CodeForbidden, 403001},
		{"状态冲突", specconst.CodeStateConflict, 409001},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
}
