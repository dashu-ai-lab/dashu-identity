package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.6 的静态接线断言：分受众动作、候选默认关闭、诊断脱敏，
// 与既有门禁台账／只读凭据／评审稿的只读一致性。

// TestWorkloadAudienceIsolationWiring 断言机制层与既有装配共用同一口径。
func TestWorkloadAudienceIsolationWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "workload_audience_isolation.go")
	gates := passwordSource(t, "..", "internal", "identity", "gates.go")
	read := passwordSource(t, "..", "internal", "identity", "worker_task_governance.go")
	input := passwordSource(t, "..", "internal", "identity", "workflow_input_identity.go")
	debug := passwordSource(t, "..", "internal", "identity", "workflow_debug_object.go")
	runtime := passwordSource(t, "..", "internal", "identity", "worker_runtime.go")
	state := passwordSource(t, "..", "internal", "identity", "platform_session_state.go")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	review := passwordSource(t, "..", "openapi.worker-background-target-v1-review.yaml")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"分受众判定", domain, "func ValidateWorkloadAudienceAction", true},
		{"候选不注册", domain, "func ValidateWorkloadCandidateJoin", true},
		{"诊断脱敏", domain, "func ValidateWorkloadDiagnosticLog", true},
		{"厂商密钥入站", domain, "func ValidateVendorSecretInbound", true},
		{"联签状态常量", domain, `= "JOINT_REVIEW_REQUIRED"`, true},
		{"候选签发动作", domain, `= "worker.execution-read.issue"`, true},
		{"候选领取动作", domain, `= "worker.claim-admission.issue"`, true},
		{"迁移受众", domain, `= "dashu-task:INPUT_READ"`, true},
		{"诊断字段数", domain, "WorkloadDiagnosticFieldCount = 8", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有候选台账与默认关闭语义。
		{"P0-BG 候选标识", gates, `CandidateP0BGTargetV1 CandidateID = "P0_BG_TARGET_V1"`, true},
		{"W1 迁移候选标识", gates, `CandidateW1Audience   CandidateID = "W1_AUDIENCE_MIGRATION"`, true},
		{"候选路由恒空", gates, "func CandidateRoutes", true},
		{"台账无处理器", gates, "http.Handler", false},
		// 既有只读受众与动作登记。
		{"taskRecovery 受众", read, `WorkerTaskRecovery WorkerReadAudience = "taskRecovery"`, true},
		{"runtimeRead 受众", read, `WorkerRuntimeRead  WorkerReadAudience = "runtimeRead"`, true},
		{"INPUT_READ 受众", input, `const WorkflowInputAudience = "governance:INPUT_READ"`, true},
		{"DEBUG 对象动作", debug, `const workflowDebugObjectAction = "DEBUG_VERSION_READ"`, true},
		{"凭据回执脱敏", runtime, "func (WorkerCredentialReceipt) String()", true},
		{"会话诊断字段", state, "func validateDiagnosticFields", true},
		// 台账与评审稿的候选状态。
		{"台账候选默认关闭", ledger, "GATE_PENDING", true},
		{"台账 P0-BG 候选", ledger, "P0_BG_TARGET_V1", true},
		{"评审稿联签状态", review, "JOINT_REVIEW_REQUIRED", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestWorkloadAudienceIsolationWiringCodes 核对登记码与门禁状态不提级。
func TestWorkloadAudienceIsolationWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构不合法", specconst.CodeInvalidStructure, 400001},
		{"跨受众或跨档", specconst.CodeForbidden, 403001},
		{"候选提级", specconst.CodeStateConflict, 409001},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || len(CandidateRoutes()) != 0 ||
		len(RegisteredWorkloadDiagnosticFields()) != WorkloadDiagnosticFieldCount {
		t.Fatal("6.6 实现不得提级候选门禁或改写诊断字段登记")
	}
}
