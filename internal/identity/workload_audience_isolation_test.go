package identity

import (
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.6 的领域用例只覆盖机制层不变量与分受众／脱敏反例，不注册候选路由。

// TestValidateWorkloadAudienceAction 覆盖跨受众互用与跨档回落。
func TestValidateWorkloadAudienceAction(t *testing.T) {
	cases := []struct {
		name string
		in   WorkloadCredentialAction
		want int
	}{
		{"WORKER/TASK 登记档", WorkloadCredentialAction{
			WorkloadProfileWorkerTask, string(WorkerTaskRecovery), WorkloadCandidateAction,
			false, false}, specconst.CodeSuccess},
		{"WORKFLOW/TASK 登记档", WorkloadCredentialAction{
			WorkloadProfileWorkflowTask, string(WorkerRuntimeRead), WorkloadClaimAction,
			false, false}, specconst.CodeSuccess},
		{"DEBUG 档登记动作", WorkloadCredentialAction{
			WorkloadProfileDebug, WorkflowDebugObjectAudience, workflowDebugObjectAction,
			false, false}, specconst.CodeSuccess},
		{"taskRecovery 读 runtimeRead 事实", WorkloadCredentialAction{
			WorkloadProfileWorkerTask, string(WorkerTaskRecovery), WorkloadClaimAction,
			false, false}, specconst.CodeForbidden},
		{"DEBUG 凭据请求 RELEASE 档", WorkloadCredentialAction{
			WorkloadProfileDebug, WorkflowDebugAudience, "RELEASE_VERSION_READ",
			false, false}, specconst.CodeForbidden},
		{"INPUT_READ 迁移受众未联签", WorkloadCredentialAction{
			WorkloadProfileInputRead, WorkloadInputReadMigration, WorkloadInputReadMigration,
			false, false}, specconst.CodeForbidden},
		{"旧受众回落", WorkloadCredentialAction{
			WorkloadProfileWorkerTask, string(WorkerTaskRecovery), WorkloadCandidateAction,
			true, false}, specconst.CodeForbidden},
		{"跨档兼容解码", WorkloadCredentialAction{
			WorkloadProfileWorkerTask, string(WorkerTaskRecovery), WorkloadCandidateAction,
			false, true}, specconst.CodeForbidden},
		{"未登记受众", WorkloadCredentialAction{
			WorkloadProfileWorkerTask, "other-audience", WorkloadCandidateAction,
			false, false}, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateWorkloadAudienceAction(tc.in); got != tc.want {
				t.Fatalf("分受众判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateWorkloadCandidateJoin 覆盖候选未联签不注册、不提级。
func TestValidateWorkloadCandidateJoin(t *testing.T) {
	cases := []struct {
		name   string
		change func([]WorkloadAudienceAction) []WorkloadAudienceAction
		want   int
	}{
		{"全部候选登记默认关闭", nil, specconst.CodeSuccess},
		{"候选被启用", func(ops []WorkloadAudienceAction) []WorkloadAudienceAction {
			ops[0].Enabled = true
			return ops
		}, specconst.CodeStateConflict},
		{"状态提级", func(ops []WorkloadAudienceAction) []WorkloadAudienceAction {
			ops[0].Status = GatePendingStatus
			return ops
		}, specconst.CodeStateConflict},
		{"门禁标识改写", func(ops []WorkloadAudienceAction) []WorkloadAudienceAction {
			ops[0].Gate = CandidateIDQQuestions
			return ops
		}, specconst.CodeStateConflict},
		{"条目缺项", func(ops []WorkloadAudienceAction) []WorkloadAudienceAction {
			return ops[:2]
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops := RegisteredWorkloadAudiences()
			if tc.change != nil {
				ops = tc.change(ops)
			}
			if got := ValidateWorkloadCandidateJoin(ops); got != tc.want {
				t.Fatalf("候选判定 %d，期望 %d", got, tc.want)
			}
		})
	}
	if CandidateEnabled(CandidateP0BGTargetV1, true) || CandidateEnabled(CandidateW1Audience, true) ||
		len(CandidateRoutes()) != 0 {
		t.Fatal("P0_BG_TARGET_V1 与 W1 受众迁移未联签时不得注册")
	}
}

// TestValidateWorkloadDiagnosticLog 覆盖凭据不进日志、追踪属性与审计全文。
func TestValidateWorkloadDiagnosticLog(t *testing.T) {
	cases := []struct {
		name string
		log  WorkloadDiagnosticLog
		want int
	}{
		{"仅登记关联字段", WorkloadDiagnosticLog{
			OrdinaryLogFields: []string{"request_id", "session_id"},
			TraceAttributes:   []string{"trace_id", "span_id"},
			AuditFullText:     []string{"delegation_ref", "revocation_id"},
		}, specconst.CodeSuccess},
		{"令牌进普通日志", WorkloadDiagnosticLog{
			OrdinaryLogFields: []string{"request_id", "access_token"},
		}, specconst.CodeInvalidStructure},
		{"验证码进追踪属性", WorkloadDiagnosticLog{
			TraceAttributes: []string{"exchange_code"},
		}, specconst.CodeInvalidStructure},
		{"证明原文进审计全文", WorkloadDiagnosticLog{
			AuditFullText: []string{"proof_jwt"},
		}, specconst.CodeInvalidStructure},
		{"回跳查询串进日志", WorkloadDiagnosticLog{
			OrdinaryLogFields: []string{"callback_query"},
		}, specconst.CodeInvalidStructure},
		{"密钥引用进日志", WorkloadDiagnosticLog{
			OrdinaryLogFields: []string{"secret_ref"},
		}, specconst.CodeInvalidStructure},
		{"未登记诊断字段", WorkloadDiagnosticLog{
			OrdinaryLogFields: []string{"arbitrary_field"},
		}, specconst.CodeInvalidStructure},
		{"交给 React", WorkloadDiagnosticLog{CredentialsToReact: true},
			specconst.CodeStateConflict},
		{"交给提示词", WorkloadDiagnosticLog{CredentialsToPrompt: true},
			specconst.CodeStateConflict},
		{"交给流程变量", WorkloadDiagnosticLog{CredentialsToFlowVariable: true},
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateWorkloadDiagnosticLog(tc.log); got != tc.want {
				t.Fatalf("脱敏判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateVendorSecretInbound 覆盖厂商密钥与令牌原文入站。
func TestValidateVendorSecretInbound(t *testing.T) {
	cases := []struct {
		name   string
		fields []string
		want   int
	}{
		{"仅外部身份事实", []string{"external_subject", "connection_ref"}, specconst.CodeSuccess},
		{"应用密钥入站", []string{"app_secret"}, specconst.CodeForbidden},
		{"上游地址入站", []string{"upstream_url"}, specconst.CodeForbidden},
		{"已解码令牌原文", []string{"access_token"}, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateVendorSecretInbound(tc.fields); got != tc.want {
				t.Fatalf("入站判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}
