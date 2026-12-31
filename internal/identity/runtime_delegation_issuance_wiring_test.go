package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.1 的静态接线断言：严格三字段、权威策略版本、恰一确切模型、
// 原键重放与评审稿／契约目录的只读一致性。不改写正式文档或评审稿。

// TestRuntimeDelegationIssuanceWiring 断言机制层与既有装配共用同一口径。
func TestRuntimeDelegationIssuanceWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "runtime_delegation_issuance.go")
	runtime := passwordSource(t, "..", "internal", "identity", "worker_runtime.go")
	authority := passwordSource(t, "..", "internal", "identity", "worker_runtime_authority.go")
	issuer := passwordSource(t, "..", "internal", "pgstore", "worker_delegation_issuer.go")
	routes := passwordSource(t, "..", "internal", "identity", "http.go")
	review := passwordSource(t, "..", "openapi.worker-credentials-pilot.yaml")
	catalog := passwordSource(t, "..", "docs", "contract-catalog.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 机制层判定入口与登记常量。
		{"签发操作", domain, `= "issueRuntimeDelegation"`, true},
		{"严格三字段", domain, "func ValidateRuntimeDelegationIssueFields", true},
		{"精确授权绑定", domain, "func ValidateRuntimeDelegationBinding", true},
		{"回执九字段", domain, "func ValidateRuntimeDelegationReceipt", true},
		{"恰一确切版本", domain, "func validateRuntimeDelegationModelScope", true},
		{"过期重放判定", domain, "func ValidateRuntimeDelegationReplay", true},
		{"原键查证窄端口", domain, "type RuntimeDelegationIssueStore interface", true},
		{"带码错误收敛", domain, "func runtimeDelegationIssueFailureCode", true},
		{"具名回执字段数", domain, "RuntimeDelegationReceiptCount    = 9", true},
		{"具名模型版本数", domain, "RuntimeDelegationExactModelCount = 1", true},
		{"不注册处理器", domain, "http.Handler", false},
		{"不新增错误编号", domain, "CodePreconditionFailed", false},
		// 既有 HTTP 边界的严格解码、mTLS 服务身份与幂等键。
		{"操作标识", runtime, `WorkerIssueOperation    = "issueRuntimeDelegation"`, true},
		{"请求三字段", runtime, `workerFields(body, &req, "execution_subject", "context", "target")`, true},
		{"幂等键读取", runtime, `keys := r.Header.Values("Idempotency-Key")`, true},
		{"回执形状核对", runtime, "if !v.matches(current, target)", true},
		{"响应不含令牌", runtime, `writeJSON(w, 200, 0, "success", v)`, true},
		{"回执九字段标签", runtime, `Policy      string        ` + "`json:\"policy_revision\"`", true},
		// 权威链的策略版本绑定与在线授权顺序。
		{"在线授权决定", authority, "type WorkerPolicyDecision struct", true},
		{"策略版本绑定", authority, "if !v.matches(t, target) || v.Policy != d.Revision", true},
		{"幂等键域", authority, `var workerCommandKey = regexp.MustCompile`, true},
		{"授权先于落库", authority, "d, err := a.authorizePolicy(ctx, h, t,", true},
		// 持久层原键重放、原截止与确知过期拒绝。
		{"原键冲突不覆盖", issuer,
			"ON CONFLICT (tenant_id,environment_ref,execution_subject_ref,issue_key_digest)", true},
		{"原截止不延长", issuer, "d.expires_at>statement_timestamp() AND d.expires_at<=$9", true},
		{"恰一确切模型版本", issuer, "Models: []identity.WorkerRef{t.Model}", true},
		{"服务端解析受众", issuer, "Audience: s.audience", true},
		{"权威策略版本", issuer, "Policy: d.Revision", true},
		{"确知过期拒绝", issuer, "identity.WorkerRuntimeFault(409001)", true},
		{"同键异参拒绝", issuer, "identity.WorkerRuntimeFault(409002)", true},
		{"失败关闭映射", issuer, "func workerIssueFault", true},
		// 正式路由表与契约目录的只读一致性。
		{"既有签发路由", routes, `{Internal + "/runtime-delegations"`, true},
		{"既有签发操作", routes, "[]string{WorkerIssueOperation}", true},
		{"目录签发分支", catalog, "issueWorkerDelegation/issueRuntimeDelegation", true},
		{"目录 P0-BG 状态", catalog, "P0-BG 已通过设计审核", true},
		// 评审稿的线规与字段集合。
		{"评审稿三字段", review, "required: [execution_subject, context, target]", true},
		{"评审稿恰一版本", review, "maxItems: 1", true},
		{"评审稿九字段回执", review, "required: [delegation_ref, execution_subject, audience, environment_ref,", true},
		{"评审稿策略版本", review, "policy_revision: {$ref: '#/components/schemas/Id'}", true},
		{"评审稿幂等键", review, "Key: {name: Idempotency-Key, in: header, required: true", true},
		{"评审稿无自报员工", review, "employee_id: {$ref", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestRuntimeDelegationIssuanceWiringCodes 核对登记码与门禁状态不提级。
func TestRuntimeDelegationIssuanceWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构不合法", specconst.CodeInvalidStructure, 400001},
		{"缺幂等键", specconst.CodeMissingParameter, 400002},
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"无服务身份", specconst.CodeUnauthenticated, 401001},
		{"自报受众", specconst.CodeForbidden, 403001},
		{"过期重放", specconst.CodeStateConflict, 409001},
		{"同键异参", specconst.CodeIdempotencyConflict, 409002},
		{"权威不可用", specconst.CodeAuthorizationDown, 503002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || len(CandidateRoutes()) != 0 {
		t.Fatal("6.1 实现不得提级候选门禁或注册候选路由")
	}
	if len(RuntimeDelegationIssueFields()) != RuntimeDelegationIssueFieldCount ||
		len(RuntimeDelegationReceiptFields()) != RuntimeDelegationReceiptCount {
		t.Fatal("签发字段与回执字段登记数量不符")
	}
}
