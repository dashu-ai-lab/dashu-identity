package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.4 的静态接线断言：严格报文分档、只读验真边界、30 秒上界、
// 失败取码与既有目标线规／载荷分档／评审稿的只读一致性。

// TestTaskBFFTargetWiring 断言机制层与既有装配共用同一口径。
func TestTaskBFFTargetWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "task_bff_target.go")
	limits := passwordSource(t, "..", "internal", "identity", "contract_limits.go")
	target := passwordSource(t, "..", "internal", "identity", "target_line.go")
	taskBFF := passwordSource(t, "..", "internal", "identity", "task_bff.go")
	routes := passwordSource(t, "..", "internal", "identity", "http.go")
	review := passwordSource(t, "..", "openapi.background-task-identity-target.yaml")
	catalog := passwordSource(t, "..", "docs", "contract-catalog.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"签发严格报文", domain, "func ValidateTaskBFFIssueRequest", true},
		{"只读验真形状", domain, "func ValidateTaskBFFVerifyCall", true},
		{"只读证书判权", domain, "func ValidateTaskBFFReadOnlyPeer", true},
		{"30 秒上界", domain, "func ValidateTaskBFFIssueDeadline", true},
		{"失败取码", domain, "func TaskBFFVerifyFailure", true},
		{"具名 30 秒档", domain, "TaskBFFTargetTTL         = 30 * time.Second", true},
		{"签发字段数", domain, "TaskBFFIssueFieldCount   = 3", true},
		{"验真字段数", domain, "TaskBFFVerifyFieldCount  = 4", true},
		{"回执字段数", domain, "TaskBFFIssueReplyCount   = 5", true},
		{"投影字段数", domain, "TaskBFFProjectionCount   = 8", true},
		{"不新增错误编号", domain, "CodePreconditionFailed", false},
		// 既有分档、目标线规与严格解码。
		{"8192 字节分档", limits, "MaxTaskBFFBody = 8192", true},
		{"目标动作常量", target, `TargetLineAction = "BACKGROUND_TASK_SUBMIT"`, true},
		{"目标受众常量", taskBFF, `const TaskBFFAudience = "taskBff"`, true},
		{"目标 30 秒档", taskBFF, "const taskBFFTTL = 30 * time.Second", true},
		{"缺 action 严格解码", target, `decodeRequiredStrings(body, map[string]*string{`, true},
		{"验真投影核对", target, "func ValidateTargetVerifyProjection", true},
		{"验真不消费凭据", target, "func NewTargetVerifyHandler", true},
		{"既有签发路由", routes, `[]string{TaskBFFIssue}`, true},
		{"既有验真路由", routes, `[]string{TaskBFFVerify}`, true},
		// 评审稿与契约目录的目标线规。
		{"评审稿签发请求", review, "required: [access_token, audience, action]", true},
		{"评审稿验真请求", review, "required: [service_token, delegation, audience, action]", true},
		{"评审稿签发回执", review, "required: [service_token, delegation, audience, action, expires_at]", true},
		{"评审稿动作常量", review, "action: {const: BACKGROUND_TASK_SUBMIT}", true},
		{"评审稿投影", review, "required: [session_id, employee_id, tenant_id, environment_ref,", true},
		{"目录 TaskBFF 分支", catalog, "issueTaskBFFCredentials", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestTaskBFFTargetWiringCodes 核对登记码与门禁状态不提级。
func TestTaskBFFTargetWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构不合法", specconst.CodeInvalidStructure, 400001},
		{"缺 action", specconst.CodeMissingParameter, 400002},
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"凭据无效", specconst.CodeUnauthenticated, 401001},
		{"凭据过期", specconst.CodeExpiredCredential, 401002},
		{"只读证书写动作", specconst.CodeForbidden, 403001},
		{"越过上界", specconst.CodeStateConflict, 409001},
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
		len(TaskBFFIssueFields()) != TaskBFFIssueFieldCount ||
		len(TaskBFFVerifyFields()) != TaskBFFVerifyFieldCount {
		t.Fatal("6.4 实现不得提级候选门禁或改写目标字段登记")
	}
}
