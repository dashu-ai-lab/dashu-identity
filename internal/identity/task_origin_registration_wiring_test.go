package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.5 的静态接线断言：专用授权证书、严格报文、双字段目标回执、
// 来源停用与委托级撤权，及既有入口／评审稿／契约目录的只读一致性。

// TestTaskOriginRegistrationWiring 断言机制层与既有装配共用同一口径。
func TestTaskOriginRegistrationWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "task_origin_registration.go")
	handler := passwordSource(t, "..", "internal", "identity", "task_bff.go")
	store := passwordSource(t, "..", "internal", "pgstore", "task_login_origin.go")
	limits := passwordSource(t, "..", "internal", "identity", "contract_limits.go")
	target := passwordSource(t, "..", "internal", "identity", "target_line.go")
	review := passwordSource(t, "..", "openapi.background-task-identity-target.yaml")
	catalog := passwordSource(t, "..", "docs", "contract-catalog.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"专用证书与严格报文", domain, "func ValidateTaskOriginRequest", true},
		{"目标双字段回执", domain, "func ValidateTaskOriginReceipt", true},
		{"不入队判定", domain, "func ValidateTaskOriginEnqueue", true},
		{"停用与委托级撤权", domain, "func ValidateTaskOriginWithdrawal", true},
		{"LOCAL 模式具名", domain, `TaskOriginLocalMode      = "LOCAL"`, true},
		{"BACKGROUND 模式具名", domain, `TaskOriginBackgroundMode = "BACKGROUND"`, true},
		{"请求字段数", domain, "TaskOriginFieldCount     = 8", true},
		{"回执字段数", domain, "TaskOriginReceiptCount   = 2", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有入口的专用 pin、8192 字节与 3 秒预算。
		{"启动期证书 pin", handler, "PinnedServicePeer(governancePin, TaskLoginOriginOperation)", true},
		{"8192 字节解码", handler, "decodeRequiredStrings(http.MaxBytesReader(w, r.Body, 8192), fields)", true},
		{"3 秒预算", handler, "context.WithTimeout(r.Context(), 3*time.Second)", true},
		{"试点单字段回执", handler, `map[string]string{"task_id": task}`, true},
		{"8192 字节分档", limits, "MaxTaskBFFBody = 8192", true},
		{"目标回执严格字段", target, "func ValidateTargetOriginReceipt", true},
		// 仓储的来源停用、委托级撤权与未归类委托拒绝。
		{"登记事实表", store, "INSERT INTO identity_auth.runtime_task_login_origin", true},
		{"停用标记", store, "SET withdrawn_at=clock_timestamp()", true},
		{"委托级撤权", store, "INSERT INTO identity_auth.runtime_revocation", true},
		{"未归类委托拒绝", store, "identity.ErrPolicyUnavailable", true},
		// 评审稿与契约目录的目标回执。
		{"评审稿双字段回执", review, "required: [task_id, origin_ref]", true},
		{"评审稿不可变引用", review, "origin_ref: {$ref: '#/components/schemas/Id'}", true},
		{"评审稿原样保存", review, "原样 origin_ref", true},
		{"目录来源登记分支", catalog, "recordTaskLoginOrigin", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestTaskOriginRegistrationWiringCodes 核对登记码与门禁状态不提级。
func TestTaskOriginRegistrationWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构不合法", specconst.CodeInvalidStructure, 400001},
		{"缺字段或单字段回执", specconst.CodeMissingParameter, 400002},
		{"点段任务标识", specconst.CodeInvalidParameter, 400003},
		{"回执不匹配", specconst.CodeStateConflict, 409001},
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
		len(TaskOriginRequestFields()) != TaskOriginFieldCount {
		t.Fatal("6.5 实现不得提级候选门禁或改写请求字段登记")
	}
}
