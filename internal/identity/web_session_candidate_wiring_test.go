package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 5.6 的静态接线断言：十项候选装配点、上下文编号登记不等于启用、
// 两会话族具名分档与既有候选台账／契约目录／评审稿只读一致。
// 本轮不注册任何 Web 候选路由，也不改写正式文档或评审稿。

// TestWebSessionCandidateWiring 断言候选登记与既有台账共用同一口径。
func TestWebSessionCandidateWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "web_session_candidate.go")
	gates := passwordSource(t, "..", "internal", "identity", "gates.go")
	routes := passwordSource(t, "..", "internal", "identity", "http.go")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	catalog := passwordSource(t, "..", "docs", "contract-catalog.md")
	review := passwordSource(t, "..", "openapi.web-admin-target.yaml")
	desktop := passwordSource(t, "pgstore", "session_exchange.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 领域层十项登记、注册忽略与两会话族分档。
		{"十项常量", domain, "WebSection1AOperationCount = 10", true},
		{"上下文头", domain, `WebContextHeader           = "X-Web-Context"`, true},
		{"CSRF 头", domain, `WebCSRFHeader              = "X-CSRF-Token"`, true},
		{"Origin 头", domain, `WebOriginHeader            = "Origin"`, true},
		{"候选登记表", domain, "func ValidateWebCandidateRegistry", true},
		{"注册尝试忽略", domain, "func RegisterWebCandidateRoute", true},
		{"会话族分档登记", domain, "func RegisteredSessionFamilyTTLs", true},
		{"分档不混用", domain, "func ValidateSessionFamilyTTLs", true},
		{"上下文边界", domain, "func ValidateWebContextBoundary", true},
		{"桌面访问具名档", domain, "DesktopAccessTTL           = 10 * time.Minute", true},
		{"桌面刷新具名档", domain, "DesktopRefreshTTL          = 8 * time.Hour", true},
		{"桌面绝对具名档", domain, "DesktopSessionTTL          = 24 * time.Hour", true},
		{"Web 空闲具名档", domain, "WebIdleTTL                 = 30 * time.Minute", true},
		{"Web 绝对具名档", domain, "WebAbsoluteTTL             = 8 * time.Hour", true},
		{"不新增错误编号", domain, "CodePreconditionFailed", false},
		{"不写入候选编号字面量", domain, "code: 409003", false},
		// 既有候选台账与默认关闭语义。
		{"候选标识", gates, `CandidateWebAdmin1A       CandidateID = "WEB_ADMIN_1A"`, true},
		{"上下文候选标识", gates, `CandidateWebContext409003 CandidateID = "WEB_CONTEXT_409003"`, true},
		{"门禁状态常量", gates, `const GatePendingStatus = "GATE_PENDING"`, true},
		{"默认关闭", gates, "func CandidateEnabled", true},
		{"候选路由恒空", gates, "func CandidateRoutes", true},
		{"台账无处理器", gates, "http.Handler", false},
		// 正式路由表不出现 Web 候选路径或上下文编号。
		{"既有会话路由", routes, "/sessions/{session_id}", true},
		{"无 Web 候选路由", routes, "/api/v1/identity/web/", false},
		{"无上下文头", routes, "X-Web-Context", false},
		{"无上下文编号", routes, "409003", false},
		// 门禁台账与契约目录的登记口径。
		{"台账上下文编号", ledger, "409003", true},
		{"台账登记不等于启用", ledger, "登记不等于启用", true},
		{"台账候选默认关闭", ledger, "GATE_PENDING", true},
		{"目录候选默认关闭", catalog, "候选默认关闭", true},
		{"目录十项标识", catalog, "verifyWebAdminDelegation", true},
		// 评审稿的候选线规与页面上下文登记。
		{"评审稿上下文头", review, "public-header: X-Web-Context", true},
		{"评审稿不匹配语义", review, "mismatch: {http: 409, code: 409003}", true},
		{"评审稿登记非启用", review, "error-registration: 409003", true},
		{"评审稿 Origin 参数", review, "parameters/Origin", true},
		{"评审稿 CSRF 参数", review, "parameters/Csrf", true},
		{"评审稿候选状态", review, "1.0.0-review", true},
		// 桌面三类分档在既有仓储中单独具名，不被 Web 分档顶替。
		{"仓储访问分档", desktop, "platformAccessTTL   = 10 * time.Minute", true},
		{"仓储刷新分档", desktop, "platformRefreshTTL  = 8 * time.Hour", true},
		{"仓储绝对分档", desktop, "platformSessionTTL  = 24 * time.Hour", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestWebSessionCandidateWiringCodes 核对登记码与门禁状态不提级。
func TestWebSessionCandidateWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构冲突码", specconst.CodeInvalidStructure, 400001},
		{"状态冲突码", specconst.CodeStateConflict, 409001},
		{"身份拒绝码", specconst.CodeForbidden, 403001},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" ||
		CandidateEnabled(CandidateWebAdmin1A, true) ||
		CandidateEnabled(CandidateWebContext409003, true) {
		t.Fatal("5.6 实现不得提级候选门禁")
	}
}
