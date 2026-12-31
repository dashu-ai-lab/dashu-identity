package identity

import (
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDPS-07／IDCA-01 的表驱动反例：十项候选装配点默认关闭、
// 注册尝试被忽略、两会话族具名分档不混用、上下文登记不写成启用。
// 本期只作机制层模拟／隔离组件级证据，不作正式验收等级结论。

var webCandidateOperationIDs = [...]string{
	"initializeWebBrowser", "listWebLoginProviders", "createWebLoginTransaction",
	"completeWebLogin", "getWebSession", "renewWebSession", "deleteWebSession",
	"verifyWebSession", "issueWebAdminDelegation", "verifyWebAdminDelegation",
}

// TestWebCandidateOperationsTenItems 核对十项与评审稿索引一致且默认关闭。
func TestWebCandidateOperationsTenItems(t *testing.T) {
	ops := WebCandidateOperations()
	if len(ops) != WebSection1AOperationCount || len(webCandidateOperationIDs) != WebSection1AOperationCount {
		t.Fatal("Web §1A 十项登记数量不符")
	}
	for index, op := range ops {
		t.Run("操作"+op.OperationID, func(t *testing.T) {
			if op.OperationID != webCandidateOperationIDs[index] {
				t.Fatalf("第 %d 项标识 %q 与评审稿索引不符", index, op.OperationID)
			}
			if op.Status != GatePendingStatus || op.Enabled ||
				CandidateEnabled(op.Gate, true) {
				t.Fatal("候选状态被提级或开关被启用")
			}
			if op.Gate != CandidateWebAdmin1A && op.Gate != CandidateWebContext409003 {
				t.Fatal("候选门禁标识未登记")
			}
			if op.Method == "" || op.Path == "" {
				t.Fatal("候选装配点缺少方法或路径登记")
			}
		})
	}
	if routes := CandidateRoutes(); len(routes) != 0 {
		t.Fatal("候选路由被注册")
	}
}

// TestValidateWebCandidateRegistry 断言登记表状态固定且不可写。
func TestValidateWebCandidateRegistry(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*[]WebCandidateOperation)
		want   int
	}{
		{"合法登记表", nil, specconst.CodeSuccess},
		{"状态提级", func(o *[]WebCandidateOperation) {
			(*o)[0].Status = "ENABLED"
		}, specconst.CodeStateConflict},
		{"开关启用", func(o *[]WebCandidateOperation) {
			(*o)[0].Enabled = true
		}, specconst.CodeStateConflict},
		{"标识缺失", func(o *[]WebCandidateOperation) {
			(*o)[0].OperationID = ""
		}, specconst.CodeStateConflict},
		{"方法缺失", func(o *[]WebCandidateOperation) {
			(*o)[0].Method = ""
		}, specconst.CodeStateConflict},
		{"路径缺失", func(o *[]WebCandidateOperation) {
			(*o)[0].Path = ""
		}, specconst.CodeStateConflict},
		{"重复登记", func(o *[]WebCandidateOperation) {
			(*o)[1].OperationID = (*o)[0].OperationID
		}, specconst.CodeStateConflict},
		{"未登记门禁", func(o *[]WebCandidateOperation) {
			(*o)[0].Gate = "UNREGISTERED_CANDIDATE"
		}, specconst.CodeStateConflict},
		{"缺项", func(o *[]WebCandidateOperation) {
			*o = (*o)[:9]
		}, specconst.CodeStateConflict},
		{"多项", func(o *[]WebCandidateOperation) {
			*o = append(*o, (*o)[0])
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops := WebCandidateOperations()
			if tc.mutate != nil {
				tc.mutate(&ops)
			}
			if got := ValidateWebCandidateRegistry(ops); got != tc.want {
				t.Fatalf("登记表核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestRegisterWebCandidateRouteIgnored 断言候选注册尝试被忽略。
func TestRegisterWebCandidateRouteIgnored(t *testing.T) {
	ids := []CandidateID{CandidateWebAdmin1A, CandidateWebContext409003,
		CandidateTenantKind, "UNREGISTERED_CANDIDATE"}
	for _, id := range ids {
		t.Run("注册"+string(id), func(t *testing.T) {
			for _, route := range []string{"/api/v1/identity/web/session",
				"/internal/v1/identity/web/admin-delegations"} {
				if got := RegisterWebCandidateRoute(id, route); len(got) != 0 {
					t.Fatal("候选注册尝试产生了已注册入口")
				}
			}
			if CandidateEnabled(id, true) || CandidateEnabled(id, false) {
				t.Fatal("注册尝试改变了默认关闭状态")
			}
		})
	}
	copyOfRegistry := Candidates()
	copyOfRegistry[0].Enabled = true
	if CandidateEnabled(Candidates()[0].ID, true) || len(CandidateRoutes()) != 0 {
		t.Fatal("登记表副本写入影响了默认关闭状态")
	}
}

// TestValidateSessionFamilyTTLs 断言桌面与 Web 截止分档不混用。
func TestValidateSessionFamilyTTLs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SessionFamilyTTLs)
		want   int
	}{
		{"登记分档", nil, specconst.CodeSuccess},
		{"Web 空闲套用桌面访问档", func(t *SessionFamilyTTLs) {
			t.WebIdle = DesktopAccessTTL
		}, specconst.CodeStateConflict},
		{"Web 绝对套用桌面绝对档", func(t *SessionFamilyTTLs) {
			t.WebAbsolute = DesktopSessionTTL
		}, specconst.CodeStateConflict},
		{"桌面绝对套用 Web 空闲档", func(t *SessionFamilyTTLs) {
			t.DesktopSession = WebIdleTTL
		}, specconst.CodeStateConflict},
		{"桌面刷新套用 Web 空闲档", func(t *SessionFamilyTTLs) {
			t.DesktopRefresh = WebIdleTTL
		}, specconst.CodeStateConflict},
		{"桌面访问档被改写", func(t *SessionFamilyTTLs) {
			t.DesktopAccess = time.Minute
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ttls := RegisteredSessionFamilyTTLs()
			if tc.mutate != nil {
				tc.mutate(&ttls)
			}
			if got := ValidateSessionFamilyTTLs(ttls); got != tc.want {
				t.Fatalf("分档核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
	values := []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{"桌面访问", DesktopAccessTTL, 10 * time.Minute},
		{"桌面刷新", DesktopRefreshTTL, 8 * time.Hour},
		{"桌面绝对", DesktopSessionTTL, 24 * time.Hour},
		{"Web 空闲", WebIdleTTL, 30 * time.Minute},
		{"Web 绝对", WebAbsoluteTTL, 8 * time.Hour},
	}
	for _, tc := range values {
		t.Run("常量"+tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("分档 %v，期望 %v", tc.got, tc.want)
			}
		})
	}
}

func webContextBoundary() WebContextBoundary {
	return WebContextBoundary{ContextHeader: WebContextHeader,
		CSRFHeader: WebCSRFHeader, OriginHeader: WebOriginHeader,
		ExactOrigin: true, CSRFBoundToFamily: true, ContextNotCredential: true}
}

// TestValidateWebContextBoundary 断言上下文候选边界不写成启用。
func TestValidateWebContextBoundary(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*WebContextBoundary)
		want   int
	}{
		{"合法候选边界", nil, specconst.CodeSuccess},
		{"上下文头错配", func(b *WebContextBoundary) {
			b.ContextHeader = "X-Device-ID"
		}, specconst.CodeInvalidStructure},
		{"CSRF 头错配", func(b *WebContextBoundary) {
			b.CSRFHeader = "Authorization"
		}, specconst.CodeInvalidStructure},
		{"Origin 头错配", func(b *WebContextBoundary) {
			b.OriginHeader = "Referer"
		}, specconst.CodeInvalidStructure},
		{"不校验精确 Origin", func(b *WebContextBoundary) {
			b.ExactOrigin = false
		}, specconst.CodeStateConflict},
		{"CSRF 未绑定会话族", func(b *WebContextBoundary) {
			b.CSRFBoundToFamily = false
		}, specconst.CodeStateConflict},
		{"上下文被当凭据", func(b *WebContextBoundary) {
			b.ContextNotCredential = false
		}, specconst.CodeStateConflict},
		{"不匹配返回新上下文或 CSRF", func(b *WebContextBoundary) {
			b.MismatchReturnsContextOrCSRF = true
		}, specconst.CodeStateConflict},
		{"不匹配仍轮换或撤销", func(b *WebContextBoundary) {
			b.MismatchRotatesOrRevokes = true
		}, specconst.CodeStateConflict},
		{"注册为生产路由", func(b *WebContextBoundary) {
			b.RegisteredOnProductionRoute = true
		}, specconst.CodeStateConflict},
		{"登记写成启用", func(b *WebContextBoundary) {
			b.RegistrationTreatedAsEnabled = true
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := webContextBoundary()
			if tc.mutate != nil {
				tc.mutate(&b)
			}
			if got := ValidateWebContextBoundary(b); got != tc.want {
				t.Fatalf("上下文边界返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestWebCandidateLedgerStaticConsistency 核对台账、评审稿目录与路由只读一致。
func TestWebCandidateLedgerStaticConsistency(t *testing.T) {
	catalog := passwordSource(t, "..", "docs", "contract-catalog.md")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	routes := passwordSource(t, "..", "internal", "identity", "http.go")
	for _, id := range webCandidateOperationIDs {
		t.Run("目录"+id, func(t *testing.T) {
			if !strings.Contains(catalog, id) {
				t.Fatal("契约目录缺少该候选操作登记")
			}
		})
	}
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"Web 候选门禁", ledger, "WEB_ADMIN_1A", true},
		{"上下文候选门禁", ledger, "WEB_CONTEXT_409003", true},
		{"上下文编号登记", ledger, "409003", true},
		{"候选状态未提级", ledger, "GATE_PENDING", true},
		{"目录标注候选默认关闭", catalog, "候选默认关闭", true},
		{"正式路由无 Web 候选", routes, "/api/v1/identity/web/", false},
		{"正式路由无上下文编号", routes, "409003", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("静态一致性失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}
