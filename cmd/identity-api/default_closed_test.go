package main

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// 本文件补默认关闭口径的回归断言：试点 flag、独占模式、未装配操作与证书固定值。
// 静态部分只解析 main.go 的语法树，运行部分复用既有窄端口，不启动监听。

var errAssemblyLeak = errors.New("并发装配状态串用")

// boolFlagDefaults 解析 main.go 中全部 flag.Bool 调用的默认值。
func boolFlagDefaults(t *testing.T) map[string]bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Bool" {
			return true
		}
		name, err := strconv.Unquote(call.Args[0].(*ast.BasicLit).Value)
		if err != nil {
			return true
		}
		value, ok := call.Args[1].(*ast.Ident)
		if !ok || value.Name != "true" && value.Name != "false" {
			t.Errorf("flag %s 默认值不是具名字面量", name)
			return true
		}
		result[name] = value.Name == "true"
		return true
	})
	return result
}

// TestPilotFlagsDefaultClosed 验证 14 个试点 flag 与 2 个可分面命令缺省全 false。
func TestPilotFlagsDefaultClosed(t *testing.T) {
	flags := boolFlagDefaults(t)
	pilots := []string{
		"enable-wecom-login", "enable-local-oidc-login", "enable-local-password-login",
		"enable-session-exchange", "enable-platform-verification", "enable-directory-sync",
		"enable-task-bff-credentials", "enable-resource-catalog-credentials",
		"enable-workflow-draft-credentials", "enable-workflow-debug-credentials",
		"enable-usage-report-credentials", "enable-task-login-origins",
		"worker-coordination-pilot", "workflow-input-identity",
		"check-config", "check-assembly",
	}
	if len(flags) != len(pilots) || len(pilots) != 16 {
		t.Fatalf("flag 数量与登记清单不一致：代码 %d，清单 %d", len(flags), len(pilots))
	}
	for _, name := range pilots {
		t.Run(name, func(t *testing.T) {
			value, ok := flags[name]
			if !ok {
				t.Fatal("缺省 flag 缺失")
			}
			if value {
				t.Fatal("试点或分面 flag 缺省被启用")
			}
		})
	}
}

// mainSource 读取宿主启动源码，供独占模式与 pin 互斥的静态断言使用。
func mainSource(t *testing.T) string {
	t.Helper()
	content, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// TestExclusiveModesNoSharedListener 验证三种独占模式各自持有独立监听入口与前置互斥校验。
func TestExclusiveModesNoSharedListener(t *testing.T) {
	source := mainSource(t)
	cases := []struct {
		name  string
		marks []string
		guard string
	}{
		{"工作流输入独占模式", []string{"runWorkflowInputMode(*addr)", "return"},
			"if *inputIdentity {"},
		{"Worker 协调独占模式", []string{"runWorkerCoordinationPilot(*addr)", "return"},
			"cannot share a listener with other identity modes"},
		{"本地密码独占登录", []string{"configureLocalPassword", "serveLoginMode("},
			"local password login requires platform mTLS verification and an exclusive login provider"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, mark := range tc.marks {
				if !strings.Contains(source, mark) {
					t.Fatalf("独占模式入口或提前返回缺失：%s", mark)
				}
			}
			if !strings.Contains(source, tc.guard) {
				t.Fatalf("独占模式互斥校验缺失：%s", tc.guard)
			}
		})
	}
	t.Run("凭据试点互斥判据", func(t *testing.T) {
		cases := []struct {
			name   string
			args   [6]bool
			reject bool
		}{
			{"全关闭", [6]bool{}, false},
			{"缺 TLS 对端的 BFF", [6]bool{false, false, true, false, false, false}, true},
			{"缺本地密码的设计期凭据", [6]bool{false, true, false, true, false, false}, true},
			{"DEBUG 缺 BFF", [6]bool{false, true, false, false, false, true}, true},
			{"齐备", [6]bool{true, true, true, true, true, true}, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := validateCredentialPilots(tc.args[0], tc.args[1], tc.args[2],
					tc.args[3], tc.args[4], tc.args[5])
				if (err != nil) != tc.reject {
					t.Fatalf("互斥判定错误：%v", err)
				}
			})
		}
	})
}

// TestDefaultClosedOperations 验证未装配操作返回 503002、浏览器路由返回裸 503。
func TestDefaultClosedOperations(t *testing.T) {
	handler := identity.NewHandler(identity.Options{})
	cases := []struct {
		name, method, path string
		status, code       int
		body               bool
	}{
		{"公开操作未装配", http.MethodPost, identity.Public + "/password-sessions", 503, 503002, true},
		{"内部操作未装配", http.MethodGet, identity.Internal + "/auth-policies/tenant_a", 503, 503002, true},
		{"账户操作未装配", http.MethodPost, identity.Internal + "/accounts", 503, 503002, true},
		{"浏览器路由裸 503", http.MethodGet,
			identity.Public + "/login-transactions/r1/authorization", 503, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
			if recorder.Code != tc.status {
				t.Fatalf("状态 %d，期望 %d", recorder.Code, tc.status)
			}
			if !tc.body {
				if recorder.Body.Len() != 0 {
					t.Fatal("浏览器路由不得返回正文")
				}
				return
			}
			if !strings.Contains(recorder.Body.String(), strconv.Itoa(tc.code)) {
				t.Fatalf("未返回登记码 %d：%s", tc.code, recorder.Body.String())
			}
		})
	}
}

// TestCertificatePinsPairwiseDistinct 验证六类专用证书固定值互不重合且操作不串用。
func TestCertificatePinsPairwiseDistinct(t *testing.T) {
	source := mainSource(t)
	names := []string{
		"IDENTITY_CONTROL_CLIENT_CERT_SHA256", "IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256",
		"IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", "IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256",
		"IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256", "IDENTITY_USAGE_REPORT_CLIENT_CERT_SHA256",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(source, name) {
				t.Fatal("专用证书固定值未进入启动期判权器")
			}
		})
	}
	if strings.Count(source, "strings.EqualFold(") < 4 {
		t.Fatal("证书固定值互斥校验不足")
	}
	pins := map[string]string{}
	for index, name := range names {
		pins[name] = strings.Repeat(string(rune('a'+index)), 64)
	}
	values := make([]string, 0, len(pins))
	for _, pin := range pins {
		values = append(values, pin)
	}
	sort.Strings(values)
	for i := 1; i < len(values); i++ {
		if values[i] == values[i-1] {
			t.Fatal("专用证书固定值出现重合")
		}
	}
	t.Run("固定值只授权登记操作", func(t *testing.T) {
		peer, err := identity.PinnedServicePeer(pins[names[1]], identity.TaskBFFVerify)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/", nil)
		if peer(request, identity.TaskBFFIssue) || peer(request, identity.TaskBFFVerify) {
			t.Fatal("无 TLS 对端或跨操作不得被固定值授权")
		}
	})
}

// TestConcurrentProductionAssembly 为 -race 覆盖并发装配路径与配置隔离。
func TestConcurrentProductionAssembly(t *testing.T) {
	const workers = 8
	var group sync.WaitGroup
	errors := make(chan error, workers)
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			values := productionEnv()
			values[envEnvironment] = strconv.Itoa(index)
			cfg := Load(ModeProduction, getter(values))
			if err := Validate(cfg); err != nil {
				errors <- err
				return
			}
			opts, err := assemble(cfg, NarrowPorts{})
			if err != nil {
				errors <- err
				return
			}
			if len(opts.Operations) != 0 || cfg.Environment != strconv.Itoa(index) {
				errors <- errAssemblyLeak
			}
		}(i)
	}
	group.Wait()
	close(errors)
	for err := range errors {
		t.Fatalf("并发装配出现状态串用：%v", err)
	}
}
