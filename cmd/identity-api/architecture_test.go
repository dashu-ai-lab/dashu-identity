package main

import (
	"crypto/sha256"
	"encoding/hex"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 架构红线按角色判定：领域、适配层与生产组合根各有禁止项。
// 基线扫描与反例注入复用同一判据，反例须使判据返回对应违规。
const (
	roleDomain  = "domain"
	roleAdapter = "adapter"
	roleRoot    = "root"
)

// redLineViolations 对单个文件的导入与正文做静态红线判定。
func redLineViolations(role string, imports []string, body string) []string {
	violations := []string{}
	switch role {
	case roleDomain:
		for _, path := range imports {
			switch {
			case strings.HasPrefix(path, "github.com/dashu-ai-lab/dashu-identity/internal/pgstore"),
				strings.HasPrefix(path, "github.com/dashu-ai-lab/dashu-identity/internal/provider"):
				violations = append(violations, "反向依赖："+path)
			case path == "database/sql", strings.HasPrefix(path, "github.com/jackc/pgx"):
				violations = append(violations, "DB 驱动进领域："+path)
			}
		}
	case roleAdapter:
		for _, path := range imports {
			if strings.HasPrefix(path, "github.com/dashu-ai-lab/dashu-identity/cmd/") {
				violations = append(violations, "适配层反向依赖宿主："+path)
			}
		}
	case roleRoot:
		for _, path := range imports {
			if strings.HasPrefix(path, "github.com/dashu-ai-lab/dashu-identity/internal/provider/") {
				violations = append(violations, "演示适配器进生产装配："+path)
			}
		}
		for _, symbol := range []string{"configureLocalOIDC", "configureLocalPassword",
			"configureWeCom", "serveLoginMode", "runWorkerCoordinationPilot"} {
			if strings.Contains(body, symbol) {
				violations = append(violations, "演示适配器进生产装配："+symbol)
			}
		}
	}
	return violations
}

// importsOf 用语法解析取导入路径，避免把字符串字面量误判为依赖。
func importsOf(src []byte) []string {
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, parser.ImportsOnly)
	if err != nil {
		return nil
	}
	result := []string{}
	for _, item := range file.Imports {
		value, err := strconv.Unquote(item.Path.Value)
		if err == nil {
			result = append(result, value)
		}
	}
	return result
}

// scanFile 对仓内真实文件执行红线扫描，返回该文件全部违规。
func scanFile(path, role string) ([]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return redLineViolations(role, importsOf(content), string(content)), nil
}

// TestArchitectureRedLinesBaseline 验证当前依赖方向与生产装配没有红线违规。
func TestArchitectureRedLinesBaseline(t *testing.T) {
	groups := []struct {
		name    string
		role    string
		pattern string
	}{
		{"领域契约", roleDomain, "internal/identity/*.go"},
		{"仓储适配层", roleAdapter, "internal/pgstore/*.go"},
		{"提供方适配层", roleAdapter, "internal/provider/*/*.go"},
		{"生产组合根", roleRoot, "cmd/identity-api/root.go"},
		{"窄端口装配点", roleRoot, "cmd/identity-api/narrow_ports.go"},
	}
	for _, group := range groups {
		t.Run(group.name, func(t *testing.T) {
			paths, err := filepath.Glob(filepath.Join("..", "..", group.pattern))
			if err != nil || len(paths) == 0 {
				t.Fatalf("未找到待扫描文件：%s %v", group.pattern, err)
			}
			checked := 0
			for _, path := range paths {
				if strings.HasSuffix(path, "_test.go") {
					continue
				}
				violations, err := scanFile(path, group.role)
				if err != nil {
					t.Fatal(err)
				}
				if len(violations) != 0 {
					t.Errorf("%s 存在架构红线：%v", path, violations)
				}
				checked++
			}
			if checked == 0 {
				t.Fatal("没有生产代码进入红线扫描")
			}
		})
	}
}

// TestArchitectureRedLineCounterexamples 验证三类反例能让同一判据断言失败。
func TestArchitectureRedLineCounterexamples(t *testing.T) {
	cases := []struct {
		name string
		role string
		src  string
		want string
	}{
		{"反向依赖注入", roleDomain,
			"package identity\nimport " +
				"\"github.com/dashu-ai-lab/dashu-identity/internal/pgstore\"\n", "反向依赖"},
		{"DB 驱动进领域", roleDomain,
			"package identity\nimport \"database/sql\"\n", "DB 驱动进领域"},
		{"pgx 连接池进领域", roleDomain,
			"package identity\nimport \"github.com/jackc/pgx/v5/pgxpool\"\n", "DB 驱动进领域"},
		{"演示适配器进生产装配", roleRoot,
			"package main\nfunc demo() { configureLocalOIDC() }\n", "演示适配器进生产装配"},
		{"演示提供方导入生产根", roleRoot,
			"package main\nimport " +
				"\"github.com/dashu-ai-lab/dashu-identity/internal/provider/localoidc\"\n",
			"演示适配器进生产装配"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			imports := importsOf([]byte(tc.src))
			if len(imports) == 0 && strings.Contains(tc.src, "import") {
				t.Fatal("反例导入未被解析，判据会假通过")
			}
			violations := redLineViolations(tc.role, imports, tc.src)
			found := false
			for _, violation := range violations {
				if strings.Contains(violation, tc.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("反例未触发 %s：实际 %v", tc.want, violations)
			}
		})
	}
}

// completePorts 给出一份齐备的窄端口输入，仅用于装配点测试。
func completePorts() NarrowPorts {
	sum := sha256.Sum256([]byte("management-cert"))
	return NarrowPorts{
		PolicyStore: testPolicyStore{},
		PolicyAuthorize: func(*http.Request, string, string) (string, error) {
			return "admin-a", nil
		},
		ManagementPins: []string{hex.EncodeToString(sum[:])},
		GatewayBackend: nativeGatewayBackendStub{},
		PublicOrigin:   "https://identity.example.invalid",
	}
}

// TestInstallNarrowPorts 验证窄端口接入点缺项失败关闭、齐备时接通两处装配。
func TestInstallNarrowPorts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*NarrowPorts)
		want   bool
	}{
		{"齐备窄端口", func(*NarrowPorts) {}, true},
		{"缺策略存储", func(p *NarrowPorts) { p.PolicyStore = nil }, false},
		{"缺授权回调", func(p *NarrowPorts) { p.PolicyAuthorize = nil }, false},
		{"缺管理固定值", func(p *NarrowPorts) { p.ManagementPins = nil }, false},
		{"缺网关后端", func(p *NarrowPorts) { p.GatewayBackend = nil }, false},
		{"缺公开来源", func(p *NarrowPorts) { p.PublicOrigin = "" }, false},
		{"空窄端口集合", func(p *NarrowPorts) { *p = NarrowPorts{} }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ports := completePorts()
			tc.mutate(&ports)
			opts := &identity.Options{}
			err := installNarrowPorts(opts, ports)
			if !tc.want {
				code, _, ok := specconst.CodeOf(err)
				if !ok || code != specconst.CodeManagedConfigError {
					t.Fatalf("缺项应带已登记码失败关闭：%v", err)
				}
				if len(opts.Operations) != 0 {
					t.Fatal("失败关闭时不得留下半装配操作")
				}
				return
			}
			if err != nil {
				t.Fatalf("齐备窄端口应装配成功：%v", err)
			}
			for _, operation := range []string{identity.GetAuthPolicyOperation,
				identity.PutAuthPolicyOperation, identity.ExchangeNativeGatewayTokenOp} {
				if opts.Operations[operation] == nil {
					t.Fatalf("窄端口操作 %s 未接通", operation)
				}
			}
			if opts.Internal == nil {
				t.Fatal("策略管理判权器未接通")
			}
		})
	}
}
