package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 生产组合根的固定输入集中声明；证书路径借用仓内普通文件，不写 .pem 夹具。
const (
	testServicePin   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPrimaryDSN   = "postgres://primary_role@127.0.0.1:5432/identity"
	testDirectoryDSN = "postgres://directory_role@127.0.0.1:5432/identity"
)

// productionEnv 给出一份逐项齐备的生产配置，供表驱动用例按需删改。
func productionEnv() map[string]string {
	// 装配阶段只核对文件存在性与普通文件类型，因此复用仓内已有文件即可。
	mounted := filepath.Join("..", "..", "go.mod")
	return map[string]string{
		envEnvironment: "prod-a", envPersonalTenant: "personal-1",
		envTenantIDs: "personal-1,corp-1", envAuthPolicy: "policy-ref",
		envDirectoryURL: "https://directory.internal", envDirectoryConn: "conn-1",
		envCABundle: mounted, envTLSCert: mounted, envTLSKey: mounted,
		envServicePins: "governance=" + testServicePin,
		envSecretRef:   "secret-ref", envPrimaryDSN: testPrimaryDSN,
		envDirectoryDSN: testDirectoryDSN,
	}
}

// getter 把配置表转成可注入的取环境函数，避免测试改写进程环境。
func getter(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

// assertCoded 核对带码错误：编号已登记、描述与登记表一致、原因链存在且只作诊断。
func assertCoded(t *testing.T, err error, wantCode int) {
	t.Helper()
	if err == nil {
		t.Fatal("期望拒绝启动，实际返回 nil")
	}
	code, message, ok := specconst.CodeOf(err)
	registered, found := specconst.RegisteredCodes()[code]
	if !ok || !found {
		t.Fatalf("错误未携带已登记码：ok=%t code=%d", ok, code)
	}
	if code != wantCode || message != registered {
		t.Fatalf("码或描述不匹配：code=%d message=%q want=%d/%q", code, message, wantCode, registered)
	}
	if !strings.HasPrefix(err.Error(), message) && !strings.Contains(err.Error(), message) {
		t.Fatalf("错误文本未包含可安全展示描述：%q", err.Error())
	}
	if errors.Unwrap(err) == nil {
		t.Fatal("原因链缺失，无法排障")
	}
}

// TestValidateProductionMissingConfig 逐项验证缺必需配置时带已登记码拒绝启动。
func TestValidateProductionMissingConfig(t *testing.T) {
	for _, key := range requiredConfig {
		t.Run("缺少 "+key, func(t *testing.T) {
			values := productionEnv()
			delete(values, key)
			cfg := Load(ModeProduction, getter(values))
			if cfg.Mode != ModeProduction {
				t.Fatalf("配置加载擅自回落试点：%q", cfg.Mode)
			}
			err := Validate(cfg)
			assertCoded(t, err, specconst.CodeManagedConfigError)
			if !strings.Contains(errors.Unwrap(err).Error(), key) {
				t.Fatalf("原因链未指向缺项 %s：%v", key, errors.Unwrap(err))
			}
			// 组合根入口与可分面命令同样在校验阶段失败关闭，不进入装配或监听。
			rootErr := runProductionRoot(context.Background(), "127.0.0.1:0", ModeProduction,
				false, false, getter(values))
			assertCoded(t, rootErr, specconst.CodeManagedConfigError)
			facetErr := runProductionRoot(context.Background(), "127.0.0.1:0", ModeProduction,
				true, false, getter(values))
			assertCoded(t, facetErr, specconst.CodeManagedConfigError)
		})
	}
}

// TestValidateProductionFences 验证证书 pin、租户与 DSN 角色围栏的失败关闭判定。
func TestValidateProductionFences(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(map[string]string)
		wantCode int
	}{
		{"证书固定值格式不合法", func(v map[string]string) { v[envServicePins] = "governance=short" },
			specconst.CodeManagedConfigError},
		{"证书固定值缺服务名", func(v map[string]string) { v[envServicePins] = "=" + testServicePin },
			specconst.CodeManagedConfigError},
		{"默认个人租户标识不合法", func(v map[string]string) { v[envPersonalTenant] = "含空格 的标识" },
			specconst.CodeManagedConfigError},
		{"租户清单重复", func(v map[string]string) { v[envTenantIDs] = "personal-1,personal-1" },
			specconst.CodeManagedConfigError},
		{"默认个人租户不在清单", func(v map[string]string) { v[envTenantIDs] = "corp-1,corp-2" },
			specconst.CodeManagedConfigError},
		{"DSN 角色共用", func(v map[string]string) { v[envDirectoryDSN] = testPrimaryDSN },
			specconst.CodeRequiredDatabaseDown},
		{"DSN 解析失败", func(v map[string]string) { v[envPrimaryDSN] = "not-a-dsn:///" },
			specconst.CodeRequiredDatabaseDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := productionEnv()
			tc.mutate(values)
			assertCoded(t, Validate(Load(ModeProduction, getter(values))), tc.wantCode)
		})
	}
}

// TestProductionFacets 验证两个可分面命令只做校验、不注册试点或候选装配。
func TestProductionFacets(t *testing.T) {
	cases := []struct {
		name          string
		checkConfig   bool
		checkAssembly bool
	}{
		{"仅配置分面", true, false},
		{"仅装配分面", false, true},
		{"两分面同时请求", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runProductionRoot(context.Background(), "127.0.0.1:0", ModeProduction,
				tc.checkConfig, tc.checkAssembly, getter(productionEnv()))
			if err != nil {
				t.Fatalf("分面校验失败：%v", err)
			}
		})
	}
}

// TestProductionRootNoPilotFallback 验证未知模式与试点配置都不能进入生产装配。
func TestProductionRootNoPilotFallback(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{"未知模式", "staging"},
		{"试点模式", ModePilot},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := productionEnv()
			getenv := getter(values)
			if tc.mode == ModePilot {
				// 试点模式保持原有默认关闭行为，不套用生产必需项校验。
				if err := Validate(Load(tc.mode, getenv)); err != nil {
					t.Fatalf("试点校验行为被改变：%v", err)
				}
			} else {
				assertCoded(t, Validate(Load(tc.mode, getenv)), specconst.CodeManagedConfigError)
			}
			cfg := Load(tc.mode, getenv)
			_, err := assemble(cfg, NarrowPorts{})
			assertCoded(t, err, specconst.CodeManagedConfigError)
			// 试点或未知模式请求可分面校验时同样失败关闭，不给假的校验绿灯。
			rootErr := runProductionRoot(context.Background(), "127.0.0.1:0", tc.mode,
				true, false, getenv)
			assertCoded(t, rootErr, specconst.CodeManagedConfigError)
		})
	}
}

// TestAssembleInstallsNoFixtures 验证生产装配结果不含内存 fixture、试点适配器或静态令牌。
func TestAssembleInstallsNoFixtures(t *testing.T) {
	cfg := Load(ModeProduction, getter(productionEnv()))
	opts, err := assemble(cfg, NarrowPorts{})
	if err != nil {
		t.Fatalf("生产装配应成功：%v", err)
	}
	checks := []struct {
		name    string
		present bool
	}{
		{"内部操作注册表", len(opts.Operations) != 0},
		{"内部服务判权器", opts.Internal != nil},
		{"登录提供方清单", len(opts.LoginProviders) != 0},
		{"登录可用性适配器", opts.LoginProviderAvailable != nil},
		{"工作流签发端点", opts.WorkflowIssue != nil},
		{"网关兑换端点", opts.WorkflowExchange != nil},
		{"网关验真端点", opts.GatewayVerification != nil},
		{"厂商连接授权回调", opts.VendorAllowed != nil},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			if tc.present {
				t.Fatal("生产装配注入了未登记的试点或内存适配器")
			}
		})
	}
	if cfg.SecretRef != "secret-ref" || len(cfg.ServicePins) != 1 || len(cfg.DSNs) != 2 {
		t.Fatal("装配过程改写了引用、固定值或 DSN 角色围栏")
	}
}
