package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDTA-01／IDTA-07 的表驱动反例：唯一个人租户、企业连接、环境与跨租户隔离。

// tenantScopeFixture 给出本环境内一份完整可信边界，供各用例按需删改。
func tenantScopeFixture() TenantBoundary {
	return TenantBoundary{Mode: ModeProduction, Environment: "prod-a",
		PersonalTenant: "personal-1", Tenant: "corp-1", Purpose: purposeEnterprise,
		VerifiedEnterpriseConnections: 1, ConnectionEnvironment: "prod-a",
		DirectoryMemberVerified: true}
}

func TestTenantBoundaryCounterexamples(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*TenantBoundary)
		want   int
	}{
		{"合规企业租户", func(*TenantBoundary) {}, specconst.CodeSuccess},
		{"合规个人租户", func(b *TenantBoundary) {
			b.Tenant, b.Purpose = b.PersonalTenant, purposePersonal
		}, specconst.CodeSuccess},
		{"第二个个人租户", func(b *TenantBoundary) {
			b.Purpose = purposePersonal
		}, specconst.CodeForbidden},
		{"企业租户无已核验连接", func(b *TenantBoundary) {
			b.VerifiedEnterpriseConnections = 0
		}, specconst.CodeStateConflict},
		{"企业租户无成员证据", func(b *TenantBoundary) {
			b.DirectoryMemberVerified = false
		}, specconst.CodeStateConflict},
		{"跨环境连接", func(b *TenantBoundary) {
			b.ConnectionEnvironment = "prod-b"
		}, specconst.CodeForbidden},
		{"隔离联调进入生产", func(b *TenantBoundary) {
			b.Purpose = purposeIsolated
		}, specconst.CodeForbidden},
		{"隔离联调仅作试点用途", func(b *TenantBoundary) {
			b.Mode, b.Purpose = ModePilot, purposeIsolated
		}, specconst.CodeSuccess},
		{"未登记用途", func(b *TenantBoundary) {
			b.Purpose = "unknown"
		}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			boundary := tenantScopeFixture()
			tc.mutate(&boundary)
			if got := ValidateTenantBoundary(boundary); got != tc.want {
				t.Fatalf("租户边界返回 %d，期望 %d", got, tc.want)
			}
		})
	}
	t.Run("组合根拒绝无企业连接的装配", func(t *testing.T) {
		cfg := Load(ModeProduction, getter(productionEnv()))
		cfg.DirectoryConn = ""
		err := validateTenants(cfg)
		assertCoded(t, err, specconst.CodeStateConflict)
	})
}

func TestCrossTenantAndConnectionIsolation(t *testing.T) {
	cases := []struct {
		name, actor, target, connectionEnv string
		want                               int
	}{
		{"同租户同环境", "tenant-a", "tenant-a", "prod-a", specconst.CodeSuccess},
		{"跨租户策略读取", "tenant-a", "tenant-b", "prod-a", specconst.CodeNotFound},
		{"跨环境连接", "tenant-a", "tenant-a", "prod-b", specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			access := ValidatePolicyAccess(tc.actor, tc.target)
			connection := ValidateConnectionScope("prod-a", tc.connectionEnv)
			got := specconst.CodeSuccess
			for _, code := range []int{access, connection} {
				if code != specconst.CodeSuccess {
					got = code
					break
				}
			}
			if got != tc.want {
				t.Fatalf("隔离判定 %d，期望 %d", got, tc.want)
			}
		})
	}
	t.Run("六层隔离清单", func(t *testing.T) {
		layers := IsolationLayers()
		want := []string{"audience", "tenant", "environment", "subject", "session_or_task", "target"}
		for i := range want {
			if layers[i] != want[i] {
				t.Fatalf("隔离层不符：%v", layers)
			}
		}
	})
}

// TestTenantHintOnlyFilters 验证 tenant_hint 只筛选展示、connection_id 只作路由引用。
func TestTenantHintOnlyFilters(t *testing.T) {
	handler := identity.NewHandler(identity.Options{
		LoginProviders: []identity.LoginProvider{
			{TenantID: "tenant-a", ConnectionID: "conn-a", Provider: "wecom", DisplayName: "A"},
			{TenantID: "tenant-b", ConnectionID: "conn-b", Provider: "wecom", DisplayName: "B"},
		},
	})
	cases := []struct {
		name, query  string
		wantCode     int
		wantA, wantB bool
	}{
		{"无筛选", "", http.StatusOK, true, true},
		{"筛选租户 A", "?tenant_hint=tenant-a", http.StatusOK, true, false},
		{"筛选租户 B", "?tenant_hint=tenant-b", http.StatusOK, false, true},
		{"重复筛选参数", "?tenant_hint=tenant-a&tenant_hint=tenant-b", 400, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
				identity.Public+"/login-providers"+tc.query, nil))
			if recorder.Code != tc.wantCode {
				t.Fatalf("展示筛选返回 %d，期望 %d", recorder.Code, tc.wantCode)
			}
			if tc.wantCode != http.StatusOK {
				return
			}
			body := recorder.Body.String()
			// 筛选不得变成租户证明或改变连接标识的路由引用语义。
			if strings.Contains(body, `"connection_id":"tenant-a"`) ||
				strings.Contains(body, `"connection_id":"tenant-b"`) {
				t.Fatal("连接标识被租户提示改写")
			}
			if strings.Contains(body, `"display_name":"A"`) != tc.wantA ||
				strings.Contains(body, `"display_name":"B"`) != tc.wantB {
				t.Fatalf("筛选结果不符：%s", body)
			}
		})
	}
}
