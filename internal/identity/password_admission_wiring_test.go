package identity

import (
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 4.4 的静态接线断言：固定成本材料、同成本虚拟校验、四维漏斗与密码脱敏。
// 真实联库 Argon2id 容量与锁定压测仍按 docs/fixture-blockers.md 登记为阻塞。

// passwordSource 读取仓内源码，供逐项静态核对。
func passwordSource(t *testing.T, parts ...string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(append([]string{".."}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// TestPasswordRateDimensions 验证四维限流作用域与七字段会话结构体。
func TestPasswordRateDimensions(t *testing.T) {
	rateType := reflect.TypeOf(PasswordRateScope{})
	sessionType := reflect.TypeOf(PlatformSession{})
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"四维限流作用域", rateType.NumField(), PasswordRateDimensions},
		{"七字段平台会话", sessionType.NumField(), 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("字段数 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	for index := 0; index < sessionType.NumField(); index++ {
		t.Run("会话字段"+sessionType.Field(index).Name, func(t *testing.T) {
			if sessionType.Field(index).Tag.Get("json") == "" {
				t.Fatal("会话字段缺少 json 标签")
			}
		})
	}
}

// TestPasswordTraceRedaction 验证追踪上下文、追踪属性与出站头不携带密码。
func TestPasswordTraceRedaction(t *testing.T) {
	cases := []struct {
		name   string
		trace  TraceContext
		header http.Header
		clean  bool
	}{
		{"干净上下文", TraceContext{Traceparent: "00-abcdef", Trusted: true}, http.Header{}, true},
		{"traceparent 携带密码", TraceContext{Traceparent: passwordFixture}, http.Header{}, false},
		{"tracestate 携带密码", TraceContext{Tracestate: "vendor=" + passwordFixture}, http.Header{}, false},
		{"追踪头携带密码", TraceContext{}, http.Header{"Tracestate": []string{passwordFixture}}, false},
		{"空密码", TraceContext{}, http.Header{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secret := passwordFixture
			if tc.name == "空密码" {
				secret = ""
			}
			if got := PasswordTraceClean(tc.trace, tc.header, secret); got != tc.clean {
				t.Fatalf("追踪脱敏判定 %t，期望 %t", got, tc.clean)
			}
		})
	}
	outbound := []struct {
		name   string
		header http.Header
		clean  bool
	}{
		{"干净出站头", http.Header{"Content-Type": []string{"application/json"}}, true},
		{"自定义头携带密码", http.Header{"X-Diagnostic": []string{passwordFixture}}, false},
	}
	for _, tc := range outbound {
		t.Run(tc.name, func(t *testing.T) {
			if got := PasswordOutboundClean(tc.header, passwordFixture); got != tc.clean {
				t.Fatalf("出站脱敏判定 %t，期望 %t", got, tc.clean)
			}
		})
	}
}

// TestPasswordCredentialWiring 断言固定成本 Argon2id 与权威列元数据一致。
func TestPasswordCredentialWiring(t *testing.T) {
	credential := passwordSource(t, "..", "internal", "identity", "password_credential.go")
	account := passwordSource(t, "pgstore", "password_account.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"固定 PHC 成本", credential, "$argon2id$v=19$m=65536,t=3,p=1$", true},
		{"固定成本参数登记", credential, "PasswordCredentialParameters", true},
		{"Argon2id 派生", credential, "argon2.IDKey(", true},
		{"拒绝存储自报成本", credential, "parsePasswordMaterial", true},
		{"算法列核对", account, "hash_algorithm='argon2id'", true},
		{"参数列核对", account, "hash_parameters=$3::jsonb", true},
		{"未知账号同成本校验", account, "s.dummyMaterial", true},
		{"账号行锁串行", account, "FOR UPDATE OF a", true},
		{"失败计数与锁定", account, "finishFailedPassword", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("凭据接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestPasswordRateAndLockWiring 断言四维漏斗与失败锁定参数的接线。
func TestPasswordRateAndLockWiring(t *testing.T) {
	sessions := passwordSource(t, "pgstore", "password_sessions.go")
	limiter := passwordSource(t, "pgstore", "password_rate_limit.go")
	admission := passwordSource(t, "..", "internal", "identity", "password_admission.go")
	pilot := passwordSource(t, "..", "internal", "identity", "password_login.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"租户漏斗", sessions, "passwordTenantRate", true},
		{"账号漏斗", sessions, "passwordAccountRate", true},
		{"并行派生上限", sessions, "passwordConcurrent", true},
		{"失败锁定阈值", sessions, "passwordLockThreshold", true},
		{"失败锁定时长", sessions, "passwordLockDuration", true},
		{"四维窄端口", limiter, "var _ identity.PasswordRateLimiter", true},
		{"租户维度", limiter, "password-tenant-rate/v1", true},
		{"账号维度", limiter, "password-account-rate/v1", true},
		{"设备维度", limiter, "password-device-rate/v1", true},
		{"来源维度", limiter, "password-source-rate/v1", true},
		{"限流登记码", limiter, "specconst.CodeRateLimit", true},
		{"限流额度独立提交", limiter, "tx.Commit()", true},
		{"租户前置核验", admission, "ValidatePasswordTenant", true},
		{"统一失败取码", admission, "UnifiedPasswordFailure", true},
		{"追踪脱敏", admission, "PasswordTraceClean", true},
		{"出站脱敏", admission, "PasswordOutboundClean", true},
		{"正式入口不写普通日志", admission, "log.Print", false},
		{"正式入口不输出密码诊断", admission, "fmt.Sprintf", false},
		{"试点入口不写普通日志", pilot, "log.Print", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("限流/锁定接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
	// 统一失败描述必须来自登记表，不按账号状态拼接文案。
	code, message := UnifiedPasswordFailure()
	if code != specconst.CodeUnauthenticated ||
		message != specconst.RegisteredCodes()[specconst.CodeUnauthenticated] {
		t.Fatal("统一失败描述不取登记表")
	}
}
