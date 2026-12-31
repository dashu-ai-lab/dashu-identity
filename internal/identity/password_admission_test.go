package identity

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDTA-04 的表驱动反例：租户前置核验、四类统一失败、四维限流与密码脱敏。
// 正式处理器只作窄端口与线规判定，真实联库的 Argon2id 与失败锁定见静态断言。

const passwordFixture = "correct-password-value"

// passwordDevice 给出符合 PKCE challenge 格式的已核验设备指纹。
func passwordDevice() string {
	sum := sha256.Sum256([]byte("device-a"))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type passwordVerifierStub struct {
	proof SessionProof
	err   error
}

func (v passwordVerifierStub) VerifySessionExchange(
	context.Context, string, string, string) (SessionProof, error) {
	return v.proof, v.err
}

type passwordStoreStub struct {
	calls   int
	err     error
	session PlatformSession
}

func (s *passwordStoreStub) AuthenticatePassword(
	_ context.Context, _ PasswordLoginInput) (PlatformSession, error) {
	s.calls++
	if s.err != nil {
		return PlatformSession{}, s.err
	}
	return s.session, nil
}

type passwordLimiterStub struct {
	calls  int
	scopes []PasswordRateScope
	err    error
}

func (l *passwordLimiterStub) AdmitPasswordAttempt(
	_ context.Context, scope PasswordRateScope) error {
	l.calls++
	l.scopes = append(l.scopes, scope)
	return l.err
}

// passwordAdmissionFixture 装配一份齐备的正式入口依赖，供子类按需改写。
func passwordAdmissionFixture() (PasswordAdmission, *passwordStoreStub, *passwordLimiterStub) {
	now := time.Now()
	store := &passwordStoreStub{session: PlatformSession{
		SessionID: "session-a", AccessToken: "access-a", RefreshToken: "refresh-a",
		TokenType: "Bearer", AccessExpiresAt: now.Add(time.Minute),
		RefreshExpiresAt: now.Add(time.Hour), SessionExpiresAt: now.Add(24 * time.Hour),
	}}
	limiter := &passwordLimiterStub{}
	return PasswordAdmission{
		Scope: PasswordAdmissionScope{Environment: "env-a", PersonalTenant: "tenant-a",
			LocalAccountEnabled: true},
		Store: store, Limiter: limiter,
		Verifier: passwordVerifierStub{proof: SessionProof{KeyThumbprint: passwordDevice(),
			ProofID: "proof-a", ReplayUntil: now.Add(time.Hour)}},
		Source:       func(*http.Request) string { return "source-a" },
		PublicOrigin: "https://identity.example.invalid",
	}, store, limiter
}

// passwordBody 是正式入口唯一允许的三字段报文。
func passwordBody() string {
	return `{"tenant_id":"tenant-a","account":"account-a","password":"` + passwordFixture + `"}`
}

func passwordRequest(body string, mutate func(*http.Request)) *http.Request {
	r := httptest.NewRequest(http.MethodPost, Public+"/password-sessions", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "password-key-000001")
	r.Header.Set("DPoP", "proof-value")
	if mutate != nil {
		mutate(r)
	}
	return r
}

// passwordEnvelope 是三字段失败信封的解码结构。
type passwordEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// TestValidatePasswordTenant 验证企业租户、入口未启用与非法作用域的登记码。
func TestValidatePasswordTenant(t *testing.T) {
	scope := PasswordAdmissionScope{Environment: "env-a", PersonalTenant: "tenant-a",
		LocalAccountEnabled: true}
	cases := []struct {
		name   string
		mutate func(*PasswordAdmissionScope)
		tenant string
		want   int
	}{
		{"默认个人租户", func(*PasswordAdmissionScope) {}, "tenant-a", specconst.CodeSuccess},
		{"企业租户", func(*PasswordAdmissionScope) {}, "tenant-b", specconst.CodeForbidden},
		{"入口未启用", func(s *PasswordAdmissionScope) { s.LocalAccountEnabled = false },
			"tenant-a", specconst.CodeUnauthenticated},
		{"缺环境", func(s *PasswordAdmissionScope) { s.Environment = "" },
			"tenant-a", specconst.CodeInvalidParameter},
		{"非法租户标识", func(*PasswordAdmissionScope) {}, "tenant bad",
			specconst.CodeInvalidParameter},
		{"空租户", func(*PasswordAdmissionScope) {}, "", specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local := scope
			tc.mutate(&local)
			if got := ValidatePasswordTenant(local, tc.tenant); got != tc.want {
				t.Fatalf("租户前置核验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// passwordCase 描述一次正式密码登录的输入与期望副作用。
type passwordCase struct {
	name, body     string
	mutate         func(*http.Request)
	apply          func(*PasswordAdmission)
	storeErr       error
	limiterErr     error
	wantStatus     int
	wantCode       int
	wantStoreCalls int
	wantLimitCalls int
	wantUnified    bool
}

// passwordCases 给出正式入口的正常、统一失败与越权反例清单。
func passwordCases() []passwordCase {
	return []passwordCase{
		{name: "成功签发七字段会话", body: passwordBody(),
			wantStatus: 200, wantCode: specconst.CodeSuccess, wantStoreCalls: 1, wantLimitCalls: 1},
		{name: "企业租户", body: strings.Replace(passwordBody(), "tenant-a", "tenant-b", 1),
			wantStatus: 403, wantCode: specconst.CodeForbidden},
		{name: "入口未启用", body: passwordBody(),
			apply:      func(a *PasswordAdmission) { a.Scope.LocalAccountEnabled = false },
			wantStatus: 401, wantCode: specconst.CodeUnauthenticated, wantUnified: true},
		{name: "越权 employee_id", body: strings.Replace(passwordBody(), `"account"`,
			`"employee_id":"emp-a","account"`, 1),
			wantStatus: 400, wantCode: specconst.CodeInvalidStructure},
		{name: "越权 provider_subject_id", body: strings.Replace(passwordBody(), `"account"`,
			`"provider_subject_id":"sub-a","account"`, 1),
			wantStatus: 400, wantCode: specconst.CodeInvalidStructure},
		{name: "重复键", body: strings.Replace(passwordBody(), `"account":"account-a"`,
			`"account":"account-a","account":"account-a"`, 1),
			wantStatus: 400, wantCode: specconst.CodeInvalidStructure},
		{name: "查询串", body: passwordBody(),
			mutate:     func(r *http.Request) { r.URL.RawQuery = "tenant_hint=tenant-a" },
			wantStatus: 400, wantCode: specconst.CodeInvalidStructure},
		{name: "缺 DPoP", body: passwordBody(),
			mutate:     func(r *http.Request) { r.Header.Del("DPoP") },
			wantStatus: 400, wantCode: specconst.CodeInvalidStructure},
		{name: "账号不存在", body: passwordBody(), storeErr: ErrCredentialInvalid,
			wantStatus: 401, wantCode: specconst.CodeUnauthenticated,
			wantStoreCalls: 1, wantLimitCalls: 1, wantUnified: true},
		{name: "密码错误", body: passwordBody(), storeErr: ErrNotFound,
			wantStatus: 401, wantCode: specconst.CodeUnauthenticated,
			wantStoreCalls: 1, wantLimitCalls: 1, wantUnified: true},
		{name: "账号停用", body: passwordBody(), storeErr: ErrIdentityDenied,
			wantStatus: 401, wantCode: specconst.CodeUnauthenticated,
			wantStoreCalls: 1, wantLimitCalls: 1, wantUnified: true},
		{name: "四维限流", body: passwordBody(), limiterErr: specconst.Fail(
			specconst.CodeRateLimit, "", errors.New("四维漏斗超限")),
			wantStatus: 429, wantCode: specconst.CodeRateLimit, wantLimitCalls: 1},
		{name: "裸存储故障", body: passwordBody(), storeErr: errors.New("未带码存储故障"),
			wantStatus: 503, wantCode: specconst.CodeAuthorizationDown,
			wantStoreCalls: 1, wantLimitCalls: 1},
		{name: "追踪头携带密码", body: passwordBody(),
			mutate:     func(r *http.Request) { r.Header.Set("tracestate", passwordFixture) },
			wantStatus: 503, wantCode: specconst.CodeAuthorizationDown},
		{name: "来源不可信", body: passwordBody(),
			apply: func(a *PasswordAdmission) {
				a.Source = func(*http.Request) string { return "bad source" }
			}, wantStatus: 503, wantCode: specconst.CodeAuthorizationDown},
	}
}

// TestPasswordAdmissionFailures 验证四类统一失败、越权字段拒绝与限流语义。
func TestPasswordAdmissionFailures(t *testing.T) {
	unified := ""
	for _, tc := range passwordCases() {
		t.Run(tc.name, func(t *testing.T) {
			runPasswordCase(t, tc, &unified)
		})
	}
}

// runPasswordCase 执行单个反例并核对信封、副作用与脱敏结论。
func runPasswordCase(t *testing.T, tc passwordCase, unified *string) {
	t.Helper()
	deps, store, limiter := passwordAdmissionFixture()
	if tc.apply != nil {
		tc.apply(&deps)
	}
	store.err, limiter.err = tc.storeErr, tc.limiterErr
	handler, err := NewPasswordAdmissionHandler(deps)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, passwordRequest(tc.body, tc.mutate))
	var envelope passwordEnvelope
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("响应不是三字段信封：%s", recorder.Body.String())
	}
	if recorder.Code != tc.wantStatus || envelope.Code != tc.wantCode ||
		store.calls != tc.wantStoreCalls || limiter.calls != tc.wantLimitCalls {
		t.Fatalf("准入判定不符：HTTP %d code=%d 存储=%d 限流=%d，期望 HTTP %d code=%d 存储=%d 限流=%d",
			recorder.Code, envelope.Code, store.calls, limiter.calls,
			tc.wantStatus, tc.wantCode, tc.wantStoreCalls, tc.wantLimitCalls)
	}
	wantMessage := specconst.RegisteredCodes()[tc.wantCode]
	if tc.wantCode == specconst.CodeSuccess {
		wantMessage = specconst.MessageSuccess
	}
	if envelope.Message != wantMessage {
		t.Fatalf("描述不取登记表：%q，期望 %q", envelope.Message, wantMessage)
	}
	if tc.wantCode != specconst.CodeSuccess && string(envelope.Data) != "null" {
		t.Fatal("失败信封 data 必须为 null")
	}
	// 密码不得进入响应正文、响应头或追踪属性。
	if strings.Contains(recorder.Body.String(), passwordFixture) ||
		strings.Contains(recorder.Header().Get("tracestate"), passwordFixture) {
		t.Fatal("密码进入响应或追踪属性")
	}
	if tc.wantUnified {
		// 四类统一失败的码与描述必须逐字节一致。
		signature := strconv.Itoa(envelope.Code) + "|" + envelope.Message
		if *unified == "" {
			*unified = signature
		} else if *unified != signature {
			t.Fatalf("统一失败语义被分化：%q vs %q", *unified, signature)
		}
	}
	if tc.wantStatus == http.StatusOK {
		checkPasswordSession(t, envelope.Data, limiter.scopes)
	}
}

// checkPasswordSession 核对七字段会话结果与四维限流作用域。
func checkPasswordSession(t *testing.T, data json.RawMessage, scopes []PasswordRateScope) {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil || len(fields) != 7 {
		t.Fatalf("会话结果不是七字段：%s", data)
	}
	for _, name := range []string{"employee_id", "tenant_id", "password", "account"} {
		t.Run("无越权字段"+name, func(t *testing.T) {
			if _, exists := fields[name]; exists {
				t.Fatalf("会话结果出现越权字段 %s", name)
			}
		})
	}
	if len(scopes) != 1 || scopes[0].Device != passwordDevice() ||
		scopes[0].Source != "source-a" || scopes[0].Account != "account-a" ||
		scopes[0].Tenant != "tenant-a" {
		t.Fatalf("四维限流作用域不符：%+v", scopes)
	}
}
