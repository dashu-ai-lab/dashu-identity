package identity

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDPS-01／IDPS-02 的表驱动反例：非法回环、重复授权读取、回调重放、
// 换码结果未知，以及状态机、回环短码与页面/监听不变量。
// 本期只作机制层模拟／隔离组件级证据，不启用企业登录来源。

const (
	loginTestRedirect = "http://127.0.0.1:4000/identity/callback"
	loginTestTx       = "lt_0001"
	loginTestClient   = "state_demo"
	loginTestDigest   = "state-digest-fixed-value"
	loginTestClaimRef = "claim-ref-0001"
	loginTestCodeTTL  = time.Minute
)

var loginTestNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func loginTestScope() LoginTransactionScope {
	return LoginTransactionScope{Environment: "prod", Tenant: "personal", ConnectionID: "corp-pilot"}
}

func loginTestInput() CreateInput {
	return CreateInput{
		ConnectionID: "corp-pilot", CodeChallenge: validChallenge,
		RedirectURI: loginTestRedirect, ClientState: loginTestClient,
	}
}

func loginTestFacts() LoginTransactionFacts {
	return LoginTransactionFacts{
		State: LoginCreated, ConnectionID: "corp-pilot",
		StateDigest: loginTestDigest, ClaimRef: loginTestClaimRef,
		ExpiresAt: loginTestNow.Add(10 * time.Minute),
	}
}

func loginTestDelivery() LoopbackDelivery {
	return LoopbackDelivery{
		RedirectURI: loginTestRedirect, TransactionID: loginTestTx,
		ExchangeCode: validChallenge, ClientState: loginTestClient,
		Page: LoopbackPage(), CodeIssuedAt: loginTestNow,
		CodeExpiresAt: loginTestNow.Add(loginTestCodeTTL), ListenerClosed: true,
	}
}

// TestObserveLoginState 断言试点小写状态与消费事实的只读映射。
func TestObserveLoginState(t *testing.T) {
	cases := []struct {
		name, status string
		consumed     bool
		want         LoginTransactionState
	}{
		{"创建", LoginStatusCreated, false, LoginCreated},
		{"回调处理中", LoginStatusProcessing, false, LoginCallbackProcessing},
		{"就绪", LoginStatusReady, false, LoginReady},
		{"已兑换", LoginStatusReady, true, LoginExchanged},
		{"创建与消费矛盾", LoginStatusCreated, true, LoginTransactionState("")},
		{"处理中与消费矛盾", LoginStatusProcessing, true, LoginTransactionState("")},
		{"未知状态", "unknown", false, LoginTransactionState("")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ObserveLoginState(tc.status, tc.consumed); got != tc.want {
				t.Fatalf("映射 %q，期望 %q", got, tc.want)
			}
		})
	}
}

// TestValidateLoginTransactionTransition 断言主链、旁路、跨段与终态复活。
func TestValidateLoginTransactionTransition(t *testing.T) {
	cases := []struct {
		name     string
		from, to LoginTransactionState
		want     int
	}{
		{"创建到回调处理", LoginCreated, LoginCallbackProcessing, specconst.CodeSuccess},
		{"创建到失败", LoginCreated, LoginFailed, specconst.CodeSuccess},
		{"创建到超时", LoginCreated, LoginExpired, specconst.CodeSuccess},
		{"处理中到就绪", LoginCallbackProcessing, LoginReady, specconst.CodeSuccess},
		{"处理中到失败", LoginCallbackProcessing, LoginFailed, specconst.CodeSuccess},
		{"处理中到超时", LoginCallbackProcessing, LoginExpired, specconst.CodeSuccess},
		{"就绪到已兑换", LoginReady, LoginExchanged, specconst.CodeSuccess},
		{"就绪到失败", LoginReady, LoginFailed, specconst.CodeSuccess},
		{"跨段到就绪", LoginCreated, LoginReady, specconst.CodeStateConflict},
		{"跨段到已兑换", LoginCallbackProcessing, LoginExchanged, specconst.CodeStateConflict},
		{"回退到处理中", LoginReady, LoginCallbackProcessing, specconst.CodeStateConflict},
		{"已兑换复活", LoginExchanged, LoginCreated, specconst.CodeStateConflict},
		{"失败复活", LoginFailed, LoginReady, specconst.CodeStateConflict},
		{"超时复活", LoginExpired, LoginReady, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateLoginTransactionTransition(tc.from, tc.to); got != tc.want {
				t.Fatalf("跃迁返回 %d，期望 %d", got, tc.want)
			}
		})
	}
	if !LoginTerminal(LoginExchanged) || !LoginTerminal(LoginFailed) ||
		!LoginTerminal(LoginExpired) || LoginTerminal(LoginReady) {
		t.Fatal("终态判定与主链不一致")
	}
}

// TestValidateLoginInitiationLoopback 断言非法回环地址不创建事务。
func TestValidateLoginInitiationLoopback(t *testing.T) {
	cases := []struct {
		name     string
		redirect string
		want     int
	}{
		{"精确回环地址", loginTestRedirect, specconst.CodeSuccess},
		{"域名地址", "http://localhost:4000/identity/callback", specconst.CodeInvalidParameter},
		{"系统端口", "http://127.0.0.1:80/identity/callback", specconst.CodeInvalidParameter},
		{"通配路径", "http://127.0.0.1:4000/identity/%63allback", specconst.CodeInvalidParameter},
		{"带查询", "http://127.0.0.1:4000/identity/callback?", specconst.CodeInvalidParameter},
		{"带片段", "http://127.0.0.1:4000/identity/callback#", specconst.CodeInvalidParameter},
		{"IPv6 回环", "http://[::1]:4000/identity/callback", specconst.CodeInvalidParameter},
		{"https 回环", "https://127.0.0.1:4000/identity/callback", specconst.CodeInvalidParameter},
		{"前导零端口", "http://127.0.0.1:04000/identity/callback", specconst.CodeInvalidParameter},
		{"端口越上界", "http://127.0.0.1:65536/identity/callback", specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := loginTestInput()
			in.RedirectURI = tc.redirect
			if got := ValidateLoginInitiation(in, false); got != tc.want {
				t.Fatalf("创建校验返回 %d，期望 %d", got, tc.want)
			}
			if tc.want != specconst.CodeSuccess &&
				specconst.StatusOf(tc.want) != specconst.StatusOf(specconst.CodeInvalidParameter) {
				t.Fatal("非法回环未按 400003 拒绝")
			}
		})
	}
}

// TestValidateLoginInitiationShape 断言 S256 挑战与设备指纹不作入管证明。
func TestValidateLoginInitiationShape(t *testing.T) {
	cases := []struct {
		name   string
		bound  bool
		mutate func(*CreateInput)
		want   int
	}{
		{"合法普通事务", false, nil, specconst.CodeSuccess},
		{"合法设备绑定事务", true, func(in *CreateInput) {
			in.DeviceThumbprint = validChallenge
		}, specconst.CodeSuccess},
		{"挑战格式非法", false, func(in *CreateInput) {
			in.CodeChallenge = validVerifier[:43] + "="
		}, specconst.CodeInvalidParameter},
		{"设备绑定缺指纹", true, nil, specconst.CodeInvalidParameter},
		{"连接标识非法", false, func(in *CreateInput) {
			in.ConnectionID = "../other"
		}, specconst.CodeInvalidParameter},
		{"关联值为空", false, func(in *CreateInput) {
			in.ClientState = ""
		}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := loginTestInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			if got := ValidateLoginInitiation(in, tc.bound); got != tc.want {
				t.Fatalf("形状校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
	if typ := reflect.TypeOf(CreateInput{}); typ.NumField() != 5 {
		t.Fatal("创建输入不得新增设备入管或自报断言字段")
	}
}

// TestValidateAuthorizationReadRepeated 断言重复读取授权入口不消费事务。
func TestValidateAuthorizationReadRepeated(t *testing.T) {
	facts := loginTestFacts()
	facts.ClaimRef = ""
	for read := 1; read <= 2; read++ {
		t.Run("第"+string(rune('0'+read))+"次读取", func(t *testing.T) {
			if got := ValidateAuthorizationRead(facts, LoginRedirectStatus,
				ReferrerPolicyNoRefer); got != specconst.CodeSuccess {
				t.Fatalf("授权读取返回 %d", got)
			}
			if facts.State != LoginCreated || !facts.ConsumedAt.IsZero() || facts.ClaimRef != "" {
				t.Fatal("授权读取消费了事务或换码")
			}
		})
	}
	cases := []struct {
		name   string
		mutate func(*LoginTransactionFacts)
		status int
		policy string
		want   int
	}{
		{"非 302 跳转", nil, 200, ReferrerPolicyNoRefer, specconst.CodeStateConflict},
		{"缺 no-referrer", nil, LoginRedirectStatus, "origin", specconst.CodeStateConflict},
		{"已消费", func(f *LoginTransactionFacts) {
			f.ConsumedAt = loginTestNow
		}, LoginRedirectStatus, ReferrerPolicyNoRefer, specconst.CodeStateConflict},
		{"已占有", func(f *LoginTransactionFacts) {
			f.ClaimRef = loginTestClaimRef
		}, LoginRedirectStatus, ReferrerPolicyNoRefer, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := loginTestFacts()
			f.ClaimRef = ""
			if tc.mutate != nil {
				tc.mutate(&f)
			}
			if got := ValidateAuthorizationRead(f, tc.status, tc.policy); got != tc.want {
				t.Fatalf("授权读取返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateCallbackClaimReplay 断言同一连接的回调重放只占有一次。
func TestValidateCallbackClaimReplay(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*LoginTransactionFacts, *LoginTransactionScope)
		digest string
		now    time.Time
		want   int
	}{
		{"首次占有", nil, loginTestDigest, loginTestNow, specconst.CodeSuccess},
		{"重复回调", func(f *LoginTransactionFacts, _ *LoginTransactionScope) {
			f.State = LoginCallbackProcessing
		}, loginTestDigest, loginTestNow, specconst.CodeStateConflict},
		{"已就绪回调", func(f *LoginTransactionFacts, _ *LoginTransactionScope) {
			f.State = LoginReady
		}, loginTestDigest, loginTestNow, specconst.CodeStateConflict},
		{"终态回调", func(f *LoginTransactionFacts, _ *LoginTransactionScope) {
			f.State = LoginExpired
		}, loginTestDigest, loginTestNow, specconst.CodeStateConflict},
		{"事务超时", func(_ *LoginTransactionFacts, _ *LoginTransactionScope) {
		}, loginTestDigest, loginTestNow.Add(11 * time.Minute), specconst.CodeExpiredCredential},
		{"state 绑定不符", nil, "other-state-digest", loginTestNow, specconst.CodeForbidden},
		{"连接错配", func(f *LoginTransactionFacts, _ *LoginTransactionScope) {
			f.ConnectionID = "other-connection"
		}, loginTestDigest, loginTestNow, specconst.CodeNotFound},
		{"作用域非法", func(_ *LoginTransactionFacts, s *LoginTransactionScope) {
			s.Environment = ""
		}, loginTestDigest, loginTestNow, specconst.CodeNotFound},
		{"缺 claim 引用", func(f *LoginTransactionFacts, _ *LoginTransactionScope) {
			f.ClaimRef = ""
		}, loginTestDigest, loginTestNow, specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts, scope := loginTestFacts(), loginTestScope()
			if tc.mutate != nil {
				tc.mutate(&facts, &scope)
			}
			if got := ValidateCallbackClaim(facts, scope, tc.digest, tc.now); got != tc.want {
				t.Fatalf("占有校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestDecideExchangeResult 断言换码结果未知与终态事务失败关闭。
func TestDecideExchangeResult(t *testing.T) {
	cases := []struct {
		name   string
		known  bool
		mutate func(*LoginTransactionFacts)
		now    time.Time
		want   int
		issue  bool
	}{
		{"结果已知且处理中", true, func(f *LoginTransactionFacts) {
			f.State = LoginCallbackProcessing
		}, loginTestNow, specconst.CodeSuccess, true},
		{"换码结果未知", false, func(f *LoginTransactionFacts) {
			f.State = LoginCallbackProcessing
		}, loginTestNow, specconst.CodeAuthorizationDown, false},
		{"事务已失败", true, func(f *LoginTransactionFacts) {
			f.State = LoginFailed
		}, loginTestNow, specconst.CodeStateConflict, false},
		{"事务已超时", true, func(f *LoginTransactionFacts) {
			f.State = LoginExpired
		}, loginTestNow, specconst.CodeStateConflict, false},
		{"事务已兑换", true, func(f *LoginTransactionFacts) {
			f.State = LoginExchanged
		}, loginTestNow, specconst.CodeStateConflict, false},
		{"换码期间事务过期", true, func(f *LoginTransactionFacts) {
			f.State = LoginCallbackProcessing
		}, loginTestNow.Add(11 * time.Minute), specconst.CodeStateConflict, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := loginTestFacts()
			if tc.mutate != nil {
				tc.mutate(&facts)
			}
			decision, code := DecideExchangeResult(facts, tc.known, tc.now)
			if code != tc.want || decision.IssueCode != tc.issue {
				t.Fatalf("换码处置码=%d 发码=%t，期望 %d/%t",
					code, decision.IssueCode, tc.want, tc.issue)
			}
			if decision.ReuseUpstreamCode {
				t.Fatal("上游授权码不得复用")
			}
			if decision.IssueCode && (decision.Terminal || decision.State != LoginReady) {
				t.Fatal("发码结论不得同时按终态处理")
			}
			if !decision.IssueCode && (!decision.Terminal || decision.State != LoginFailed) {
				t.Fatal("拒绝结论必须按 FAILED 终态处理")
			}
		})
	}
}

// TestValidateLoopbackQuery 断言回环只传三类参数且不带上游授权码。
func TestValidateLoopbackQuery(t *testing.T) {
	base := func() url.Values {
		return url.Values{
			"login_transaction_id": {loginTestTx},
			"exchange_code":        {validChallenge},
			"client_state":         {loginTestClient},
		}
	}
	cases := []struct {
		name   string
		mutate func(url.Values)
		want   int
	}{
		{"三类参数", nil, specconst.CodeSuccess},
		{"多上游授权码", func(v url.Values) { v.Set("provider_code", "upstream") }, specconst.CodeInvalidStructure},
		{"缺短码", func(v url.Values) { v.Del("exchange_code") }, specconst.CodeInvalidStructure},
		{"重复事务标识", func(v url.Values) {
			v["login_transaction_id"] = []string{loginTestTx, loginTestTx}
		}, specconst.CodeMissingParameter},
		{"短码格式非法", func(v url.Values) { v.Set("exchange_code", "short") }, specconst.CodeInvalidParameter},
		{"事务标识非法", func(v url.Values) { v.Set("login_transaction_id", "..") }, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := base()
			if tc.mutate != nil {
				tc.mutate(values)
			}
			if got := ValidateLoopbackQuery(values); got != tc.want {
				t.Fatalf("回环参数返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateLoopbackPage 断言回环页面不加载任何外部资源。
func TestValidateLoopbackPage(t *testing.T) {
	cases := []struct {
		name, page string
		want       int
	}{
		{"登记静态页面", LoopbackPage(), specconst.CodeSuccess},
		{"远程脚本", `<script src="https://cdn.example.invalid/a.js"></script>`,
			specconst.CodeInvalidStructure},
		{"外部样式", `<link href="https://cdn.example.invalid/a.css">`, specconst.CodeInvalidStructure},
		{"远程图片", `<img src="//cdn.example.invalid/a.png">`, specconst.CodeInvalidStructure},
		{"CSS 导入", `<style>@import url(https://cdn.example.invalid/a.css);</style>`,
			specconst.CodeInvalidStructure},
		{"空页面", "  ", specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateLoopbackPage(tc.page); got != tc.want {
				t.Fatalf("页面校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateLoopbackDelivery 断言短期一次性短码、页面与结束即关监听。
func TestValidateLoopbackDelivery(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*LoopbackDelivery)
		want   int
	}{
		{"合法回环交付", nil, specconst.CodeSuccess},
		{"外部资源列表", func(d *LoopbackDelivery) {
			d.ExternalResources = []string{"https://cdn.example.invalid/a.js"}
		}, specconst.CodeStateConflict},
		{"监听未关闭", func(d *LoopbackDelivery) {
			d.ListenerClosed = false
		}, specconst.CodeStateConflict},
		{"短码窗口超过上限", func(d *LoopbackDelivery) {
			d.CodeExpiresAt = d.CodeIssuedAt.Add(LoopbackCodeTTL + time.Second)
		}, specconst.CodeExpiredCredential},
		{"短码已过期", func(d *LoopbackDelivery) {
			d.CodeExpiresAt = loginTestNow.Add(-time.Second)
		}, specconst.CodeExpiredCredential},
		{"缺短码签发时点", func(d *LoopbackDelivery) {
			d.CodeIssuedAt = time.Time{}
		}, specconst.CodeExpiredCredential},
		{"非法回环地址", func(d *LoopbackDelivery) {
			d.RedirectURI = "http://localhost:4000/identity/callback"
		}, specconst.CodeInvalidParameter},
		{"短码格式非法", func(d *LoopbackDelivery) {
			d.ExchangeCode = "short"
		}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			delivery := loginTestDelivery()
			if tc.mutate != nil {
				tc.mutate(&delivery)
			}
			if got := ValidateLoopbackDelivery(delivery, loginTestNow); got != tc.want {
				t.Fatalf("回环交付返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type loginClaimStub struct {
	facts LoginTransactionFacts
	err   error
	calls int
}

func (s *loginClaimStub) ClaimCallback(context.Context,
	LoginTransactionScope, string) (LoginTransactionFacts, error) {
	s.calls++
	if s.err != nil {
		return LoginTransactionFacts{}, s.err
	}
	return s.facts, nil
}

// TestLoginTransactionAdmissionClaim 断言原子占有协调器与带码错误沿用。
func TestLoginTransactionAdmissionClaim(t *testing.T) {
	down := specconst.Fail(specconst.CodeDependencyUnavailable, "",
		errors.New("authoritative claim unavailable"))
	cases := []struct {
		name   string
		facts  LoginTransactionFacts
		err    error
		mutate func(*LoginTransactionAdmission)
		want   int
		calls  int
	}{
		{"首次原子占有", loginTestFacts(), nil, nil, specconst.CodeSuccess, 1},
		{"仓储重复回调", LoginTransactionFacts{}, ErrState, nil, specconst.CodeStateConflict, 1},
		{"带码错误沿用", LoginTransactionFacts{}, down, nil, specconst.CodeDependencyUnavailable, 1},
		{"已就绪事实", func() LoginTransactionFacts {
			f := loginTestFacts()
			f.State = LoginReady
			return f
		}(), nil, nil, specconst.CodeStateConflict, 1},
		{"缺仓储", loginTestFacts(), nil,
			func(a *LoginTransactionAdmission) { a.Store = nil }, specconst.CodeAuthorizationDown, 0},
		{"缺权威时钟", loginTestFacts(), nil,
			func(a *LoginTransactionAdmission) { a.Now = nil }, specconst.CodeAuthorizationDown, 0},
		{"作用域非法", loginTestFacts(), nil,
			func(a *LoginTransactionAdmission) { a.Scope.Tenant = "" }, specconst.CodeAuthorizationDown, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &loginClaimStub{facts: tc.facts, err: tc.err}
			a := &LoginTransactionAdmission{Scope: loginTestScope(), Store: store,
				Now: func() time.Time { return loginTestNow }}
			if tc.mutate != nil {
				tc.mutate(a)
			}
			out, code := a.Claim(context.Background(), loginTestDigest)
			if code != tc.want || store.calls != tc.calls {
				t.Fatalf("占有码=%d 调用=%d，期望 %d/%d", code, store.calls, tc.want, tc.calls)
			}
			if code == specconst.CodeSuccess && out.State != LoginCreated {
				t.Fatal("成功占有事实不是 CREATED")
			}
			if code != specconst.CodeSuccess && out != (LoginTransactionFacts{}) {
				t.Fatal("失败占有返回了非空事实")
			}
		})
	}
}

// TestLoginTransactionGateConstants 核对回环与状态机的登记常量。
func TestLoginTransactionGateConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"端口下界", LoopbackMinPort, 1024},
		{"端口上界", LoopbackMaxPort, 65535},
		{"回环字段数", LoopbackQueryFields, 3},
		{"跳转状态", LoginRedirectStatus, 302},
		{"参数非法状态", specconst.StatusOf(specconst.CodeInvalidParameter), 400},
		{"状态冲突状态", specconst.StatusOf(specconst.CodeStateConflict), 409},
		{"凭据过期状态", specconst.StatusOf(specconst.CodeExpiredCredential), 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
}
