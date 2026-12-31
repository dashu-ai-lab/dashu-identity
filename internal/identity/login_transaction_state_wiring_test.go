package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 5.1 的静态接线断言：精确回环、302 授权读取、原子占有、就绪回执与兑换消费。
// 真实联库的并发回调、提交结果未知与桌面回环监听仍按外部夹具阻塞登记。

// TestLoginTransactionWiring 断言机制层判定与既有试点事务共用同一口径。
func TestLoginTransactionWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "login_transaction_state.go")
	login := passwordSource(t, "..", "internal", "identity", "login.go")
	ops := passwordSource(t, "..", "internal", "identity", "transactions.go")
	routes := passwordSource(t, "..", "internal", "identity", "http.go")
	store := passwordSource(t, "pgstore", "login.go")
	exchange := passwordSource(t, "pgstore", "session_exchange.go")
	callback := passwordSource(t, "provider", "wecom", "callback.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 回环地址与 S256 挑战的既有精确校验。
		{"精确回环校验", login, "func ValidateLoopback", true},
		{"端口下界", login, "port < 1024", true},
		{"端口上界", login, "port > 65535", true},
		{"S256 挑战", login, "base64.RawURLEncoding.Strict()", true},
		{"PKCE 验证", login, "func VerifyPKCE", true},
		{"设备指纹不读入管", login, "device_key_thumbprint", false},
		// 授权入口只发跳转，不消费事务。
		{"授权入口 no-referrer", ops, `w.Header().Set("Referrer-Policy", "no-referrer")`, true},
		{"授权入口 302", ops, "w.WriteHeader(302)", true},
		{"授权入口不换码", ops, "b.Authorization(r, r.PathValue(\"login_transaction_id\"), ticket)", true},
		{"授权路由登记", routes, "/login-transactions/{login_transaction_id}/authorization", true},
		// 领域状态机与回环短码不变量。
		{"状态机登记", domain, "LoginCallbackProcessing LoginTransactionState = \"CALLBACK_PROCESSING\"", true},
		{"终态复活拒绝", domain, "func LoginTerminal", true},
		{"回调原子占有校验", domain, "func ValidateCallbackClaim", true},
		{"换码结果未知", domain, "func DecideExchangeResult", true},
		{"回环页面校验", domain, "func ValidateLoopbackPage", true},
		{"结束即关监听", domain, "delivery.ListenerClosed", true},
		{"严格 CSP 页面", domain, `default-src 'none'`, true},
		{"不新增错误编号", domain, "specconst.CodePreconditionFailed", false},
		// 试点仓储的事务状态与原子占有条件写。
		{"创建状态", store, "'created'", true},
		{"回调占有条件写", store, "SET status='processing', claim_digest=$7", true},
		{"占有排他条件", store, "AND status='created' AND expires_at>clock_timestamp() RETURNING id", true},
		{"重复占有探测", store, "SELECT EXISTS (SELECT 1 FROM identity_login_transaction", true},
		{"就绪状态", store, "SET status='ready',claim_digest=NULL", true},
		{"短码摘要", store, "exchange_digest=$10", true},
		{"短码有效期", store, "exchange_expires_at=LEAST", true},
		{"就绪回执", store, "RETURNING tx.redirect_uri,tx.client_state", true},
		// 兑换一次性消费与七字段会话。
		{"兑换前就绪行锁", exchange, "status='ready' FOR UPDATE", true},
		{"兑换码一次性消费", exchange, "SET consumed_at=$2 WHERE id=$1 AND consumed_at IS NULL", true},
		{"兑换校验短码", ops, "ValidateChallenge(in.ExchangeCode)", false},
		{"回环三类参数", callback, `"exchange_code": {result.ExchangeCode}`, true},
		{"回环地址复核", callback, "identity.ValidateLoopback(result.RedirectURI)", true},
		{"回环 303 跳转", callback, "w.WriteHeader(303)", true},
		{"回调请求号安全结果", callback, "Referrer-Policy", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestLoginTransactionWiringCodes 核对 5.1 登记码与门禁状态。
func TestLoginTransactionWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"非法回环码", specconst.CodeInvalidParameter, 400003},
		{"回调重放码", specconst.CodeStateConflict, 409001},
		{"超时码", specconst.CodeExpiredCredential, 401002},
		{"依赖不可用码", specconst.CodeAuthorizationDown, 503002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || CandidateEnabled(CandidateWebAdmin1A, true) {
		t.Fatal("5.1 实现不得提级候选门禁")
	}
}
