package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 5.2 的静态接线断言：同事务消费与会话写入、PKCE 复核、两处同构成功响应。
// 真实联库的并发兑换、提交结果未知注入仍按外部 DSN 阻塞登记。

// TestPlatformSessionExchangeWiring 断言机制层与既有试点事务共用同一口径。
func TestPlatformSessionExchangeWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "platform_session_exchange.go")
	handler := passwordSource(t, "..", "internal", "identity", "session_exchange.go")
	password := passwordSource(t, "..", "internal", "identity", "password_login.go")
	admission := passwordSource(t, "..", "internal", "identity", "password_admission.go")
	exchange := passwordSource(t, "pgstore", "session_exchange.go")
	passwordIssue := passwordSource(t, "pgstore", "password_session_issue.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 领域层七字段、复用与同构响应不变量。
		{"七字段登记", domain, "PlatformSessionFieldCount = 7", true},
		{"兑换形状校验", domain, "func ValidateExchangeInput", true},
		{"权威事实校验", domain, "func ValidateExchangeFacts", true},
		{"同事务签发校验", domain, "func ValidateSessionIssuance", true},
		{"复用不新增会话", domain, "func ValidateExchangeReuse", true},
		{"密码登录同构", domain, "func ValidatePasswordSessionParity", true},
		{"PKCE 复核", domain, "!VerifyPKCE(facts.Challenge, in.CodeVerifier)", true},
		{"禁止目录字段", domain, `"directory_member_ref"`, true},
		{"不新增错误编号", domain, "specconst.CodePreconditionFailed", false},
		// 既有兑换处理器的严格三字段与七字段成功响应。
		{"兑换三字段", handler, `"login_transaction_id": &in.TransactionID`, true},
		{"兑换码格式", handler, "ValidateChallenge(in.ExchangeCode)", true},
		{"验证器格式", handler, "verifierPattern.MatchString(in.CodeVerifier)", true},
		{"兑换七字段响应", handler, `writeJSON(w, 200, 0, "success", session)`, true},
		{"兑换不回显目录资料", handler, `"employee_id"`, false},
		// 既有密码登录入口共用同一结构。
		{"密码七字段响应", password, `writeJSON(w, 200, 0, "success", session)`, true},
		{"密码会话形状", password, "func validatePlatformSession", true},
		{"正式准入七字段响应", admission, "specconst.MessageSuccess, session", true},
		{"准入会话形状", admission, "validatePlatformSession(session)", true},
		// 仓储同事务消费与会话写入。
		{"就绪事务行锁", exchange, "status='ready' FOR UPDATE", true},
		{"兑换码摘要比较", exchange, "subtle.ConstantTimeCompare(l.codeDigest, digest(in.ExchangeCode))", true},
		{"PKCE 仓储复核", exchange, "identity.VerifyPKCE(l.challenge, in.CodeVerifier)", true},
		{"会话写入", exchange, "INSERT INTO identity_platform_session", true},
		{"会话唯一约束", exchange,
			"ON CONFLICT (environment_ref,tenant_id,device_thumbprint,exchange_key_digest)", true},
		{"冲突不签发", exchange, "DO NOTHING RETURNING id", true},
		{"兑换码一次性消费", exchange, "SET consumed_at=$2 WHERE id=$1 AND consumed_at IS NULL", true},
		{"同事务提交", exchange, "tx.Commit()", true},
		{"短窗恢复", exchange, "func (s *SessionExchange) recover", true},
		// 密码登录共用同一会话结构与绝对截止分档。
		{"密码会话写入", passwordIssue, "INSERT INTO identity_platform_session", true},
		{"密码会话结构", passwordIssue, "identity.PlatformSession{", true},
		{"访问截止分档", passwordIssue, "platformAccessTTL", true},
		{"刷新截止分档", passwordIssue, "platformRefreshTTL", true},
		{"绝对截止分档", passwordIssue, "platformSessionTTL", true},
		{"仅本地账号来源", passwordIssue, `'localaccount'`, true},
		{"密码凭据脱敏", passwordIssue, "defer clear(plain)", true},
		{"密码登录提交", passwordIssue, "tx.Commit()", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestPlatformSessionExchangeWiringCodes 核对 5.2 登记码与门禁状态。
func TestPlatformSessionExchangeWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"兑换码复用凭据码", ReuseUnauthenticatedCode, 401001},
		{"兑换码复用冲突码", ReuseStateConflictCode, 409001},
		{"凭据过期码", specconst.CodeExpiredCredential, 401002},
		{"同键异参码", specconst.CodeIdempotencyConflict, 409002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || CandidateEnabled(CandidateTenantKind, true) {
		t.Fatal("5.2 实现不得提级候选门禁")
	}
}
