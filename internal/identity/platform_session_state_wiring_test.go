package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 5.3 的静态接线断言：只读三字段、终态不复活、旧令牌正式拒绝、
// 原生证明与设备号分离、刷新凭证不进日志或响应诊断。
// 真实联库的终态读回、并发撤销与提交结果未知注入仍按外部 DSN 阻塞登记。

// TestPlatformSessionStateWiring 断言机制层与既有会话实现共用同一口径。
func TestPlatformSessionStateWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "platform_session_state.go")
	handler := passwordSource(t, "..", "internal", "identity", "session.go")
	transport := passwordSource(t, "..", "internal", "identity", "http.go")
	renewal := passwordSource(t, "..", "internal", "identity", "session_renewal.go")
	dpop := passwordSource(t, "..", "internal", "identity", "dpop.go")
	exchangeStore := passwordSource(t, "pgstore", "session.go")
	localStore := passwordSource(t, "pgstore", "password_session_lifecycle.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 领域层终态、三字段、证明与凭据收敛不变量。
		{"只读字段登记", domain, "sessionStatusFields   = [...]string{", true},
		{"状态映射", domain, "func MapStoredSessionState", true},
		{"终态跃迁", domain, "func ValidateSessionStateTransition", true},
		{"只读三字段", domain, "func ValidateSessionStatus", true},
		{"终态读取拒绝", domain, "func ValidateTerminalSessionRead", true},
		{"原生持有证明", domain, "func ValidateNativeHolderProof", true},
		{"凭据收敛", domain, "func ValidateSessionCredentialContainment", true},
		{"刷新令牌禁止字段", domain, `"refresh_token"`, true},
		{"设备号禁止字段", domain, `"device_id"`, true},
		{"不新增错误编号", domain, "CodePreconditionFailed", false},
		// 既有 GET 处理器只回三字段、只验 Bearer，不回显凭证。
		{"会话标识标签", handler, `json:"session_id"`, true},
		{"状态标签", handler, `json:"status"`, true},
		{"绝对截止标签", handler, `json:"session_expires_at"`, true},
		{"只读成功响应", handler, `writeJSON(w, 200, 0, "success", out)`, true},
		{"只读窄端口", handler, "store.GetSession(ctx, id, token)", true},
		{"凭据无效码", handler, "401001", true},
		{"凭据过期码", handler, "401002", true},
		{"身份拒绝码", handler, "403001", true},
		{"退出绑定证明", handler, "verifyBoundDPoP", true},
		{"Bearer 挑战", handler, "WWW-Authenticate", true},
		{"只读不回访问令牌", handler, "access_token", false},
		{"只读不回刷新令牌", handler, "refresh_token", false},
		// 公共传输层只保留脱敏诊断头，不携带凭据字段。
		{"请求号", transport, "X-Request-ID", true},
		{"禁止缓存", transport, `w.Header().Set("Cache-Control", "no-store")`, true},
		{"会话路径", transport, "/sessions/{session_id}", true},
		{"传输层无刷新令牌", transport, "refresh_token", false},
		// 续期入口以刷新令牌与已核验 DPoP 证明取得资格。
		{"续期刷新令牌", renewal, "ValidateChallenge(in.RefreshToken)", true},
		{"续期证明验证器", renewal, "verifier.VerifySessionExchange", true},
		{"续期证明结论", renewal, "in.Proof", true},
		{"续期成功响应", renewal, `writeJSON(w, 200, 0, "success", out)`, true},
		{"续期不采信设备号", renewal, "device_id", false},
		// DPoP 只证明持有绑定密钥，不证明设备入管。
		{"绑定证明校验", dpop, "func verifyBoundDPoP", true},
		{"证明指纹", dpop, "KeyThumbprint:", true},
		{"访问令牌哈希", dpop, `"ath"`, true},
		{"证明不认设备号", dpop, "device_id", false},
		// 会话仓储的终态读回与撤销条件写。
		{"读状态验时效", exchangeStore, "r.validAt(r.now)", true},
		{"终态身份拒绝", exchangeStore, "r.revoked.Valid || !r.bindingActive", true},
		{"访问令牌摘要", exchangeStore, "digest(token)", true},
		{"原生指纹比较", exchangeStore, "r.device != proof.KeyThumbprint", true},
		{"撤销条件写", exchangeStore, "WHERE id=$1 AND revoked_at IS NULL RETURNING revoked_at", true},
		{"仓储无普通设备号", exchangeStore, "device_id", false},
		{"三字段仓储回执", exchangeStore, `Status: "active"`, true},
		{"密钥指纹列", exchangeStore, "s.device_thumbprint", true},
		// 密码会话族沿用同一只读形状与终态语义。
		{"密码会话状态", localStore, `Status: "active"`, true},
		{"密码会话主体核对", localStore, "s.core.taskSessionRecord(r)", true},
		{"密码会话访问摘要", localStore, "localSessionByAccess, digest(token)", true},
		{"密码会话指纹比较", localStore, "r.device != proof.KeyThumbprint", true},
		{"密码会话条件写", localStore, "WHERE id=$1 AND revoked_at IS NULL RETURNING revoked_at", true},
		{"密码证明格式", localStore, "func validLocalOperationProof", true},
		{"密码仓储无普通设备号", localStore, "device_id", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestPlatformSessionStateWiringCodes 核对 5.3 登记码与门禁状态。
func TestPlatformSessionStateWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"凭据无效码", specconst.CodeUnauthenticated, 401001},
		{"凭据过期码", specconst.CodeExpiredCredential, 401002},
		{"身份拒绝码", specconst.CodeForbidden, 403001},
		{"依赖不可用码", specconst.CodeAuthorizationDown, 503002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || CandidateEnabled(CandidateTenantKind, true) {
		t.Fatal("5.3 实现不得提级候选门禁")
	}
}
