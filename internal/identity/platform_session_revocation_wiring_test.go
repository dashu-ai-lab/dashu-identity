package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 5.5 的静态接线断言：原操作持久回执、短窗重放只回原撤销时间、
// 断链／本机退出未确认语义、受管判定与两字段回执边界。
// 真实联库并发退出、断链注入与受管权威回读仍按外部 DSN 阻塞登记。

// TestPlatformSessionRevocationWiring 断言机制层与既有退出实现共用口径。
func TestPlatformSessionRevocationWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "platform_session_revocation.go")
	handler := passwordSource(t, "..", "internal", "identity", "session.go")
	managed := passwordSource(t, "..", "internal", "identity", "target_line.go")
	exchange := passwordSource(t, "pgstore", "session.go")
	local := passwordSource(t, "pgstore", "password_session_lifecycle.go")
	ttl := passwordSource(t, "pgstore", "session_exchange.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 领域层四类结论与两字段回执不变量。
		{"本机提示常量", domain, `LocalLogoutNoticeText   = "本机已退出，服务端退出未确认"`, true},
		{"四模式登记", domain, "type RevocationMode string", true},
		{"形状校验", domain, "func ValidateRevocationShape", true},
		{"权威事实校验", domain, "func ValidateRevocationFacts", true},
		{"原操作回执校验", domain, "func ValidateRevocationReceipt", true},
		{"短窗重放校验", domain, "func ValidateRevocationReplay", true},
		{"断链结果未知校验", domain, "func ValidateRevocationBreak", true},
		{"本机退出提示校验", domain, "func ValidateLocalLogoutNotice", true},
		{"受管判定接线", domain, "ValidateManagedDevice(facts.ProofBound", true},
		{"独立授权不受影响", domain, "receipt.IndependentAuthorizationsRevoked", true},
		{"不恢复权限", domain, "replay.RecoveredPermissions", true},
		{"不宣称服务端撤销", domain, "notice.ClaimsServerRevoked", true},
		{"不新增错误编号", domain, "CodePreconditionFailed", false},
		// 既有退出处理器的幂等键、证明与两字段成功响应。
		{"退出幂等键", handler, `r.Header.Values("Idempotency-Key")`, true},
		{"退出 DPoP 证明", handler, `r.Header.Values("DPoP")`, true},
		{"退出绑定证明", handler, "verifyBoundDPoP", true},
		{"退出窄端口", handler, "store.RevokeSession(ctx, id, token, keys[0], proof)", true},
		{"退出成功响应", handler, `writeJSON(w, 200, 0, "success", out)`, true},
		{"回执会话标识标签", handler, `json:"session_id"`, true},
		{"回执撤销时间标签", handler, `json:"revoked_at"`, true},
		{"退出不回访问令牌", handler, "access_token", false},
		{"退出不回刷新令牌", handler, "refresh_token", false},
		// DPoP 与受管状态分属两类事实。
		{"受管判定", managed, "func ValidateManagedDevice", true},
		{"证明与受管分离", managed, "if !proofBound || !managedByDirectory", true},
		// 会话仓储的条件写、原键摘要与短窗重放。
		{"撤销条件写", exchange, "WHERE id=$1 AND revoked_at IS NULL RETURNING revoked_at", true},
		{"清空恢复密文", exchange, "recovery_ciphertext=NULL", true},
		{"原键摘要比较", exchange, "subtle.ConstantTimeCompare(hash, r.logoutKey)", true},
		{"原键短窗", exchange, "r.revoked.Time.Add(exchangeRecoveryTTL)", true},
		{"原撤销时间回显", exchange, "now = r.revoked.Time", true},
		{"指纹比较", exchange, "r.device != proof.KeyThumbprint", true},
		{"证明原子占位", exchange, "s.reserveProof(ctx, tx, proof)", true},
		{"两字段仓储回执", exchange, "identity.SessionRevocation{SessionID: r.id, RevokedAt: now.UTC()}", true},
		{"提交原操作", exchange, "tx.Commit()", true},
		{"只更新本会话表", exchange, "delegation", false},
		{"不误伤工作负载授权", exchange, "workload", false},
		{"仓储无刷新令牌", exchange, "refresh_token", false},
		// 密码会话族共用同一原键短窗回执。
		{"密码会话撤销记录", local, "func revokeLocalRecord", true},
		{"密码会话原键摘要", local, "subtle.ConstantTimeCompare(hash, r.logoutKey)", true},
		{"密码会话短窗", local, "r.revoked.Time.Add(exchangeRecoveryTTL)", true},
		{"密码会话原撤销时间", local, "return r.revoked.Time, nil", true},
		{"密码证明格式", local, "func validLocalOperationProof", true},
		{"密码会话两字段回执", local, "identity.SessionRevocation{SessionID: id, RevokedAt: revoked.UTC()}", true},
		// 短窗常量不与桌面或 Web 截止混用。
		{"短窗常量", ttl, "exchangeRecoveryTTL = 30 * time.Second", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestPlatformSessionRevocationWiringCodes 核对 5.5 登记码与门禁状态。
func TestPlatformSessionRevocationWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"依赖不可用码", specconst.CodeAuthorizationDown, 503002},
		{"等待上游超时码", specconst.CodeUpstreamTimeout, 504001},
		{"身份拒绝码", specconst.CodeForbidden, 403001},
		{"幂等冲突码", specconst.CodeIdempotencyConflict, 409002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || CandidateEnabled(CandidateTenantKind, true) {
		t.Fatal("5.5 实现不得提级候选门禁")
	}
}
