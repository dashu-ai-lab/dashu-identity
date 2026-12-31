package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 5.4 的静态接线断言：会话串行单次轮换、绝对截止不变、短窗恢复、
// 异常复用撤销、受管判定与证明/访问令牌独立性。
// 真实联库条件写、并发续期与提交结果未知注入仍按外部 DSN 阻塞登记。

// TestPlatformSessionRenewalWiring 断言机制层与既有轮换实现共用同一口径。
func TestPlatformSessionRenewalWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "platform_session_renewal.go")
	handler := passwordSource(t, "..", "internal", "identity", "session_renewal.go")
	managed := passwordSource(t, "..", "internal", "identity", "target_line.go")
	exchange := passwordSource(t, "pgstore", "session_renewal.go")
	local := passwordSource(t, "pgstore", "password_session_renewal.go")
	ttl := passwordSource(t, "pgstore", "session_exchange.go")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		// 领域层单次轮换、短窗恢复与撤销不变量。
		{"单次轮换常量", domain, "RenewalSingleRotation = 1", true},
		{"形状校验", domain, "func ValidateRenewalShape", true},
		{"权威事实校验", domain, "func ValidateRenewalFacts", true},
		{"访问令牌独立性", domain, "func ValidateRenewalAccessTokenIndependence", true},
		{"单次轮换校验", domain, "func ValidateRenewalRotation", true},
		{"短窗恢复校验", domain, "func ValidateRenewalRecovery", true},
		{"凭证族撤销校验", domain, "func ValidateRenewalReuseRevocation", true},
		{"受管判定接线", domain, "ValidateManagedDevice(facts.DeviceProofBound", true},
		{"绝对截止不变", domain, "SessionExpiresAt.Equal(receipt.OriginalSessionEnd)", true},
		{"依赖不可用失败关闭", domain, "specconst.CodeAuthorizationDown", true},
		{"不新增错误编号", domain, "CodePreconditionFailed", false},
		// 既有续期处理器只收刷新令牌与已核验 DPoP 证明。
		{"续期刷新令牌", handler, "ValidateChallenge(in.RefreshToken)", true},
		{"续期证明验证器", handler, "verifier.VerifySessionExchange", true},
		{"续期幂等键", handler, `r.Header.Values("Idempotency-Key")`, true},
		{"续期成功响应", handler, `writeJSON(w, 200, 0, "success", out)`, true},
		{"续期不收访问令牌", handler, "access_token", false},
		{"续期不采信设备号", handler, "device_id", false},
		// DPoP 与受管状态分属两类事实。
		{"受管判定", managed, "func ValidateManagedDevice", true},
		{"证明与受管分离", managed, "if !proofBound || !managedByDirectory", true},
		// 会话仓储的行锁、消费记录、条件写与恢复密文。
		{"会话行锁", exchange, "connection_id=$4 FOR UPDATE", true},
		{"代次读回", exchange, "refresh_generation,access_expires_at", true},
		{"消费记录查询", exchange, "FROM identity_refresh_consumption", true},
		{"消费记录插入", exchange, "INSERT INTO identity_refresh_consumption", true},
		{"代次条件推进", exchange, "SET refresh_generation=refresh_generation+1", true},
		{"恢复窗上界", exchange, "earliest(now.Add(exchangeRecoveryTTL)", true},
		{"恢复密文封装", exchange, "s.box.Seal", true},
		{"恢复密文解封", exchange, "s.box.Open", true},
		{"代次与键绑定", exchange, "s.renewalAAD(in.SessionID, generation+1", true},
		{"异常复用撤销", exchange, "SET revoked_at=$2,logout_key_digest=NULL", true},
		{"证明原子占位", exchange, "s.reserveProof(ctx, tx, in.Proof)", true},
		{"权威时钟", exchange, `SELECT clock_timestamp()`, true},
		{"绝对截止不续", exchange, "SessionExpiresAt: sessionEnd.UTC()", true},
		{"访问截止分档", exchange, "earliest(now.Add(platformAccessTTL), sessionEnd)", true},
		{"刷新截止分档", exchange, "earliest(now.Add(platformRefreshTTL), sessionEnd)", true},
		{"轮换提交", exchange, "tx.Commit()", true},
		{"短窗恢复", exchange, "func (s *SessionExchange) recoverRenewal", true},
		{"单次轮换", exchange, "func (s *SessionExchange) rotateSession", true},
		// 密码会话族共用同一轮换与恢复实现。
		{"密码会话行锁", local, "localSessionByID, in.SessionID, true", true},
		{"密码会话消费恢复", local, "s.core.recoverRenewal", true},
		{"密码会话共用轮换", local, "s.core.rotateSession", true},
		{"密码会话来源", local, "source_kind='localaccount'", true},
		// 三类具名截止分档互不合并。
		{"访问分档常量", ttl, "platformAccessTTL   = 10 * time.Minute", true},
		{"刷新分档常量", ttl, "platformRefreshTTL  = 8 * time.Hour", true},
		{"绝对分档常量", ttl, "platformSessionTTL  = 24 * time.Hour", true},
		{"恢复窗常量", ttl, "exchangeRecoveryTTL = 30 * time.Second", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestPlatformSessionRenewalWiringCodes 核对 5.4 登记码与门禁状态。
func TestPlatformSessionRenewalWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"已确认失管码", specconst.CodeForbidden, 403001},
		{"依赖不可用码", specconst.CodeAuthorizationDown, 503002},
		{"凭据过期码", specconst.CodeExpiredCredential, 401002},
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
		t.Fatal("5.4 实现不得提级候选门禁")
	}
}
