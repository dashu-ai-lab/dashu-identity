package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.2 的静态接线断言：最早值上界、发送方约束、受众解析、
// 具名分档与既有仓储／评审稿／契约目录的只读一致性。

// TestGatewayCredentialBoundWiring 断言机制层与既有装配共用同一口径。
func TestGatewayCredentialBoundWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "gateway_credential_bound.go")
	issuer := passwordSource(t, "..", "internal", "pgstore", "worker_credential_issuer.go")
	runtime := passwordSource(t, "..", "internal", "identity", "worker_runtime.go")
	verify := passwordSource(t, "..", "internal", "identity", "gateway_verification.go")
	target := passwordSource(t, "..", "internal", "identity", "target_line.go")
	native := passwordSource(t, "..", "internal", "identity", "native_gateway.go")
	review := passwordSource(t, "..", "openapi.worker-credentials-pilot.yaml")
	catalog := passwordSource(t, "..", "docs", "contract-catalog.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"最早值判定", domain, "func EarliestGatewayCredentialDeadline", true},
		{"截止上界校验", domain, "func ValidateGatewayCredentialDeadline", true},
		{"发送方约束", domain, "func ValidateGatewaySenderConstraint", true},
		{"续签不重放", domain, "func ValidateGatewayRenewalReplay", true},
		{"在线核对窄端口", domain, "type GatewayCredentialAuthority interface", true},
		{"上界数量具名", domain, "GatewayBoundCount           = 4", true},
		{"网关令牌具名档", domain, "GatewayTokenTTL             = 2 * time.Minute", true},
		{"适配器最大具名档", domain, "GatewayAdapterMaxTTL        = 5 * time.Minute", true},
		{"恢复窗具名档", domain, "GatewayRecoveryWindow       = 30 * time.Second", true},
		{"幂等保留期具名档", domain, "GatewayIdempotencyRetention = 24 * time.Hour", true},
		{"BFF 令牌具名档", domain, "TaskBFFServiceTokenTTL      = 30 * time.Second", true},
		{"执行读回具名档", domain, "WorkerExecutionReadTTL      = 30 * time.Second", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有仓储在线取委托与任务截止的较早者，适配器 TTL 单独受上限约束。
		{"本地 TTL 起点", issuer, "expires := now.Add(s.ttl)", true},
		{"取较早值", issuer,
			"for _, limit := range []time.Time{current.Expires, t.Expires}", true},
		{"适配器上限", issuer, "ttl > 5*time.Minute", true},
		{"原委托不延长", issuer, "if !identity.SameWorkerDelegation(current, authorized)", true},
		{"恢复密文绑定", issuer, "func workerRecoveryAAD", true},
		// 兑换边界的受体、受众与发送方约束。
		{"兑换操作", runtime, `WorkerExchangeOperation = "exchangeWorkloadGatewayToken"`, true},
		{"兑换模式", runtime, `exchange.Mode != "EXCHANGE" && exchange.Mode != "RENEW"`, true},
		{"受众由证书决定", verify, "func GatewayVerifierAudience", true},
		{"受众等值校验", verify, "if in.Audience != audience", true},
		{"目标受众解析", target, "func TargetAudienceFor", true},
		{"受管判定分离", target, "func ValidateManagedDevice", true},
		{"DPoP 持有证明", native, "verifyBoundDPoP", true},
		// 评审稿与契约目录的线规。
		{"评审稿凭据回执", review,
			"required: [credential_id, access_token, token_type, audience,", true},
		{"评审稿续签模式", review, "mode: {enum: [EXCHANGE, RENEW]}", true},
		{"评审稿幂等键", review, "Key: {name: Idempotency-Key, in: header, required: true", true},
		{"目录兑换分支", catalog, "exchangeWorkerGatewayToken/exchangeWorkloadGatewayToken", true},
		{"目录兑换状态", catalog, "P0-BG 已通过设计审核", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestGatewayCredentialBoundWiringCodes 核对登记码与门禁状态不提级。
func TestGatewayCredentialBoundWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"结构不合法", specconst.CodeInvalidStructure, 400001},
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"降级纯 Bearer", specconst.CodeForbidden, 403001},
		{"越过上界", specconst.CodeStateConflict, 409001},
		{"同键异参", specconst.CodeIdempotencyConflict, 409002},
		{"权威不可用", specconst.CodeAuthorizationDown, 503002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || len(CandidateRoutes()) != 0 {
		t.Fatal("6.2 实现不得提级候选门禁或注册候选路由")
	}
}
