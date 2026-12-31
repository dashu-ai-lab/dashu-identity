package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.1 的静态接线断言：四类目标／五类原因、证据重新授权、
// 局部撤权粒度与既有入口／仓储／门禁台账的只读一致性。

// TestRevocationAuthorityWiring 断言机制层与既有装配共用同一口径。
func TestRevocationAuthorityWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "revocation_authority.go")
	handler := passwordSource(t, "..", "internal", "identity", "revocation.go")
	store := passwordSource(t, "..", "internal", "pgstore", "revocation.go")
	gates := passwordSource(t, "..", "internal", "identity", "gates.go")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	review := passwordSource(t, "..", "openapi.admission-revocation-target.yaml")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"证据判定", domain, "func ValidateRevocationEvidence", true},
		{"重新授权窄端口", domain, "type RevocationAuthorityPort interface", true},
		{"撤权粒度", domain, "func ValidateRevocationGranularity", true},
		{"带码错误收敛", domain, "func revocationFailureCode", true},
		{"目标类别数", domain, "RevocationKindCount        = 4", true},
		{"原因类别数", domain, "RevocationReasonCount      = 5", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有入口的证书、幂等键、严格解码与重新授权顺序。
		{"直连证书", handler, "workerPeerCertificate(r.TLS, time.Now())", true},
		{"幂等键读取", handler, `keys := r.Header.Values("Idempotency-Key")`, true},
		{"四类目标校验", handler, "func validRevocationKind", true},
		{"五类原因校验", handler, "func validRevocationReason", true},
		{"重放先授权", handler, "principal, err := authorize(r.WithContext(ctx), scope)", true},
		{"可信主体校验", handler, "if !principal.valid()", true},
		{"同键异参", handler, "errors.Is(err, ErrRequestMismatch)", true},
		{"候选原子提交", store, "identity_auth.submit_identity_revocation", true},
		{"结果未知映射", store, "identity.ErrPolicyUnavailable", true},
		// 门禁台账仍为候选，正式授权器未装配。
		{"正式授权器候选", gates, `CandidateProductionRevoker CandidateID = "PRODUCTION_REVOKER"`, true},
		{"台账 GATE_PENDING", ledger, "GATE_PENDING", true},
		{"评审稿撤权目标", review, "submitIdentityRevocation", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestRevocationAuthorityWiringCodes 核对登记码与门禁状态不提级。
func TestRevocationAuthorityWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"证据不匹配", specconst.CodeForbidden, 403001},
		{"粒度越界", specconst.CodeStateConflict, 409001},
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
	if GatePendingStatus != "GATE_PENDING" || len(CandidateRoutes()) != 0 ||
		len(RegisteredRevocationKinds()) != RevocationKindCount ||
		len(RegisteredRevocationReasons()) != RevocationReasonCount {
		t.Fatal("7.1 实现不得提级候选门禁或改写撤权登记")
	}
}
