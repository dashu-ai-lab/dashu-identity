package identity

import (
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.3 的静态接线断言：两阶段时点核验、无正向许可缓存、
// 固定回执字段与既有核验入口／评审稿／契约目录的只读一致性。

// TestGatewayPointVerificationWiring 断言机制层与既有装配共用同一口径。
func TestGatewayPointVerificationWiring(t *testing.T) {
	domain := passwordSource(t, "..", "internal", "identity", "gateway_point_verification.go")
	verify := passwordSource(t, "..", "internal", "identity", "gateway_verification.go")
	workflow := passwordSource(t, "..", "internal", "identity", "workflow_verification_http.go")
	target := passwordSource(t, "..", "internal", "identity", "target_line.go")
	review := passwordSource(t, "..", "openapi.worker-gateway-verification-pilot.yaml")
	catalog := passwordSource(t, "..", "docs", "contract-catalog.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"时点判定", domain, "func ValidateGatewayPointDecision", true},
		{"双次关联", domain, "func ValidateGatewayStageLink", true},
		{"在线核验窄端口", domain, "type GatewayPointAuthority interface", true},
		{"带码错误收敛", domain, "func gatewayPointFailureCode", true},
		{"首验阶段", domain, `GatewayStageAdmission   = "admission"`, true},
		{"复核阶段", domain, `GatewayStagePreUpstream = "pre_upstream"`, true},
		{"阶段数具名", domain, "GatewayStageCount       = 2", true},
		{"不注册处理器", domain, "http.Handler", false},
		// 既有核验入口的时点回执、受众解析与在线事实读回。
		{"核验回执时点", verify, `Checked       time.Time    ` + "`json:\"checked_at\"`", true},
		{"核验回执有效期", verify, `ValidUntil    time.Time    ` + "`json:\"valid_until\"`", true},
		{"受众由证书决定", verify, "func GatewayVerifierAudience", true},
		{"在线策略读回", verify, "func CheckWorkerGatewayPolicy", false},
		{"时点结论不可复用", workflow, "never a reusable admission ticket", true},
		{"目标受众解析", target, "func TargetAudienceFor", true},
		// 评审稿与契约目录的时点线规。
		{"评审稿时点等式", review, "valid_until 等于 checked_at", true},
		{"评审稿回执字段", review, "authorization_ref, checked_at, valid_until]", true},
		{"评审稿归因字段", review, "employee_id: {$ref: '#/components/schemas/Id'}", true},
		{"评审稿核验请求", review,
			"required: [credential_id, binding, audience, target, holder_proof_ref]", true},
		{"目录核验分支", catalog, "verifyWorkerGatewayToken/verifyGatewayToken", true},
		{"目录核验状态", catalog, "P0-BG 已通过设计审核", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestGatewayPointVerificationWiringCodes 核对登记码与门禁状态不提级。
func TestGatewayPointVerificationWiringCodes(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"参数不合法", specconst.CodeInvalidParameter, 400003},
		{"撤权后复用", specconst.CodeForbidden, 403001},
		{"非时点判定", specconst.CodeStateConflict, 409001},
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
		len(GatewayPointResultFields()) != len(gatewayPointResultFields) {
		t.Fatal("6.3 实现不得提级候选门禁或改写回执字段登记")
	}
}
