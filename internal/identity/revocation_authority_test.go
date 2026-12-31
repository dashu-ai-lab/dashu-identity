package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 7.1 的领域用例只覆盖机制层不变量与授权证据反例，不联库、不注册候选路由。

func revocationScopeFixture() RevocationScope {
	return RevocationScope{TargetKind: RevocationTargetSession, TargetID: "session-0001",
		TenantID: "tenant", Reason: "manual_security", EvidenceRef: "evidence-0001"}
}

func revocationEvidenceFixture() RevocationEvidence {
	return RevocationEvidence{EvidenceRef: "evidence-0001", ApprovedAuthority: true,
		BoundTargetKind: RevocationTargetSession, BoundTargetID: "session-0001",
		BoundReason: "manual_security"}
}

// TestValidateRevocationEvidence 覆盖证据不匹配与自报环境。
func TestValidateRevocationEvidence(t *testing.T) {
	cases := []struct {
		name   string
		change func(*RevocationScope, *RevocationEvidence)
		want   int
	}{
		{"首验授权证据", nil, specconst.CodeSuccess},
		{"同键重放重新授权", func(_ *RevocationScope, e *RevocationEvidence) { e.Replay = true },
			specconst.CodeSuccess},
		{"非获准权威事项", func(_ *RevocationScope, e *RevocationEvidence) { e.ApprovedAuthority = false },
			specconst.CodeForbidden},
		{"证据未绑定目标", func(_ *RevocationScope, e *RevocationEvidence) { e.BoundTargetID = "other" },
			specconst.CodeForbidden},
		{"证据未绑定原因", func(_ *RevocationScope, e *RevocationEvidence) { e.BoundReason = "other" },
			specconst.CodeForbidden},
		{"证据未绑定目标类别", func(_ *RevocationScope, e *RevocationEvidence) {
			e.BoundTargetKind = RevocationTargetEmployee
		}, specconst.CodeForbidden},
		{"证据引用不符", func(_ *RevocationScope, e *RevocationEvidence) { e.EvidenceRef = "other" },
			specconst.CodeForbidden},
		{"客户端自报环境", func(_ *RevocationScope, e *RevocationEvidence) {
			e.ClientReportedEnvironment = "prod"
		}, specconst.CodeForbidden},
		{"未校验源 payload 作证据", func(_ *RevocationScope, e *RevocationEvidence) {
			e.SourcePayloadUnverified = true
		}, specconst.CodeForbidden},
		{"未登记目标类别", func(s *RevocationScope, _ *RevocationEvidence) { s.TargetKind = "other" },
			specconst.CodeInvalidParameter},
		{"未登记原因", func(s *RevocationScope, _ *RevocationEvidence) { s.Reason = "other" },
			specconst.CodeInvalidParameter},
		{"非法目标标识", func(s *RevocationScope, _ *RevocationEvidence) { s.TargetID = ".." },
			specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope, evidence := revocationScopeFixture(), revocationEvidenceFixture()
			if tc.change != nil {
				tc.change(&scope, &evidence)
			}
			if got := ValidateRevocationEvidence(scope, evidence); got != tc.want {
				t.Fatalf("证据判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationGranularity 覆盖局部撤权不误伤独立有效授权。
func TestValidateRevocationGranularity(t *testing.T) {
	cases := []struct {
		name   string
		change func(*RevocationGranularity)
		want   int
	}{
		{"单来源解绑", nil, specconst.CodeSuccess},
		{"单会话退出", func(g *RevocationGranularity) { g.TargetKind = RevocationTargetSession },
			specconst.CodeSuccess},
		{"员工全局停用", func(g *RevocationGranularity) {
			g.TargetKind = RevocationTargetEmployee
			g.RevokesBothEndSessions, g.RevokesEmployeeBackground = true, true
		}, specconst.CodeSuccess},
		{"局部撤权扩大到双端", func(g *RevocationGranularity) { g.RevokesBothEndSessions = true },
			specconst.CodeStateConflict},
		{"局部撤权扩大到后台授权", func(g *RevocationGranularity) { g.RevokesEmployeeBackground = true },
			specconst.CodeStateConflict},
		{"局部撤权未撤绑定委托", func(g *RevocationGranularity) { g.RevokesBoundDelegations = false },
			specconst.CodeStateConflict},
		{"局部撤权误伤独立授权", func(g *RevocationGranularity) {
			g.RevokesIndependentAuthorization = true
		}, specconst.CodeStateConflict},
		{"委托级撤权不扩为全局", func(g *RevocationGranularity) {
			g.TargetKind = RevocationTargetDelegation
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := RevocationGranularity{TargetKind: RevocationTargetBinding,
				RevokesDependentSessions: true, RevokesBoundDelegations: true}
			if tc.change != nil {
				tc.change(&g)
			}
			if got := ValidateRevocationGranularity(g); got != tc.want {
				t.Fatalf("粒度判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type revocationAuthorityStub struct {
	evidence  RevocationEvidence
	principal RevocationPrincipal
	err       error
	calls     int
}

func (s *revocationAuthorityStub) AuthorizeRevocation(
	_ context.Context, _ RevocationScope,
) (RevocationEvidence, RevocationPrincipal, error) {
	s.calls++
	return s.evidence, s.principal, s.err
}

// TestRevocationAdmissionAuthorize 覆盖缺权威、无效主体与带码错误。
func TestRevocationAdmissionAuthorize(t *testing.T) {
	bare := errors.New("权威不可用")
	cases := []struct {
		name      string
		evidence  RevocationEvidence
		principal RevocationPrincipal
		err       error
		nilStore  bool
		want      int
	}{
		{"重新授权通过", revocationEvidenceFixture(),
			RevocationPrincipal{"env", "caller", "actor"}, nil, false, specconst.CodeSuccess},
		{"权威未装配", revocationEvidenceFixture(),
			RevocationPrincipal{"env", "caller", "actor"}, nil, true, specconst.CodeAuthorizationDown},
		{"可信主体无效", revocationEvidenceFixture(), RevocationPrincipal{}, nil,
			false, specconst.CodeAuthorizationDown},
		{"证据未获准", RevocationEvidence{}, RevocationPrincipal{"env", "caller", "actor"}, nil,
			false, specconst.CodeForbidden},
		{"同键异参哨兵", revocationEvidenceFixture(), RevocationPrincipal{"env", "caller", "actor"},
			ErrRequestMismatch, false, specconst.CodeIdempotencyConflict},
		{"裸错误失败关闭", revocationEvidenceFixture(), RevocationPrincipal{"env", "caller", "actor"},
			bare, false, specconst.CodeAuthorizationDown},
		{"带码错误沿用原码", revocationEvidenceFixture(), RevocationPrincipal{"env", "caller", "actor"},
			specconst.Fail(specconst.CodeForbidden, "", nil), false, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &revocationAuthorityStub{evidence: tc.evidence, principal: tc.principal, err: tc.err}
			a := RevocationAdmission{}
			if !tc.nilStore {
				a.Authority = store
			}
			_, _, code := a.Authorize(context.Background(), revocationScopeFixture())
			if code != tc.want {
				t.Fatalf("授权码 %d，期望 %d", code, tc.want)
			}
		})
	}
}
