package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.3 的领域用例只覆盖机制层不变量与双次核验反例，不联库、不注册候选路由。

func gatewayPointFixture(stage string) GatewayPointDecision {
	now := time.Now()
	return GatewayPointDecision{
		InvocationID: "invocation-0001", Stage: stage, RequestID: "request-" + stage,
		BindingDigest: "binding-digest", CheckedAt: now, ValidUntil: now,
		AuthorityAvailable: true, EmployeeKeyPresent: true, Fields: GatewayPointResultFields(),
	}
}

// TestValidateGatewayPointDecision 覆盖时点判定与不缓存正向许可。
func TestValidateGatewayPointDecision(t *testing.T) {
	cases := []struct {
		name   string
		change func(*GatewayPointDecision)
		want   int
	}{
		{"首验时点判定", nil, specconst.CodeSuccess},
		{"复核时点判定", func(d *GatewayPointDecision) { d.Stage = GatewayStagePreUpstream },
			specconst.CodeSuccess},
		{"未来有效的发送许可", func(d *GatewayPointDecision) {
			d.ValidUntil = d.CheckedAt.Add(time.Minute)
		}, specconst.CodeStateConflict},
		{"正向许可缓存", func(d *GatewayPointDecision) { d.PositiveCached = true },
			specconst.CodeStateConflict},
		{"额度预占", func(d *GatewayPointDecision) { d.QuotaReserved = true },
			specconst.CodeStateConflict},
		{"首次发送许可", func(d *GatewayPointDecision) { d.FirstSendPermit = true },
			specconst.CodeStateConflict},
		{"证明两次消费", func(d *GatewayPointDecision) { d.ProofConsumedTwice = true },
			specconst.CodeStateConflict},
		{"写计量", func(d *GatewayPointDecision) { d.MeteringWritten = true },
			specconst.CodeStateConflict},
		{"权威不可用", func(d *GatewayPointDecision) { d.AuthorityAvailable = false },
			specconst.CodeAuthorizationDown},
		{"撤权后复用结论", func(d *GatewayPointDecision) {
			d.RevocationCommitted, d.PositiveCached = true, true
		}, specconst.CodeForbidden},
		{"未登记阶段", func(d *GatewayPointDecision) { d.Stage = "post_upstream" },
			specconst.CodeInvalidParameter},
		{"缺调用标识", func(d *GatewayPointDecision) { d.InvocationID = "" },
			specconst.CodeInvalidParameter},
		{"员工键缺失", func(d *GatewayPointDecision) { d.EmployeeKeyPresent = false },
			specconst.CodeInvalidStructure},
		{"回执字段被裁剪", func(d *GatewayPointDecision) { d.Fields = d.Fields[:2] },
			specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := gatewayPointFixture(GatewayStageAdmission)
			if tc.change != nil {
				tc.change(&d)
			}
			if got := ValidateGatewayPointDecision(d); got != tc.want {
				t.Fatalf("时点判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateGatewayStageLink 覆盖同一 invocation_id 与第二次独立在线判定。
func TestValidateGatewayStageLink(t *testing.T) {
	cases := []struct {
		name   string
		change func(*GatewayPointDecision, *GatewayPointDecision)
		want   int
	}{
		{"两次关联且独立", nil, specconst.CodeSuccess},
		{"调用标识不同", func(_, s *GatewayPointDecision) { s.InvocationID = "invocation-0002" },
			specconst.CodeStateConflict},
		{"原绑定改变", func(_, s *GatewayPointDecision) { s.BindingDigest = "other-binding" },
			specconst.CodeStateConflict},
		{"请求号相同", func(_, s *GatewayPointDecision) { s.RequestID = "request-admission" },
			specconst.CodeStateConflict},
		{"阶段顺序颠倒", func(f, s *GatewayPointDecision) {
			f.Stage, s.Stage = GatewayStagePreUpstream, GatewayStageAdmission
		}, specconst.CodeStateConflict},
		{"第二次超时回落首验", func(_, s *GatewayPointDecision) {
			s.AuthorityAvailable, s.PositiveCached = false, true
		}, specconst.CodeAuthorizationDown},
		{"第二次撤权后复用", func(_, s *GatewayPointDecision) {
			s.RevocationCommitted, s.PositiveCached = true, true
		}, specconst.CodeForbidden},
		{"第二次产生发送权", func(_, s *GatewayPointDecision) { s.FirstSendPermit = true },
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := gatewayPointFixture(GatewayStageAdmission)
			second := gatewayPointFixture(GatewayStagePreUpstream)
			if tc.change != nil {
				tc.change(&first, &second)
			}
			if got := ValidateGatewayStageLink(first, second); got != tc.want {
				t.Fatalf("双次核验判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type gatewayPointAuthorityStub struct {
	decision GatewayPointDecision
	err      error
	stage    string
}

func (s *gatewayPointAuthorityStub) VerifyGatewayPoint(
	_ context.Context, stage, _ string,
) (GatewayPointDecision, error) {
	s.stage = stage
	return s.decision, s.err
}

// TestGatewayPointAdmissionVerify 覆盖缺权威、带码错误与阶段绑定。
func TestGatewayPointAdmissionVerify(t *testing.T) {
	bare := errors.New("权威不可用")
	cases := []struct {
		name, stage string
		decision    GatewayPointDecision
		err         error
		nilStore    bool
		want        int
	}{
		{"首验在线判定", GatewayStageAdmission, gatewayPointFixture(GatewayStageAdmission), nil,
			false, specconst.CodeSuccess},
		{"复核在线判定", GatewayStagePreUpstream, gatewayPointFixture(GatewayStagePreUpstream), nil,
			false, specconst.CodeSuccess},
		{"权威未装配", GatewayStageAdmission, gatewayPointFixture(GatewayStageAdmission), nil,
			true, specconst.CodeAuthorizationDown},
		{"未登记阶段", "post_upstream", gatewayPointFixture(GatewayStageAdmission), nil,
			false, specconst.CodeAuthorizationDown},
		{"阶段错绑", GatewayStageAdmission, gatewayPointFixture(GatewayStagePreUpstream), nil,
			false, specconst.CodeStateConflict},
		{"裸错误失败关闭", GatewayStageAdmission, gatewayPointFixture(GatewayStageAdmission), bare,
			false, specconst.CodeAuthorizationDown},
		{"同键异参哨兵", GatewayStageAdmission, gatewayPointFixture(GatewayStageAdmission),
			ErrRequestMismatch, false, specconst.CodeIdempotencyConflict},
		{"带码错误沿用原码", GatewayStageAdmission, gatewayPointFixture(GatewayStageAdmission),
			specconst.Fail(specconst.CodeForbidden, "", nil), false, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &gatewayPointAuthorityStub{decision: tc.decision, err: tc.err}
			a := GatewayPointAdmission{}
			if !tc.nilStore {
				a.Authority = store
			}
			got, code := a.Verify(context.Background(), tc.stage, "invocation-0001")
			if code != tc.want || (got.RequestID != "") != (tc.want == specconst.CodeSuccess) {
				t.Fatalf("核验码 %d，期望 %d；结论 %+v", code, tc.want, got)
			}
			if tc.want == specconst.CodeSuccess && store.stage != tc.stage {
				t.Fatal("阶段未按原值传给在线权威")
			}
		})
	}
}
