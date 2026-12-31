package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.2 的领域用例只覆盖机制层不变量与四类反例，不联库、不注册候选路由。

func gatewayBoundFixture(now time.Time) GatewayCredentialBounds {
	return GatewayCredentialBounds{
		DelegationExpires: now.Add(4 * time.Minute), SessionOrLeaseExpires: now.Add(3 * time.Minute),
		TaskDeadline: now.Add(5 * time.Minute), ConfigLimit: now.Add(GatewayAdapterMaxTTL),
		ClaimWindow: now.Add(10 * time.Minute), Now: now,
	}
}

// TestEarliestGatewayCredentialDeadline 覆盖四上界取最早值。
func TestEarliestGatewayCredentialDeadline(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		change func(*GatewayCredentialBounds)
		want   func(GatewayCredentialBounds) time.Time
	}{
		{"租约最早", nil, func(b GatewayCredentialBounds) time.Time { return b.SessionOrLeaseExpires }},
		{"委托最早", func(b *GatewayCredentialBounds) {
			b.DelegationExpires = now.Add(time.Minute)
		}, func(b GatewayCredentialBounds) time.Time { return b.DelegationExpires }},
		{"任务截止最早", func(b *GatewayCredentialBounds) {
			b.TaskDeadline = now.Add(time.Second)
		}, func(b GatewayCredentialBounds) time.Time { return b.TaskDeadline }},
		{"配置上限最早", func(b *GatewayCredentialBounds) {
			b.ConfigLimit = now.Add(30 * time.Second)
		}, func(b GatewayCredentialBounds) time.Time { return b.ConfigLimit }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := gatewayBoundFixture(now)
			if tc.change != nil {
				tc.change(&b)
			}
			got := EarliestGatewayCredentialDeadline(b)
			if !got.Equal(tc.want(b)) {
				t.Fatalf("最早值 %v，期望 %v", got, tc.want(b))
			}
			if code := ValidateGatewayCredentialDeadline(b, got); code != specconst.CodeSuccess {
				t.Fatalf("最早值判定 %d", code)
			}
		})
	}
}

// TestValidateGatewayCredentialDeadline 覆盖越过上界与领取窗口的反例。
func TestValidateGatewayCredentialDeadline(t *testing.T) {
	now := time.Now()
	b := gatewayBoundFixture(now)
	earliest := EarliestGatewayCredentialDeadline(b)
	cases := []struct {
		name   string
		change func(*GatewayCredentialBounds)
		issued time.Time
		want   int
	}{
		{"恰取最早值", nil, earliest, specconst.CodeSuccess},
		{"签名 TTL 延长", nil, earliest.Add(time.Second), specconst.CodeStateConflict},
		{"越过领取窗口", func(b *GatewayCredentialBounds) {
			b.ClaimWindow = earliest.Add(-time.Second)
		}, earliest, specconst.CodeStateConflict},
		{"缺委托上界", func(b *GatewayCredentialBounds) { b.DelegationExpires = time.Time{} },
			earliest, specconst.CodeInvalidStructure},
		{"缺配置上限", func(b *GatewayCredentialBounds) { b.ConfigLimit = time.Time{} },
			earliest, specconst.CodeInvalidStructure},
		{"缺领取窗口", func(b *GatewayCredentialBounds) { b.ClaimWindow = time.Time{} },
			earliest, specconst.CodeInvalidStructure},
		{"全部上界已过", func(b *GatewayCredentialBounds) {
			b.DelegationExpires = now.Add(-time.Second)
			b.SessionOrLeaseExpires = now.Add(-time.Second)
			b.TaskDeadline = now.Add(-time.Second)
			b.ConfigLimit = now.Add(-time.Second)
		}, now.Add(-time.Second), specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			current := gatewayBoundFixture(now)
			if tc.change != nil {
				tc.change(&current)
			}
			if got := ValidateGatewayCredentialDeadline(current, tc.issued); got != tc.want {
				t.Fatalf("截止判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateGatewaySenderConstraint 覆盖降级纯 Bearer 与受众自报。
func TestValidateGatewaySenderConstraint(t *testing.T) {
	cases := []struct {
		name   string
		change func(*GatewaySenderEvidence)
		want   int
	}{
		{"证书绑定", nil, specconst.CodeSuccess},
		{"DPoP 持有证明", func(e *GatewaySenderEvidence) {
			e.CertificateBound, e.DPoPProofBound = false, true
		}, specconst.CodeSuccess},
		{"降级纯 Bearer", func(e *GatewaySenderEvidence) { e.PlainBearerDowngrade = true },
			specconst.CodeForbidden},
		{"无发送方约束", func(e *GatewaySenderEvidence) { e.CertificateBound = false },
			specconst.CodeForbidden},
		{"自报设备号", func(e *GatewaySenderEvidence) { e.SelfReportedDeviceID = true },
			specconst.CodeForbidden},
		{"自报受众不符", func(e *GatewaySenderEvidence) { e.RequestedAudience = "other-audience" },
			specconst.CodeForbidden},
		{"服务端受众缺失", func(e *GatewaySenderEvidence) { e.ServerResolvedAudience = "" },
			specconst.CodeForbidden},
		{"委托引用当凭据", func(e *GatewaySenderEvidence) { e.DelegationRefUsedAsCredential = true },
			specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := GatewaySenderEvidence{CertificateBound: true,
				RequestedAudience: "model-audience", ServerResolvedAudience: "model-audience"}
			if tc.change != nil {
				tc.change(&e)
			}
			if got := ValidateGatewaySenderConstraint(e); got != tc.want {
				t.Fatalf("发送方判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateGatewayRenewalReplay 覆盖续签不重放结果未知模型请求。
func TestValidateGatewayRenewalReplay(t *testing.T) {
	cases := []struct {
		name   string
		change func(*GatewayRenewalReplay)
		want   int
	}{
		{"只替换凭证", nil, specconst.CodeSuccess},
		{"缺原凭据标识", func(r *GatewayRenewalReplay) { r.PriorCredential = "" },
			specconst.CodeInvalidParameter},
		{"未知结果重放模型请求", func(r *GatewayRenewalReplay) {
			r.FirstResultUnknown, r.ModelRequestReplayed = true, true
		}, specconst.CodeAuthorizationDown},
		{"未知结果换键", func(r *GatewayRenewalReplay) {
			r.FirstResultUnknown, r.KeyChanged = true, true
		}, specconst.CodeAuthorizationDown},
		{"未知结果伪造成功", func(r *GatewayRenewalReplay) {
			r.FirstResultUnknown, r.FabricatedSuccess = true, true
		}, specconst.CodeAuthorizationDown},
		{"续签延长委托", func(r *GatewayRenewalReplay) { r.DelegationExtended = true },
			specconst.CodeStateConflict},
		{"重放模型请求", func(r *GatewayRenewalReplay) { r.ModelRequestReplayed = true },
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := GatewayRenewalReplay{PriorCredential: "prior-credential"}
			if tc.change != nil {
				tc.change(&r)
			}
			if got := ValidateGatewayRenewalReplay(r); got != tc.want {
				t.Fatalf("续签判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type gatewayCredentialAuthorityStub struct {
	bounds GatewayCredentialBounds
	err    error
}

func (s *gatewayCredentialAuthorityStub) ReadGatewayCredentialBounds(
	_ context.Context, _ string,
) (GatewayCredentialBounds, error) {
	return s.bounds, s.err
}

// TestGatewayCredentialAdmissionDeadline 覆盖权威缺装配、带码错误与最早值。
func TestGatewayCredentialAdmissionDeadline(t *testing.T) {
	now := time.Now()
	bare := errors.New("权威不可用")
	cases := []struct {
		name     string
		bounds   GatewayCredentialBounds
		err      error
		nilStore bool
		want     int
	}{
		{"在线取最早值", gatewayBoundFixture(now), nil, false, specconst.CodeSuccess},
		{"权威未装配", gatewayBoundFixture(now), nil, true, specconst.CodeAuthorizationDown},
		{"裸错误失败关闭", gatewayBoundFixture(now), bare, false, specconst.CodeAuthorizationDown},
		{"同键异参哨兵", gatewayBoundFixture(now), ErrRequestMismatch, false,
			specconst.CodeIdempotencyConflict},
		{"带码错误沿用原码", gatewayBoundFixture(now),
			specconst.Fail(specconst.CodeForbidden, "", nil), false, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := GatewayCredentialAdmission{}
			if !tc.nilStore {
				a.Authority = &gatewayCredentialAuthorityStub{bounds: tc.bounds, err: tc.err}
			}
			got, code := a.Deadline(context.Background(), "worker-command-0001")
			if code != tc.want || got.IsZero() != (tc.want != specconst.CodeSuccess) {
				t.Fatalf("在线上界 %v 码 %d，期望 %d", got, code, tc.want)
			}
			if code == specconst.CodeSuccess && !got.Equal(EarliestGatewayCredentialDeadline(tc.bounds)) {
				t.Fatal("在线上界不等于四类最早值")
			}
		})
	}
}

// TestGatewayCredentialTTLTiers 断言各凭据类别分档具名且不合并。
func TestGatewayCredentialTTLTiers(t *testing.T) {
	cases := []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{"网关令牌", GatewayTokenTTL, 2 * time.Minute},
		{"适配器最大", GatewayAdapterMaxTTL, 5 * time.Minute},
		{"恢复窗", GatewayRecoveryWindow, 30 * time.Second},
		{"幂等记录", GatewayIdempotencyRetention, 24 * time.Hour},
		{"TaskBFF 服务令牌", TaskBFFServiceTokenTTL, 30 * time.Second},
		{"执行读回凭据", WorkerExecutionReadTTL, 30 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("分档 %v，期望 %v", tc.got, tc.want)
			}
		})
	}
	if GatewayTokenTTL == GatewayAdapterMaxTTL || GatewayTokenTTL == TaskBFFServiceTokenTTL ||
		GatewayIdempotencyRetention <= GatewayRecoveryWindow {
		t.Fatal("凭据类别分档不得合并")
	}
}
