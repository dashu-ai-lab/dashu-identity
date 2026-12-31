package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDPS-05 的表驱动反例：单次轮换与绝对截止不变、短窗恢复、
// 已确认失管／依赖不可用失败关闭、凭证族异常复用撤销与并发竞态。
// 并发用例以互斥条件写模拟，只作机制层模拟／隔离组件级证据。

const (
	renewalTestWorkers   = 8
	renewalTestSessionID = "sess_0001"
	renewalTestKey       = "renewal_test_key_0001"
)

var (
	renewalTestNow     = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	renewalTestSession = renewalTestNow.Add(24 * time.Hour)
	renewalTestWindow  = renewalTestNow.Add(30 * time.Second)
)

func renewalTestInput() SessionRenewalInput {
	return SessionRenewalInput{SessionID: renewalTestSessionID,
		RefreshToken: validChallenge, IdempotencyKey: renewalTestKey,
		Proof: SessionProof{KeyThumbprint: validChallenge, ProofID: "proof-0001",
			ReplayUntil: renewalTestNow.Add(time.Minute)}}
}

func renewalTestFacts() RenewalFacts {
	return RenewalFacts{SessionID: renewalTestSessionID, Device: validChallenge,
		SessionEnd: renewalTestSession, RecoverUntil: renewalTestWindow,
		Now: renewalTestNow, DeviceProofBound: true, ManagedByDirectory: true,
		AuthorityAvailable: true}
}

func renewalTestSessionResult() PlatformSession {
	return PlatformSession{SessionID: renewalTestSessionID,
		AccessToken: "new_access_token_0001", RefreshToken: "new_refresh_token_0001",
		TokenType:        PlatformTokenType,
		AccessExpiresAt:  renewalTestNow.Add(10 * time.Minute),
		RefreshExpiresAt: renewalTestNow.Add(8 * time.Hour),
		SessionExpiresAt: renewalTestSession}
}

func renewalRotationReceipt() RenewalReceipt {
	return RenewalReceipt{Session: renewalTestSessionResult(),
		RotationCount: RenewalSingleRotation, ConditionalWrite: true,
		PresentedRefreshToken: renewalTestInput().RefreshToken,
		RecoverUntil:          renewalTestWindow, OriginalSessionEnd: renewalTestSession,
		Now: renewalTestNow}
}

func renewalRecoveryReceipt() RenewalReceipt {
	out := renewalRotationReceipt()
	out.RotationCount, out.Recovered = RenewalNotRotated, true
	out.SameDevice, out.SameOldToken, out.SameKey = true, true, true
	out.SameRequest, out.CurrentGeneration = true, true
	return out
}

// TestValidateRenewalShape 断言续期入口形状与原生证明的形状。
func TestValidateRenewalShape(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SessionRenewalInput)
		want   int
	}{
		{"合法续期请求", nil, specconst.CodeSuccess},
		{"会话标识非法", func(in *SessionRenewalInput) {
			in.SessionID = ".."
		}, specconst.CodeInvalidParameter},
		{"刷新令牌格式非法", func(in *SessionRenewalInput) {
			in.RefreshToken = "short"
		}, specconst.CodeInvalidParameter},
		{"幂等键非法", func(in *SessionRenewalInput) {
			in.IdempotencyKey = "short"
		}, specconst.CodeInvalidParameter},
		{"指纹格式非法", func(in *SessionRenewalInput) {
			in.Proof.KeyThumbprint = "short"
		}, specconst.CodeUnauthenticated},
		{"缺证明编号", func(in *SessionRenewalInput) {
			in.Proof.ProofID = ""
		}, specconst.CodeUnauthenticated},
		{"证明编号过长", func(in *SessionRenewalInput) {
			in.Proof.ProofID = strings.Repeat("A", MaxHolderProofIDLength+1)
		}, specconst.CodeUnauthenticated},
		{"重放窗口已过", func(in *SessionRenewalInput) {
			in.Proof.ReplayUntil = renewalTestNow
		}, specconst.CodeUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := renewalTestInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			if got := ValidateRenewalShape(in, renewalTestNow); got != tc.want {
				t.Fatalf("形状校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRenewalFacts 断言失管 403001 与依赖不可用 503002 失败关闭。
func TestValidateRenewalFacts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RenewalFacts)
		want   int
	}{
		{"合法权威事实", nil, specconst.CodeSuccess},
		{"会话错配", func(f *RenewalFacts) {
			f.SessionID = "other"
		}, specconst.CodeNotFound},
		{"设备指纹错配", func(f *RenewalFacts) {
			f.Device = "other"
		}, specconst.CodeUnauthenticated},
		{"已确认失管", func(f *RenewalFacts) {
			f.DeviceLost = true
		}, specconst.CodeForbidden},
		{"受管权威未确认", func(f *RenewalFacts) {
			f.ManagedByDirectory = false
		}, specconst.CodeForbidden},
		{"持有证明未绑定", func(f *RenewalFacts) {
			f.DeviceProofBound = false
		}, specconst.CodeForbidden},
		{"依赖不可用", func(f *RenewalFacts) {
			f.AuthorityAvailable = false
		}, specconst.CodeAuthorizationDown},
		{"状态过期且依赖不可用", func(f *RenewalFacts) {
			f.Now, f.AuthorityAvailable = f.SessionEnd, false
		}, specconst.CodeAuthorizationDown},
		{"绝对截止已过", func(f *RenewalFacts) {
			f.Now = f.SessionEnd
		}, specconst.CodeExpiredCredential},
		{"会话已撤销", func(f *RenewalFacts) {
			f.Revoked = true
		}, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := renewalTestFacts()
			if tc.mutate != nil {
				tc.mutate(&facts)
			}
			if got := ValidateRenewalFacts(facts, renewalTestInput()); got != tc.want {
				t.Fatalf("事实校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRenewalRotation 断言条件写只轮换一次且绝对截止不变。
func TestValidateRenewalRotation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RenewalReceipt)
		want   int
	}{
		{"合法单次轮换", nil, specconst.CodeSuccess},
		{"未轮换", func(r *RenewalReceipt) {
			r.RotationCount = RenewalNotRotated
		}, specconst.CodeStateConflict},
		{"轮换两次", func(r *RenewalReceipt) {
			r.RotationCount = RenewalSingleRotation + 1
		}, specconst.CodeStateConflict},
		{"无条件写", func(r *RenewalReceipt) {
			r.ConditionalWrite = false
		}, specconst.CodeStateConflict},
		{"延长绝对截止", func(r *RenewalReceipt) {
			r.Session.SessionExpiresAt = renewalTestSession.Add(time.Hour)
		}, specconst.CodeStateConflict},
		{"回执截止与权威截止不符", func(r *RenewalReceipt) {
			r.OriginalSessionEnd = renewalTestSession.Add(time.Hour)
		}, specconst.CodeStateConflict},
		{"沿用旧刷新令牌", func(r *RenewalReceipt) {
			r.Session.RefreshToken = renewalTestInput().RefreshToken
		}, specconst.CodeStateConflict},
		{"幂等键绑定错配", func(r *RenewalReceipt) {
			r.PresentedRefreshToken = "other"
		}, specconst.CodeStateConflict},
		{"要求有效访问令牌", func(r *RenewalReceipt) {
			r.RequiresValidAccessToken = true
		}, specconst.CodeStateConflict},
		{"误标为短窗恢复", func(r *RenewalReceipt) {
			r.Recovered = true
		}, specconst.CodeStateConflict},
		{"凭证族已撤销", func(r *RenewalReceipt) {
			r.FamilyRevoked = true
		}, specconst.CodeStateConflict},
		{"会话形状错误", func(r *RenewalReceipt) {
			r.Session.AccessExpiresAt = renewalTestNow
		}, specconst.CodeUpstreamInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receipt := renewalRotationReceipt()
			if tc.mutate != nil {
				tc.mutate(&receipt)
			}
			got := ValidateRenewalRotation(receipt, renewalTestInput(), renewalTestNow)
			if got != tc.want {
				t.Fatalf("轮换核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRenewalRecovery 断言短窗恢复只回原结果且不延长截止。
func TestValidateRenewalRecovery(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RenewalReceipt)
		want   int
	}{
		{"合法短窗恢复", nil, specconst.CodeSuccess},
		{"恢复窗已过", func(r *RenewalReceipt) {
			r.RecoverUntil = renewalTestNow
		}, specconst.CodeStateConflict},
		{"恢复窗越过绝对截止", func(r *RenewalReceipt) {
			r.RecoverUntil = renewalTestSession.Add(time.Hour)
		}, specconst.CodeStateConflict},
		{"当前代已推进", func(r *RenewalReceipt) {
			r.CurrentGeneration = false
		}, specconst.CodeStateConflict},
		{"设备不同", func(r *RenewalReceipt) {
			r.SameDevice = false
		}, specconst.CodeStateConflict},
		{"旧令牌不同", func(r *RenewalReceipt) {
			r.SameOldToken = false
		}, specconst.CodeStateConflict},
		{"幂等键不同", func(r *RenewalReceipt) {
			r.SameKey = false
		}, specconst.CodeStateConflict},
		{"请求摘要不同", func(r *RenewalReceipt) {
			r.SameRequest = false
		}, specconst.CodeStateConflict},
		{"延长绝对截止", func(r *RenewalReceipt) {
			r.Session.SessionExpiresAt = renewalTestSession.Add(time.Hour)
		}, specconst.CodeStateConflict},
		{"重新签发旧令牌", func(r *RenewalReceipt) {
			r.Session.RefreshToken = renewalTestInput().RefreshToken
		}, specconst.CodeStateConflict},
		{"要求有效访问令牌", func(r *RenewalReceipt) {
			r.RequiresValidAccessToken = true
		}, specconst.CodeStateConflict},
		{"实际发生轮换", func(r *RenewalReceipt) {
			r.RotationCount = RenewalSingleRotation
		}, specconst.CodeStateConflict},
		{"凭证族已撤销", func(r *RenewalReceipt) {
			r.FamilyRevoked = true
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receipt := renewalRecoveryReceipt()
			if tc.mutate != nil {
				tc.mutate(&receipt)
			}
			got := ValidateRenewalRecovery(receipt, renewalTestInput(), renewalTestNow)
			if got != tc.want {
				t.Fatalf("恢复核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRenewalReuseRevocation 断言异常复用撤销整个凭证族。
func TestValidateRenewalReuseRevocation(t *testing.T) {
	revoked := func() RenewalReceipt {
		return RenewalReceipt{RotationCount: RenewalNotRotated,
			ConditionalWrite: true, FamilyRevoked: true}
	}
	cases := []struct {
		name   string
		mutate func(*RenewalReceipt)
		want   int
	}{
		{"已撤销整个凭证族", nil, specconst.CodeForbidden},
		{"未撤销凭证族", func(r *RenewalReceipt) {
			r.FamilyRevoked = false
		}, specconst.CodeStateConflict},
		{"无条件写", func(r *RenewalReceipt) {
			r.ConditionalWrite = false
		}, specconst.CodeStateConflict},
		{"误标短窗恢复", func(r *RenewalReceipt) {
			r.Recovered = true
		}, specconst.CodeStateConflict},
		{"发生轮换", func(r *RenewalReceipt) {
			r.RotationCount = RenewalSingleRotation
		}, specconst.CodeStateConflict},
		{"回显会话标识", func(r *RenewalReceipt) {
			r.Session.SessionID = renewalTestSessionID
		}, specconst.CodeStateConflict},
		{"回显访问令牌", func(r *RenewalReceipt) {
			r.Session.AccessToken = "leak"
		}, specconst.CodeStateConflict},
		{"回显刷新令牌", func(r *RenewalReceipt) {
			r.Session.RefreshToken = "leak"
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receipt := revoked()
			if tc.mutate != nil {
				tc.mutate(&receipt)
			}
			if got := ValidateRenewalReuseRevocation(receipt); got != tc.want {
				t.Fatalf("复用撤销核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type renewalStoreStub struct {
	out   RenewalOutcome
	err   error
	calls int
}

func (s *renewalStoreStub) TryRenewal(context.Context,
	SessionRenewalInput) (RenewalOutcome, error) {
	s.calls++
	if s.err != nil {
		return RenewalOutcome{}, s.err
	}
	return s.out, nil
}

// TestRenewalAdmissionRotate 断言协调器与带码错误沿用。
func TestRenewalAdmissionRotate(t *testing.T) {
	down := specconst.Fail(specconst.CodeDependencyUnavailable, "",
		errors.New("authoritative renewal unavailable"))
	rotation := func() RenewalOutcome {
		return RenewalOutcome{Facts: renewalTestFacts(), Receipt: renewalRotationReceipt()}
	}
	cases := []struct {
		name   string
		mutate func(*renewalStoreStub, *SessionRenewalInput, *RenewalAdmission)
		err    error
		want   int
		calls  int
	}{
		{"单次轮换", nil, nil, specconst.CodeSuccess, 1},
		{"短窗恢复", func(s *renewalStoreStub, _ *SessionRenewalInput,
			_ *RenewalAdmission) {
			s.out.Receipt = renewalRecoveryReceipt()
		}, nil, specconst.CodeSuccess, 1},
		{"异常复用撤销", func(s *renewalStoreStub, _ *SessionRenewalInput,
			_ *RenewalAdmission) {
			s.out.Receipt = RenewalReceipt{ConditionalWrite: true, FamilyRevoked: true}
		}, nil, specconst.CodeForbidden, 1},
		{"已确认失管", nil, ErrIdentityDenied, specconst.CodeForbidden, 1},
		{"依赖不可用", nil, down, specconst.CodeDependencyUnavailable, 1},
		{"裸错误失败关闭", nil, errors.New("unregistered"), specconst.CodeAuthorizationDown, 1},
		{"同键异参", nil, ErrRequestMismatch, specconst.CodeIdempotencyConflict, 1},
		{"权威事实失管", func(s *renewalStoreStub, _ *SessionRenewalInput,
			_ *RenewalAdmission) {
			s.out.Facts.DeviceLost = true
		}, nil, specconst.CodeForbidden, 1},
		{"事实依赖不可用", func(s *renewalStoreStub, _ *SessionRenewalInput,
			_ *RenewalAdmission) {
			s.out.Facts.AuthorityAvailable = false
		}, nil, specconst.CodeAuthorizationDown, 1},
		{"事实不变量冲突", func(s *renewalStoreStub, _ *SessionRenewalInput,
			_ *RenewalAdmission) {
			s.out.Facts.SessionID = "other"
		}, nil, specconst.CodeNotFound, 1},
		{"回执不变量冲突", func(s *renewalStoreStub, _ *SessionRenewalInput,
			_ *RenewalAdmission) {
			s.out.Receipt.ConditionalWrite = false
		}, nil, specconst.CodeStateConflict, 1},
		{"输入非法不读权威", func(_ *renewalStoreStub, in *SessionRenewalInput,
			_ *RenewalAdmission) {
			in.RefreshToken = "short"
		}, nil, specconst.CodeInvalidParameter, 0},
		{"缺仓储", func(_ *renewalStoreStub, _ *SessionRenewalInput,
			a *RenewalAdmission) {
			a.Store = nil
		}, nil, specconst.CodeAuthorizationDown, 0},
		{"缺权威时钟", func(_ *renewalStoreStub, _ *SessionRenewalInput,
			a *RenewalAdmission) {
			a.Now = nil
		}, nil, specconst.CodeAuthorizationDown, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &renewalStoreStub{out: rotation(), err: tc.err}
			a := &RenewalAdmission{Store: store,
				Now: func() time.Time { return renewalTestNow }}
			in := renewalTestInput()
			if tc.mutate != nil {
				tc.mutate(store, &in, a)
			}
			out, code := a.Rotate(context.Background(), in)
			if code != tc.want || store.calls != tc.calls {
				t.Fatalf("续期码=%d 调用=%d，期望 %d/%d", code, store.calls, tc.want, tc.calls)
			}
			if code == specconst.CodeSuccess && out.SessionID != renewalTestSessionID {
				t.Fatal("成功回执未含会话标识")
			}
			if code != specconst.CodeSuccess && out.SessionID != "" {
				t.Fatal("失败续期返回了会话结果")
			}
		})
	}
}

// renewalRaceStore 用互斥条件写模拟会话代次推进，供竞态用例核对。
type renewalRaceStore struct {
	mu        sync.Mutex
	rotations int
	original  RenewalReceipt
}

func (s *renewalRaceStore) TryRenewal(context.Context,
	SessionRenewalInput) (RenewalOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := RenewalOutcome{Facts: renewalTestFacts(), Receipt: s.original}
	if s.rotations == RenewalNotRotated {
		s.rotations = RenewalSingleRotation
		out.Receipt = renewalRotationReceipt()
		s.original = renewalRecoveryReceipt()
		return out, nil
	}
	// 代次已推进的并发请求只回原结果，不再签发第二份令牌。
	out.Receipt = s.original
	return out, nil
}

// TestConcurrentRenewalRotationUnderRace 断言并发续期只轮换一次。
// 条件写由互斥代次坐标模拟，真实联库条件写仍按外部 DSN 阻塞登记。
func TestConcurrentRenewalRotationUnderRace(t *testing.T) {
	store := &renewalRaceStore{}
	a := &RenewalAdmission{Store: store, Now: func() time.Time { return renewalTestNow }}
	var wg sync.WaitGroup
	codes := make(chan int, renewalTestWorkers)
	ends := make(chan time.Time, renewalTestWorkers)
	for i := 0; i < renewalTestWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, code := a.Rotate(context.Background(), renewalTestInput())
			codes <- code
			ends <- out.SessionExpiresAt
		}()
	}
	wg.Wait()
	close(codes)
	close(ends)
	for code := range codes {
		t.Run("并发结果", func(t *testing.T) {
			if code != specconst.CodeSuccess {
				t.Fatalf("并发续期返回 %d，期望成功或正式状态冲突", code)
			}
		})
	}
	for end := range ends {
		t.Run("绝对截止", func(t *testing.T) {
			if !end.Equal(renewalTestSession) {
				t.Fatal("并发续期改变了会话绝对截止")
			}
		})
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.rotations != RenewalSingleRotation {
		t.Fatalf("轮换次数 %d，期望 %d", store.rotations, RenewalSingleRotation)
	}
}

// TestPlatformSessionRenewalConstants 核对登记值与门禁状态不提级。
func TestPlatformSessionRenewalConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"单次轮换", RenewalSingleRotation, 1},
		{"恢复不轮换", RenewalNotRotated, 0},
		{"失管状态", specconst.StatusOf(specconst.CodeForbidden), 403},
		{"依赖不可用状态", specconst.StatusOf(specconst.CodeAuthorizationDown), 503},
		{"幂等冲突状态", specconst.StatusOf(specconst.CodeIdempotencyConflict), 409},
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
