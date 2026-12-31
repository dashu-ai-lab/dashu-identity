package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDPS-06 的表驱动反例：原操作持久回执、短窗重放只回原撤销时间、
// 断链／本机退出不宣称服务端已撤销、独立有效授权不受影响。
// 本期只作机制层模拟／隔离组件级证据，不作正式验收等级结论。

const (
	logoutTestSessionID = "sess_0001"
	logoutTestKey       = "logout_test_key_0001"
)

var (
	logoutTestNow       = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	logoutTestRevokedAt = logoutTestNow.Add(-time.Second)
	logoutTestWindow    = logoutTestNow.Add(30 * time.Second)
	logoutTestCutoff    = logoutTestNow.Add(8 * time.Hour)
)

func logoutTestInput() PlatformLogoutInput {
	return PlatformLogoutInput{SessionID: logoutTestSessionID,
		AccessToken: validChallenge, IdempotencyKey: logoutTestKey,
		Proof: SessionProof{KeyThumbprint: validChallenge, ProofID: "proof-0001",
			ReplayUntil: logoutTestNow.Add(time.Minute)}}
}

func logoutTestFacts() RevocationFacts {
	return RevocationFacts{SessionID: logoutTestSessionID, Device: validChallenge,
		Now: logoutTestNow, FreshnessUntil: logoutTestCutoff,
		ProofBound: true, ManagedByDirectory: true, AuthorityAvailable: true}
}

func logoutTestReceipt() RevocationReceipt {
	return RevocationReceipt{SessionID: logoutTestSessionID,
		IdempotencyKey: logoutTestKey, RevokedAt: logoutTestRevokedAt,
		OriginalOperation: true, Persisted: true, BoundDelegationsRevoked: true,
		DataFields: ExactRevocationReceiptFields()}
}

func logoutTestReplay() RevocationReplay {
	return RevocationReplay{OriginalRevokedAt: logoutTestRevokedAt,
		ReturnedRevokedAt: logoutTestRevokedAt, WindowEnd: logoutTestWindow,
		OriginalCutoff: logoutTestCutoff, Now: logoutTestNow,
		SameOriginalToken: true, DataFields: ExactRevocationReceiptFields()}
}

func logoutTestBreak() RevocationBreak {
	return RevocationBreak{Code: specconst.CodeAuthorizationDown,
		OriginalKeyRetained: true, ReplayChecked: true}
}

func logoutTestNotice() LocalLogoutNotice {
	return LocalLogoutNotice{Text: LocalLogoutNoticeText,
		OriginalKeyRetained: true, ReplayChecked: true}
}

func logoutTestOutcome(mode RevocationMode) RevocationOutcome {
	out := RevocationOutcome{Mode: mode, Facts: logoutTestFacts(),
		Receipt: logoutTestReceipt(), Replay: logoutTestReplay(),
		Break: logoutTestBreak(), Notice: logoutTestNotice()}
	return out
}

// TestValidateRevocationShape 断言退出入口形状与已核验证明。
func TestValidateRevocationShape(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*PlatformLogoutInput)
		want   int
	}{
		{"合法退出请求", nil, specconst.CodeSuccess},
		{"会话标识非法", func(in *PlatformLogoutInput) {
			in.SessionID = ".."
		}, specconst.CodeInvalidParameter},
		{"访问令牌格式非法", func(in *PlatformLogoutInput) {
			in.AccessToken = "short"
		}, specconst.CodeInvalidParameter},
		{"幂等键非法", func(in *PlatformLogoutInput) {
			in.IdempotencyKey = "short"
		}, specconst.CodeInvalidParameter},
		{"指纹格式非法", func(in *PlatformLogoutInput) {
			in.Proof.KeyThumbprint = "short"
		}, specconst.CodeUnauthenticated},
		{"缺证明编号", func(in *PlatformLogoutInput) {
			in.Proof.ProofID = ""
		}, specconst.CodeUnauthenticated},
		{"证明编号过长", func(in *PlatformLogoutInput) {
			in.Proof.ProofID = strings.Repeat("A", MaxHolderProofIDLength+1)
		}, specconst.CodeUnauthenticated},
		{"重放窗口已过", func(in *PlatformLogoutInput) {
			in.Proof.ReplayUntil = logoutTestNow
		}, specconst.CodeUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := logoutTestInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			if got := ValidateRevocationShape(in, logoutTestNow); got != tc.want {
				t.Fatalf("形状校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationFacts 断言失管与新鲜度超期失败关闭。
func TestValidateRevocationFacts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RevocationFacts)
		want   int
	}{
		{"合法权威事实", nil, specconst.CodeSuccess},
		{"会话错配", func(f *RevocationFacts) {
			f.SessionID = "other"
		}, specconst.CodeNotFound},
		{"设备指纹错配", func(f *RevocationFacts) {
			f.Device = "other"
		}, specconst.CodeUnauthenticated},
		{"已确认失管", func(f *RevocationFacts) {
			f.DeviceLost = true
		}, specconst.CodeForbidden},
		{"受管权威未确认", func(f *RevocationFacts) {
			f.ManagedByDirectory = false
		}, specconst.CodeForbidden},
		{"持有证明未绑定", func(f *RevocationFacts) {
			f.ProofBound = false
		}, specconst.CodeForbidden},
		{"权威不可用", func(f *RevocationFacts) {
			f.AuthorityAvailable = false
		}, specconst.CodeAuthorizationDown},
		{"状态超期", func(f *RevocationFacts) {
			f.Now = f.FreshnessUntil
		}, specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := logoutTestFacts()
			if tc.mutate != nil {
				tc.mutate(&facts)
			}
			if got := ValidateRevocationFacts(facts, logoutTestInput()); got != tc.want {
				t.Fatalf("事实校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationReceipt 断言原操作回执不误伤独立有效授权。
func TestValidateRevocationReceipt(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RevocationReceipt)
		want   int
	}{
		{"合法持久回执", nil, specconst.CodeSuccess},
		{"撤销独立有效授权", func(r *RevocationReceipt) {
			r.IndependentAuthorizationsRevoked = true
		}, specconst.CodeStateConflict},
		{"未撤销绑定委托", func(r *RevocationReceipt) {
			r.BoundDelegationsRevoked = false
		}, specconst.CodeStateConflict},
		{"非原操作", func(r *RevocationReceipt) {
			r.OriginalOperation = false
		}, specconst.CodeStateConflict},
		{"回执未持久", func(r *RevocationReceipt) {
			r.Persisted = false
		}, specconst.CodeStateConflict},
		{"会话标识错配", func(r *RevocationReceipt) {
			r.SessionID = "other"
		}, specconst.CodeStateConflict},
		{"幂等键错配", func(r *RevocationReceipt) {
			r.IdempotencyKey = "other_key_0001"
		}, specconst.CodeStateConflict},
		{"缺撤销时间", func(r *RevocationReceipt) {
			r.RevokedAt = time.Time{}
		}, specconst.CodeStateConflict},
		{"撤销时间在未来", func(r *RevocationReceipt) {
			r.RevokedAt = logoutTestNow.Add(time.Hour)
		}, specconst.CodeStateConflict},
		{"附加诊断字段", func(r *RevocationReceipt) {
			r.DataFields = append(r.DataFields, "trace_id")
		}, specconst.CodeInvalidStructure},
		{"字段顺序错乱", func(r *RevocationReceipt) {
			r.DataFields[0], r.DataFields[1] = r.DataFields[1], r.DataFields[0]
		}, specconst.CodeInvalidStructure},
		{"回显令牌字段", func(r *RevocationReceipt) {
			r.DataFields[1] = "refresh_token"
		}, specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receipt := logoutTestReceipt()
			if tc.mutate != nil {
				tc.mutate(&receipt)
			}
			got := ValidateRevocationReceipt(receipt, logoutTestInput(), logoutTestNow)
			if got != tc.want {
				t.Fatalf("回执核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationReplay 断言退出重放只返回原撤销时间。
func TestValidateRevocationReplay(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RevocationReplay)
		want   int
	}{
		{"合法短窗重放", nil, specconst.CodeSuccess},
		{"原令牌不真实", func(r *RevocationReplay) {
			r.SameOriginalToken = false
		}, specconst.CodeStateConflict},
		{"恢复权限", func(r *RevocationReplay) {
			r.RecoveredPermissions = true
		}, specconst.CodeStateConflict},
		{"延长回执有效期", func(r *RevocationReplay) {
			r.ExtendedWindow = true
		}, specconst.CodeStateConflict},
		{"生成新操作", func(r *RevocationReplay) {
			r.NewOperation = true
		}, specconst.CodeStateConflict},
		{"误伤独立授权", func(r *RevocationReplay) {
			r.IndependentAuthorizationsRevoked = true
		}, specconst.CodeStateConflict},
		{"短窗已过", func(r *RevocationReplay) {
			r.Now = r.WindowEnd
		}, specconst.CodeStateConflict},
		{"超原截止", func(r *RevocationReplay) {
			r.Now = r.OriginalCutoff
		}, specconst.CodeStateConflict},
		{"改写撤销时间", func(r *RevocationReplay) {
			r.ReturnedRevokedAt = logoutTestNow
		}, specconst.CodeStateConflict},
		{"原撤销时间缺失", func(r *RevocationReplay) {
			r.OriginalRevokedAt = time.Time{}
		}, specconst.CodeStateConflict},
		{"附加诊断字段", func(r *RevocationReplay) {
			r.DataFields = append(r.DataFields, "request_id")
		}, specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replay := logoutTestReplay()
			if tc.mutate != nil {
				tc.mutate(&replay)
			}
			if got := ValidateRevocationReplay(replay); got != tc.want {
				t.Fatalf("重放核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRevocationBreak 断言断链或 503 保留原键短窗核对。
func TestValidateRevocationBreak(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RevocationBreak)
		want   int
	}{
		{"身份依赖不可用", nil, specconst.CodeAuthorizationDown},
		{"必需依赖不可用", func(b *RevocationBreak) {
			b.Code = specconst.CodeDependencyUnavailable
		}, specconst.CodeDependencyUnavailable},
		{"等待上游超时", func(b *RevocationBreak) {
			b.Code = specconst.CodeUpstreamTimeout
		}, specconst.CodeUpstreamTimeout},
		{"成功码冒充结果未知", func(b *RevocationBreak) {
			b.Code = specconst.CodeSuccess
		}, specconst.CodeStateConflict},
		{"未登记选码", func(b *RevocationBreak) {
			b.Code = specconst.CodeManagedConfigError
		}, specconst.CodeStateConflict},
		{"换键重做", func(b *RevocationBreak) {
			b.OriginalKeyRetained = false
		}, specconst.CodeStateConflict},
		{"不做原键查证", func(b *RevocationBreak) {
			b.ReplayChecked = false
		}, specconst.CodeStateConflict},
		{"签发新回执", func(b *RevocationBreak) {
			b.IssuedReceipt = true
		}, specconst.CodeStateConflict},
		{"宣称已撤销", func(b *RevocationBreak) {
			b.ClaimedRevoked = true
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			br := logoutTestBreak()
			if tc.mutate != nil {
				tc.mutate(&br)
			}
			if got := ValidateRevocationBreak(br); got != tc.want {
				t.Fatalf("断链核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateLocalLogoutNotice 断言本机断开不宣称服务端已撤销。
func TestValidateLocalLogoutNotice(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*LocalLogoutNotice)
		want   int
	}{
		{"本机已退出服务端退出未确认", nil, specconst.CodeSuccess},
		{"文案被改写", func(n *LocalLogoutNotice) {
			n.Text = "已退出平台会话"
		}, specconst.CodeStateConflict},
		{"宣称服务端已撤销", func(n *LocalLogoutNotice) {
			n.ClaimsServerRevoked = true
		}, specconst.CodeStateConflict},
		{"清除原键", func(n *LocalLogoutNotice) {
			n.OriginalKeyRetained = false
		}, specconst.CodeStateConflict},
		{"不做原键查证", func(n *LocalLogoutNotice) {
			n.ReplayChecked = false
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notice := logoutTestNotice()
			if tc.mutate != nil {
				tc.mutate(&notice)
			}
			if got := ValidateLocalLogoutNotice(notice); got != tc.want {
				t.Fatalf("本机提示核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type logoutStoreStub struct {
	out   RevocationOutcome
	err   error
	calls int
}

func (s *logoutStoreStub) TryRevocation(context.Context,
	PlatformLogoutInput) (RevocationOutcome, error) {
	s.calls++
	if s.err != nil {
		return RevocationOutcome{}, s.err
	}
	return s.out, nil
}

// TestSessionRevocationAdmissionRevoke 断言协调器与带码错误沿用。
func TestSessionRevocationAdmissionRevoke(t *testing.T) {
	down := specconst.Fail(specconst.CodeDependencyUnavailable, "",
		errors.New("authoritative logout unavailable"))
	cases := []struct {
		name   string
		mode   RevocationMode
		mutate func(*logoutStoreStub, *PlatformLogoutInput, *SessionRevocationAdmission)
		err    error
		want   int
		calls  int
	}{
		{"原操作持久回执", RevocationCommitted, nil, nil, specconst.CodeSuccess, 1},
		{"短窗重放回原时间", RevocationReplayed, nil, nil, specconst.CodeSuccess, 1},
		{"断链结果未知", RevocationUnconfirmed, nil, nil, specconst.CodeAuthorizationDown, 1},
		{"本机断开未确认", RevocationLocalOnly, nil, nil, specconst.CodeUpstreamTimeout, 1},
		{"已确认失管", RevocationCommitted, nil, ErrIdentityDenied, specconst.CodeForbidden, 1},
		{"依赖不可用", RevocationCommitted, nil, down, specconst.CodeDependencyUnavailable, 1},
		{"裸错误失败关闭", RevocationCommitted, nil, errors.New("unregistered"),
			specconst.CodeAuthorizationDown, 1},
		{"同键异参", RevocationCommitted, nil, ErrRequestMismatch, specconst.CodeIdempotencyConflict, 1},
		{"事实依赖不可用", RevocationCommitted,
			func(s *logoutStoreStub, _ *PlatformLogoutInput, _ *SessionRevocationAdmission) {
				s.out.Facts.AuthorityAvailable = false
			}, nil, specconst.CodeAuthorizationDown, 1},
		{"回执误伤独立授权", RevocationCommitted,
			func(s *logoutStoreStub, _ *PlatformLogoutInput, _ *SessionRevocationAdmission) {
				s.out.Receipt.IndependentAuthorizationsRevoked = true
			}, nil, specconst.CodeStateConflict, 1},
		{"重放恢复权限", RevocationReplayed,
			func(s *logoutStoreStub, _ *PlatformLogoutInput, _ *SessionRevocationAdmission) {
				s.out.Replay.RecoveredPermissions = true
			}, nil, specconst.CodeStateConflict, 1},
		{"断链宣称已撤销", RevocationUnconfirmed,
			func(s *logoutStoreStub, _ *PlatformLogoutInput, _ *SessionRevocationAdmission) {
				s.out.Break.ClaimedRevoked = true
			}, nil, specconst.CodeStateConflict, 1},
		{"本机断开宣称服务端撤销", RevocationLocalOnly,
			func(s *logoutStoreStub, _ *PlatformLogoutInput, _ *SessionRevocationAdmission) {
				s.out.Notice.ClaimsServerRevoked = true
			}, nil, specconst.CodeStateConflict, 1},
		{"未知模式", "UNKNOWN", nil, nil, specconst.CodeStateConflict, 1},
		{"输入非法不读权威", RevocationCommitted,
			func(_ *logoutStoreStub, in *PlatformLogoutInput, _ *SessionRevocationAdmission) {
				in.AccessToken = "short"
			}, nil, specconst.CodeInvalidParameter, 0},
		{"缺仓储", RevocationCommitted,
			func(_ *logoutStoreStub, _ *PlatformLogoutInput, a *SessionRevocationAdmission) {
				a.Store = nil
			}, nil, specconst.CodeAuthorizationDown, 0},
		{"缺权威时钟", RevocationCommitted,
			func(_ *logoutStoreStub, _ *PlatformLogoutInput, a *SessionRevocationAdmission) {
				a.Now = nil
			}, nil, specconst.CodeAuthorizationDown, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &logoutStoreStub{out: logoutTestOutcome(tc.mode), err: tc.err}
			a := &SessionRevocationAdmission{Store: store,
				Now: func() time.Time { return logoutTestNow }}
			in := logoutTestInput()
			if tc.mutate != nil {
				tc.mutate(store, &in, a)
			}
			out, code := a.Revoke(context.Background(), in)
			if code != tc.want || store.calls != tc.calls {
				t.Fatalf("退出码=%d 调用=%d，期望 %d/%d", code, store.calls, tc.want, tc.calls)
			}
			if code == specconst.CodeSuccess && !out.RevokedAt.Equal(logoutTestRevokedAt) {
				t.Fatal("成功回执未返回原撤销时间")
			}
			if code != specconst.CodeSuccess && !out.RevokedAt.IsZero() {
				t.Fatal("失败退出返回了撤销回执")
			}
		})
	}
}

// TestPlatformSessionRevocationConstants 核对登记值与门禁状态不提级。
func TestPlatformSessionRevocationConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"回执字段数量", RevocationReceiptFields, 2},
		{"依赖不可用状态", specconst.StatusOf(specconst.CodeAuthorizationDown), 503},
		{"等待上游超时状态", specconst.StatusOf(specconst.CodeUpstreamTimeout), 504},
		{"身份拒绝状态", specconst.StatusOf(specconst.CodeForbidden), 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if LocalLogoutNoticeText != "本机已退出，服务端退出未确认" ||
		GatePendingStatus != "GATE_PENDING" || CandidateEnabled(CandidateTenantKind, true) {
		t.Fatal("5.5 实现不得改写本机提示或提级候选门禁")
	}
}
