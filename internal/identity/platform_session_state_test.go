package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDPS-04 的表驱动反例：终态不复活、只读三字段、旧令牌拒绝、
// 设备号不能替代原生证明、刷新凭证不进日志或响应诊断。
// 本期只作机制层模拟／隔离组件级证据，不作正式验收等级结论。

const (
	stateTestSessionID = "sess_0001"
	stateTestDeviceID  = "device-0001"
)

var stateTestNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func stateTestStatus() SessionStatus {
	return SessionStatus{SessionID: stateTestSessionID, Status: SessionStoredActive,
		SessionExpiresAt: stateTestNow.Add(24 * time.Hour)}
}

func stateTestHolder() NativeHolderEvidence {
	return NativeHolderEvidence{
		Proof: SessionProof{KeyThumbprint: validChallenge, ProofID: "proof-0001",
			ReplayUntil: stateTestNow.Add(time.Minute)},
		DeviceID: stateTestDeviceID, NativeKeyVerified: true,
	}
}

func stateTerminalRead() TerminalSessionRead {
	return TerminalSessionRead{Code: specconst.CodeForbidden,
		State: SessionRevoked, RecoveredState: SessionRevoked}
}

// TestMapStoredSessionState 断言试点仓储事实只作只读状态映射。
func TestMapStoredSessionState(t *testing.T) {
	cases := []struct {
		name    string
		stored  string
		revoked bool
		now     time.Time
		want    PlatformSessionState
	}{
		{"有效会话", SessionStoredActive, false, stateTestNow, SessionActive},
		{"已撤销", SessionStoredActive, true, stateTestNow, SessionRevoked},
		{"已过期", SessionStoredActive, false, stateTestNow.Add(24 * time.Hour), SessionExpired},
		{"撤销与过期并存", SessionStoredActive, true, stateTestNow.Add(24 * time.Hour), SessionRevoked},
		{"未知仓储状态", "unknown", false, stateTestNow, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MapStoredSessionState(tc.stored, tc.revoked, tc.now,
				stateTestNow.Add(24*time.Hour))
			if got != tc.want {
				t.Fatalf("状态映射 %q，期望 %q", got, tc.want)
			}
		})
	}
}

// TestValidateSessionStateTransition 断言终态不可恢复、跃迁不可跨类。
func TestValidateSessionStateTransition(t *testing.T) {
	cases := []struct {
		name     string
		from, to PlatformSessionState
		want     int
	}{
		{"撤销跃迁", SessionActive, SessionRevoked, specconst.CodeSuccess},
		{"过期跃迁", SessionActive, SessionExpired, specconst.CodeSuccess},
		{"有效态无跃迁", SessionActive, SessionActive, specconst.CodeSuccess},
		{"撤销态无跃迁", SessionRevoked, SessionRevoked, specconst.CodeSuccess},
		{"过期态无跃迁", SessionExpired, SessionExpired, specconst.CodeSuccess},
		{"撤销态复活", SessionRevoked, SessionActive, specconst.CodeStateConflict},
		{"过期态复活", SessionExpired, SessionActive, specconst.CodeStateConflict},
		{"撤销改为过期", SessionRevoked, SessionExpired, specconst.CodeStateConflict},
		{"过期改为撤销", SessionExpired, SessionRevoked, specconst.CodeStateConflict},
		{"未知态起点", "", SessionRevoked, specconst.CodeStateConflict},
		{"未知态终点", SessionActive, "", specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ValidateSessionStateTransition(tc.from, tc.to)
			if got != tc.want {
				t.Fatalf("跃迁返回 %d，期望 %d", got, tc.want)
			}
		})
	}
	for _, terminal := range terminalSessionStates {
		t.Run("终态判定"+string(terminal), func(t *testing.T) {
			if !IsTerminalSessionState(terminal) || IsTerminalSessionState(SessionActive) {
				t.Fatal("终态判定与登记状态不一致")
			}
		})
	}
}

// TestValidateSessionStatus 断言只读查询精确三字段且不含凭证。
func TestValidateSessionStatus(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SessionStatus, *[]string)
		want   int
	}{
		{"合法只读状态", nil, specconst.CodeSuccess},
		{"附加访问令牌", func(_ *SessionStatus, f *[]string) {
			*f = append(*f, "access_token")
		}, specconst.CodeInvalidStructure},
		{"附加刷新令牌", func(_ *SessionStatus, f *[]string) {
			*f = append(*f, "refresh_token")
		}, specconst.CodeInvalidStructure},
		{"替换成设备号", func(_ *SessionStatus, f *[]string) {
			(*f)[0] = "device_id"
		}, specconst.CodeInvalidStructure},
		{"缺字段", func(_ *SessionStatus, f *[]string) {
			*f = (*f)[:2]
		}, specconst.CodeInvalidStructure},
		{"字段顺序错乱", func(_ *SessionStatus, f *[]string) {
			(*f)[0], (*f)[1] = (*f)[1], (*f)[0]
		}, specconst.CodeInvalidStructure},
		{"字段重复", func(_ *SessionStatus, f *[]string) {
			(*f)[1] = (*f)[0]
		}, specconst.CodeInvalidStructure},
		{"状态写成终态", func(s *SessionStatus, _ *[]string) {
			s.Status = string(SessionRevoked)
		}, specconst.CodeUpstreamInvalidResponse},
		{"会话标识非法", func(s *SessionStatus, _ *[]string) {
			s.SessionID = ".."
		}, specconst.CodeUpstreamInvalidResponse},
		{"绝对截止已过", func(s *SessionStatus, _ *[]string) {
			s.SessionExpiresAt = stateTestNow
		}, specconst.CodeUpstreamInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, fields := stateTestStatus(), ExactSessionStatusFields()
			if tc.mutate != nil {
				tc.mutate(&status, &fields)
			}
			if got := ValidateSessionStatus(status, fields, stateTestNow); got != tc.want {
				t.Fatalf("状态核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateTerminalSessionRead 断言旧令牌读终态会话只返回正式错误。
func TestValidateTerminalSessionRead(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*TerminalSessionRead)
		want   int
	}{
		{"已撤销身份拒绝", nil, specconst.CodeSuccess},
		{"已过期凭据无效", func(r *TerminalSessionRead) {
			r.State, r.RecoveredState, r.Code = SessionExpired, SessionExpired,
				specconst.CodeUnauthenticated
		}, specconst.CodeSuccess},
		{"已过期确认码", func(r *TerminalSessionRead) {
			r.State, r.RecoveredState, r.Code = SessionExpired, SessionExpired,
				specconst.CodeExpiredCredential
		}, specconst.CodeSuccess},
		{"依赖不可用改义", func(r *TerminalSessionRead) {
			r.Code = specconst.CodeAuthorizationDown
		}, specconst.CodeStateConflict},
		{"业务冲突改义", func(r *TerminalSessionRead) {
			r.Code = specconst.CodeStateConflict
		}, specconst.CodeStateConflict},
		{"成功空回执", func(r *TerminalSessionRead) {
			r.Code = specconst.CodeSuccess
		}, specconst.CodeStateConflict},
		{"有效态被当终态", func(r *TerminalSessionRead) {
			r.State, r.RecoveredState = SessionActive, SessionActive
		}, specconst.CodeStateConflict},
		{"状态复活", func(r *TerminalSessionRead) {
			r.RecoveredState = SessionActive
		}, specconst.CodeStateConflict},
		{"改写为另一终态", func(r *TerminalSessionRead) {
			r.RecoveredState = SessionExpired
		}, specconst.CodeStateConflict},
		{"回显三字段", func(r *TerminalSessionRead) {
			r.DataFields = ExactSessionStatusFields()
		}, specconst.CodeStateConflict},
		{"回显刷新凭证", func(r *TerminalSessionRead) {
			r.DataFields = []string{"refresh_token"}
		}, specconst.CodeStateConflict},
		{"新增会话", func(r *TerminalSessionRead) {
			r.SessionInserted = true
		}, specconst.CodeStateConflict},
		{"改写状态", func(r *TerminalSessionRead) {
			r.StateMutated = true
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			read := stateTerminalRead()
			if tc.mutate != nil {
				tc.mutate(&read)
			}
			if got := ValidateTerminalSessionRead(read); got != tc.want {
				t.Fatalf("终态读取核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateNativeHolderProof 断言普通设备 ID 不能取代原生证明。
func TestValidateNativeHolderProof(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*NativeHolderEvidence)
		want   int
	}{
		{"已核验原生证明与普通设备号", nil, specconst.CodeSuccess},
		{"未提供设备号", func(h *NativeHolderEvidence) {
			h.DeviceID = ""
		}, specconst.CodeSuccess},
		{"设备号顶替指纹", func(h *NativeHolderEvidence) {
			h.DeviceID = validChallenge
		}, specconst.CodeUnauthenticated},
		{"设备号伪装成已核验密钥", func(h *NativeHolderEvidence) {
			h.DeviceID = strings.Repeat("A", len(validChallenge))
		}, specconst.CodeUnauthenticated},
		{"原生密钥未核验", func(h *NativeHolderEvidence) {
			h.NativeKeyVerified = false
		}, specconst.CodeUnauthenticated},
		{"指纹格式非法", func(h *NativeHolderEvidence) {
			h.Proof.KeyThumbprint = "short"
		}, specconst.CodeUnauthenticated},
		{"缺证明编号", func(h *NativeHolderEvidence) {
			h.Proof.ProofID = ""
		}, specconst.CodeUnauthenticated},
		{"证明编号过长", func(h *NativeHolderEvidence) {
			h.Proof.ProofID = strings.Repeat("A", MaxHolderProofIDLength+1)
		}, specconst.CodeUnauthenticated},
		{"重放窗口已过", func(h *NativeHolderEvidence) {
			h.Proof.ReplayUntil = stateTestNow
		}, specconst.CodeUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			holder := stateTestHolder()
			if tc.mutate != nil {
				tc.mutate(&holder)
			}
			if got := ValidateNativeHolderProof(holder, stateTestNow); got != tc.want {
				t.Fatalf("持有证明返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateSessionCredentialContainment 断言刷新凭证不进普通日志或诊断。
func TestValidateSessionCredentialContainment(t *testing.T) {
	containment := func() SessionCredentialContainment {
		return SessionCredentialContainment{RefreshInManagedKeychain: true,
			AccessResidentInMemory:   true,
			OrdinaryLogFields:        []string{"request_id", "session_id"},
			ResponseDiagnosticFields: []string{"trace_id"}}
	}
	cases := []struct {
		name   string
		mutate func(*SessionCredentialContainment)
		want   int
	}{
		{"受管钥匙串与内存访问令牌", nil, specconst.CodeSuccess},
		{"刷新凭证离开钥匙串", func(c *SessionCredentialContainment) {
			c.RefreshInManagedKeychain = false
		}, specconst.CodeStateConflict},
		{"访问令牌脱离内存", func(c *SessionCredentialContainment) {
			c.AccessResidentInMemory = false
		}, specconst.CodeStateConflict},
		{"刷新凭证进普通日志", func(c *SessionCredentialContainment) {
			c.OrdinaryLogFields = append(c.OrdinaryLogFields, "refresh_token")
		}, specconst.CodeInvalidStructure},
		{"刷新凭证进响应诊断", func(c *SessionCredentialContainment) {
			c.ResponseDiagnosticFields = append(c.ResponseDiagnosticFields, "refresh_token")
		}, specconst.CodeInvalidStructure},
		{"访问令牌进普通日志", func(c *SessionCredentialContainment) {
			c.OrdinaryLogFields = append(c.OrdinaryLogFields, "access_token")
		}, specconst.CodeInvalidStructure},
		{"证明原文进响应诊断", func(c *SessionCredentialContainment) {
			c.ResponseDiagnosticFields = append(c.ResponseDiagnosticFields, "dpop")
		}, specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := containment()
			if tc.mutate != nil {
				tc.mutate(&record)
			}
			if got := ValidateSessionCredentialContainment(record); got != tc.want {
				t.Fatalf("凭据收敛返回 %d，期望 %d", got, tc.want)
			}
		})
	}
	for _, field := range SessionCredentialFields() {
		t.Run("禁止字段"+field, func(t *testing.T) {
			if validateDiagnosticFields([]string{field}) != specconst.CodeInvalidStructure {
				t.Fatal("凭据字段被允许进入诊断字段")
			}
		})
	}
}

type sessionStatusStoreStub struct {
	status SessionStatus
	fields []string
	err    error
	calls  int
}

func (s *sessionStatusStoreStub) ReadSessionStatus(context.Context,
	string, string) (SessionStatus, []string, error) {
	s.calls++
	if s.err != nil {
		return SessionStatus{}, nil, s.err
	}
	return s.status, s.fields, nil
}

// TestSessionStatusAdmissionRead 断言只读协调器与带码错误沿用。
func TestSessionStatusAdmissionRead(t *testing.T) {
	down := specconst.Fail(specconst.CodeDependencyUnavailable, "",
		errors.New("authoritative session read unavailable"))
	cases := []struct {
		name   string
		mutate func(*sessionStatusStoreStub)
		err    error
		want   int
	}{
		{"成功只读查询", nil, nil, specconst.CodeSuccess},
		{"旧令牌读已撤销会话", nil, ErrIdentityDenied, specconst.CodeForbidden},
		{"旧令牌读已过期会话", nil, ErrCredentialExpired, specconst.CodeExpiredCredential},
		{"令牌无效", nil, ErrCredentialInvalid, specconst.CodeUnauthenticated},
		{"对象不可见", nil, ErrNotFound, specconst.CodeNotFound},
		{"带码错误沿用", nil, down, specconst.CodeDependencyUnavailable},
		{"裸错误失败关闭", nil, errors.New("unregistered"), specconst.CodeAuthorizationDown},
		{"回执附加刷新凭证", func(s *sessionStatusStoreStub) {
			s.fields = append(s.fields, "refresh_token")
		}, nil, specconst.CodeInvalidStructure},
		{"回执状态写成终态", func(s *sessionStatusStoreStub) {
			s.status.Status = string(SessionRevoked)
		}, nil, specconst.CodeUpstreamInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &sessionStatusStoreStub{status: stateTestStatus(),
				fields: ExactSessionStatusFields(), err: tc.err}
			if tc.mutate != nil {
				tc.mutate(store)
			}
			a := &SessionStatusAdmission{Store: store}
			status, code := a.Read(context.Background(), stateTestSessionID,
				"access_token_0001", stateTestNow)
			if code != tc.want || store.calls != 1 {
				t.Fatalf("只读码=%d 调用=%d，期望 %d/1", code, store.calls, tc.want)
			}
			if code == specconst.CodeSuccess && status.SessionID != stateTestSessionID {
				t.Fatal("成功回执未含会话标识")
			}
			if code != specconst.CodeSuccess && status.SessionID != "" {
				t.Fatal("失败只读返回了会话状态")
			}
		})
	}
	t.Run("缺仓储失败关闭", func(t *testing.T) {
		a := &SessionStatusAdmission{}
		_, code := a.Read(context.Background(), stateTestSessionID, "token", stateTestNow)
		if code != specconst.CodeAuthorizationDown {
			t.Fatal("缺仓储未按身份依赖不可用失败关闭")
		}
	})
}

// TestPlatformSessionStateConstants 核对登记值与门禁状态不提级。
func TestPlatformSessionStateConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"只读字段数量", SessionStatusFieldCount, 3},
		{"证明编号上界", MaxHolderProofIDLength, 128},
		{"凭据无效状态", specconst.StatusOf(specconst.CodeUnauthenticated), 401},
		{"身份拒绝状态", specconst.StatusOf(specconst.CodeForbidden), 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	if GatePendingStatus != "GATE_PENDING" || CandidateEnabled(CandidateTenantKind, true) {
		t.Fatal("5.3 实现不得提级候选门禁")
	}
}
