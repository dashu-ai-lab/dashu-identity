package identity

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDPS-03 的表驱动反例：兑换码复用、code_verifier、七字段会话
// 与密码登录同构响应。本期只作机制层模拟／隔离组件级证据。

const (
	exchangeTestSessionID = "sess_0001"
	exchangeTestAccess    = "access_token_0001"
	exchangeTestRefresh   = "refresh_token_0001"
	exchangeTestDigest    = "exchange-code-digest"
)

var exchangeTestNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func exchangeTestInput() SessionExchangeInput {
	return SessionExchangeInput{
		TransactionID: loginTestTx, ExchangeCode: validChallenge,
		CodeVerifier: validVerifier, IdempotencyKey: "login_test_key_0001",
		Proof: SessionProof{KeyThumbprint: validChallenge,
			ProofID: "proof-0001", ReplayUntil: exchangeTestNow.Add(time.Minute)},
	}
}

func exchangeTestFacts() ExchangeTransactionFacts {
	return ExchangeTransactionFacts{
		TransactionID: loginTestTx, Challenge: validChallenge,
		CodeDigest: []byte(exchangeTestDigest), PresentedCodeDigest: []byte(exchangeTestDigest),
		State: LoginReady, ExpiresAt: exchangeTestNow.Add(10 * time.Minute),
		CodeExpiresAt: exchangeTestNow.Add(time.Minute), Now: exchangeTestNow,
	}
}

func exchangeTestSession() PlatformSession {
	return PlatformSession{
		SessionID: exchangeTestSessionID, AccessToken: exchangeTestAccess,
		RefreshToken: exchangeTestRefresh, TokenType: PlatformTokenType,
		AccessExpiresAt:  exchangeTestNow.Add(10 * time.Minute),
		RefreshExpiresAt: exchangeTestNow.Add(8 * time.Hour),
		SessionExpiresAt: exchangeTestNow.Add(24 * time.Hour),
	}
}

func exchangeTestIssuance() SessionIssuance {
	return SessionIssuance{
		Session: exchangeTestSession(), DataFields: ExactPlatformSessionFields(),
		CodeConsumed: true, SessionInserted: true, SameTransaction: true,
	}
}

// TestValidateExchangeInput 断言三类参数与已核验证明的形状。
func TestValidateExchangeInput(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SessionExchangeInput)
		want   int
	}{
		{"合法兑换请求", nil, specconst.CodeSuccess},
		{"事务标识非法", func(in *SessionExchangeInput) {
			in.TransactionID = ".."
		}, specconst.CodeInvalidParameter},
		{"兑换码格式非法", func(in *SessionExchangeInput) {
			in.ExchangeCode = "short"
		}, specconst.CodeInvalidParameter},
		{"验证器过短", func(in *SessionExchangeInput) {
			in.CodeVerifier = validVerifier[:42]
		}, specconst.CodeInvalidParameter},
		{"验证器过长", func(in *SessionExchangeInput) {
			in.CodeVerifier = validVerifier + strings.Repeat("A", 86)
		}, specconst.CodeInvalidParameter},
		{"验证器字符非法", func(in *SessionExchangeInput) {
			in.CodeVerifier = validVerifier[:42] + "+"
		}, specconst.CodeInvalidParameter},
		{"幂等键非法", func(in *SessionExchangeInput) {
			in.IdempotencyKey = "short"
		}, specconst.CodeInvalidParameter},
		{"设备指纹非法", func(in *SessionExchangeInput) {
			in.Proof.KeyThumbprint = "short"
		}, specconst.CodeUnauthenticated},
		{"缺证明编号", func(in *SessionExchangeInput) {
			in.Proof.ProofID = ""
		}, specconst.CodeUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := exchangeTestInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			if got := ValidateExchangeInput(in); got != tc.want {
				t.Fatalf("兑换形状返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateExchangeFacts 断言事务绑定、时效、摘要与 S256 复核。
func TestValidateExchangeFacts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ExchangeTransactionFacts, *SessionExchangeInput)
		want   int
	}{
		{"合法权威事实", nil, specconst.CodeSuccess},
		{"事务标识错配", func(f *ExchangeTransactionFacts, _ *SessionExchangeInput) {
			f.TransactionID = "other"
		}, specconst.CodeNotFound},
		{"事务未就绪", func(f *ExchangeTransactionFacts, _ *SessionExchangeInput) {
			f.State = LoginCreated
		}, specconst.CodeStateConflict},
		{"事务已兑换", func(f *ExchangeTransactionFacts, _ *SessionExchangeInput) {
			f.State = LoginExchanged
		}, specconst.CodeStateConflict},
		{"兑换码已消费", func(f *ExchangeTransactionFacts, _ *SessionExchangeInput) {
			f.ConsumedAt = exchangeTestNow
		}, specconst.CodeStateConflict},
		{"事务过期", func(f *ExchangeTransactionFacts, _ *SessionExchangeInput) {
			f.Now = f.ExpiresAt
		}, specconst.CodeExpiredCredential},
		{"兑换码过期", func(f *ExchangeTransactionFacts, _ *SessionExchangeInput) {
			f.Now = f.CodeExpiresAt
		}, specconst.CodeExpiredCredential},
		{"兑换码摘要不符", func(f *ExchangeTransactionFacts, _ *SessionExchangeInput) {
			f.PresentedCodeDigest = []byte("other-digest")
		}, specconst.CodeUnauthenticated},
		{"PKCE 验证器不符", func(_ *ExchangeTransactionFacts, in *SessionExchangeInput) {
			in.CodeVerifier = validVerifier[:42] + "A"
		}, specconst.CodeUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts, in := exchangeTestFacts(), exchangeTestInput()
			if tc.mutate != nil {
				tc.mutate(&facts, &in)
			}
			if got := ValidateExchangeFacts(facts, in); got != tc.want {
				t.Fatalf("事实校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateSessionIssuance 断言同事务与精确七字段会话。
func TestValidateSessionIssuance(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SessionIssuance)
		want   int
	}{
		{"合法同事务签发", nil, specconst.CodeSuccess},
		{"非同事务", func(o *SessionIssuance) {
			o.SameTransaction = false
		}, specconst.CodeStateConflict},
		{"兑换码未消费", func(o *SessionIssuance) {
			o.CodeConsumed = false
		}, specconst.CodeStateConflict},
		{"会话未写入", func(o *SessionIssuance) {
			o.SessionInserted = false
		}, specconst.CodeStateConflict},
		{"附加员工目录字段", func(o *SessionIssuance) {
			o.DataFields = append(o.DataFields, "employee_id")
		}, specconst.CodeInvalidStructure},
		{"缺字段", func(o *SessionIssuance) {
			o.DataFields = o.DataFields[:6]
		}, specconst.CodeInvalidStructure},
		{"字段顺序错乱", func(o *SessionIssuance) {
			o.DataFields[0], o.DataFields[1] = o.DataFields[1], o.DataFields[0]
		}, specconst.CodeInvalidStructure},
		{"字段重复", func(o *SessionIssuance) {
			o.DataFields[1] = o.DataFields[0]
		}, specconst.CodeInvalidStructure},
		{"令牌类型错误", func(o *SessionIssuance) {
			o.Session.TokenType = "DPoP"
		}, specconst.CodeUpstreamInvalidResponse},
		{"两令牌相同", func(o *SessionIssuance) {
			o.Session.RefreshToken = o.Session.AccessToken
		}, specconst.CodeUpstreamInvalidResponse},
		{"访问令牌已过期", func(o *SessionIssuance) {
			o.Session.AccessExpiresAt = exchangeTestNow
		}, specconst.CodeUpstreamInvalidResponse},
		{"访问截止越过会话截止", func(o *SessionIssuance) {
			o.Session.AccessExpiresAt = o.Session.SessionExpiresAt.Add(time.Minute)
		}, specconst.CodeUpstreamInvalidResponse},
		{"会话标识非法", func(o *SessionIssuance) {
			o.Session.SessionID = ".."
		}, specconst.CodeUpstreamInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := exchangeTestIssuance()
			if tc.mutate != nil {
				tc.mutate(&out)
			}
			if got := ValidateSessionIssuance(out, exchangeTestNow); got != tc.want {
				t.Fatalf("签发核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateExchangeReuse 断言兑换码复用不返回七字段、不新增会话。
func TestValidateExchangeReuse(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ExchangeReuseResult)
		want   int
	}{
		{"凭据无效复用", nil, specconst.CodeSuccess},
		{"状态冲突复用", func(r *ExchangeReuseResult) {
			r.Code = specconst.CodeStateConflict
		}, specconst.CodeSuccess},
		{"幂等冲突改义", func(r *ExchangeReuseResult) {
			r.Code = specconst.CodeIdempotencyConflict
		}, specconst.CodeStateConflict},
		{"依赖不可用改义", func(r *ExchangeReuseResult) {
			r.Code = specconst.CodeAuthorizationDown
		}, specconst.CodeStateConflict},
		{"返回七字段", func(r *ExchangeReuseResult) {
			r.DataFields = ExactPlatformSessionFields()
		}, specconst.CodeStateConflict},
		{"返回诊断字段", func(r *ExchangeReuseResult) {
			r.DataFields = []string{"detail"}
		}, specconst.CodeStateConflict},
		{"新增会话", func(r *ExchangeReuseResult) {
			r.SessionInserted = true
		}, specconst.CodeStateConflict},
		{"再次消费兑换码", func(r *ExchangeReuseResult) {
			r.CodeConsumed = true
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reuse := ExchangeReuseResult{Code: specconst.CodeUnauthenticated}
			if tc.mutate != nil {
				tc.mutate(&reuse)
			}
			if got := ValidateExchangeReuse(reuse); got != tc.want {
				t.Fatalf("复用核对返回 %d，期望 %d", got, tc.want)
			}
			if reuse.SessionInserted && tc.want == specconst.CodeSuccess {
				t.Fatal("兑换码复用新增了会话")
			}
		})
	}
}

// TestValidatePasswordSessionParity 断言密码登录共用同构七字段响应。
func TestValidatePasswordSessionParity(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*[]string, *PlatformSession)
		want   int
	}{
		{"同构七字段", nil, specconst.CodeSuccess},
		{"附加员工标识", func(f *[]string, _ *PlatformSession) {
			*f = append(*f, "employee_id")
		}, specconst.CodeInvalidStructure},
		{"附加权限清单", func(f *[]string, _ *PlatformSession) {
			*f = append(*f, "permissions")
		}, specconst.CodeInvalidStructure},
		{"附加密码代次", func(f *[]string, _ *PlatformSession) {
			*f = append(*f, "password_generation")
		}, specconst.CodeInvalidStructure},
		{"替换字段", func(f *[]string, _ *PlatformSession) {
			(*f)[0] = "account_status"
		}, specconst.CodeInvalidStructure},
		{"会话形状错误", func(_ *[]string, s *PlatformSession) {
			s.RefreshExpiresAt = exchangeTestNow
		}, specconst.CodeUpstreamInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fields, session := ExactPlatformSessionFields(), exchangeTestSession()
			if tc.mutate != nil {
				tc.mutate(&fields, &session)
			}
			if got := ValidatePasswordSessionParity(session, fields, exchangeTestNow); got != tc.want {
				t.Fatalf("同构核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
	typ := reflect.TypeOf(PlatformSession{})
	for index := 0; index < typ.NumField(); index++ {
		t.Run("标签"+typ.Field(index).Name, func(t *testing.T) {
			if typ.Field(index).Tag.Get("json") != platformSessionFields[index] {
				t.Fatal("七字段 json 标签与登记顺序不一致")
			}
		})
	}
}

type exchangeStoreStub struct {
	facts    ExchangeTransactionFacts
	issuance SessionIssuance
	err      error
	calls    int
}

func (s *exchangeStoreStub) ExchangeTransaction(context.Context,
	SessionExchangeInput) (ExchangeTransactionFacts, SessionIssuance, error) {
	s.calls++
	if s.err != nil {
		return ExchangeTransactionFacts{}, SessionIssuance{}, s.err
	}
	return s.facts, s.issuance, nil
}

// TestPlatformSessionAdmissionExchange 断言协调器与带码错误沿用。
func TestPlatformSessionAdmissionExchange(t *testing.T) {
	down := specconst.Fail(specconst.CodeDependencyUnavailable, "",
		errors.New("authoritative exchange unavailable"))
	cases := []struct {
		name   string
		mutate func(*exchangeStoreStub, *SessionExchangeInput, *PlatformSessionAdmission)
		err    error
		want   int
		calls  int
	}{
		{"成功兑换", nil, nil, specconst.CodeSuccess, 1},
		{"凭据无效", nil, ErrCredentialInvalid, specconst.CodeUnauthenticated, 1},
		{"状态冲突", nil, ErrState, specconst.CodeStateConflict, 1},
		{"带码错误沿用", nil, down, specconst.CodeDependencyUnavailable, 1},
		{"事实不变量冲突", func(s *exchangeStoreStub, _ *SessionExchangeInput,
			_ *PlatformSessionAdmission) {
			s.facts.State = LoginExchanged
		}, nil, specconst.CodeStateConflict, 1},
		{"签发不变量冲突", func(s *exchangeStoreStub, _ *SessionExchangeInput,
			_ *PlatformSessionAdmission) {
			s.issuance.SameTransaction = false
		}, nil, specconst.CodeStateConflict, 1},
		{"输入非法不读权威", func(_ *exchangeStoreStub, in *SessionExchangeInput,
			_ *PlatformSessionAdmission) {
			in.CodeVerifier = "short"
		}, nil, specconst.CodeInvalidParameter, 0},
		{"缺仓储", func(_ *exchangeStoreStub, _ *SessionExchangeInput,
			a *PlatformSessionAdmission) {
			a.Store = nil
		}, nil, specconst.CodeAuthorizationDown, 0},
		{"缺权威时钟", func(_ *exchangeStoreStub, _ *SessionExchangeInput,
			a *PlatformSessionAdmission) {
			a.Now = nil
		}, nil, specconst.CodeAuthorizationDown, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &exchangeStoreStub{facts: exchangeTestFacts(),
				issuance: exchangeTestIssuance(), err: tc.err}
			a := &PlatformSessionAdmission{Store: store,
				Now: func() time.Time { return exchangeTestNow }}
			in := exchangeTestInput()
			if tc.mutate != nil {
				tc.mutate(store, &in, a)
			}
			out, code := a.Exchange(context.Background(), in)
			if code != tc.want || store.calls != tc.calls {
				t.Fatalf("兑换码=%d 调用=%d，期望 %d/%d", code, store.calls, tc.want, tc.calls)
			}
			if code == specconst.CodeSuccess && !out.CodeConsumed {
				t.Fatal("成功回执未含兑换码消费事实")
			}
			if code != specconst.CodeSuccess && out.Session.SessionID != "" {
				t.Fatal("失败兑换返回了会话事实")
			}
		})
	}
}

// TestPlatformSessionExchangeConstants 核对七字段与验证器登记常量。
func TestPlatformSessionExchangeConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"七字段数量", PlatformSessionFieldCount, 7},
		{"验证器下界", CodeVerifierMinLength, 43},
		{"验证器上界", CodeVerifierMaxLength, 128},
		{"凭据无效状态", specconst.StatusOf(ReuseUnauthenticatedCode), 401},
		{"状态冲突状态", specconst.StatusOf(ReuseStateConflictCode), 409},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("登记值 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
}
