package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDTA-05 的表驱动反例：五类原语、修订／代次分离、重置撤权与解锁终态。
// 原子事务只有静态接线断言，真实联库效果仍按 docs/fixture-blockers.md 阻塞。

const lifecycleKey = "account-key-00001"

// lifecycleScope 给出可信装配侧的个人租户作用域。
func lifecycleScope() AccountLifecycleScope {
	return AccountLifecycleScope{Environment: "env-a", PersonalTenant: "tenant-a"}
}

// lifecycleMutation 给出一份完整的原语命令，供子类按需改写。
func lifecycleMutation(kind string) AccountMutation {
	return AccountMutation{Kind: kind, Environment: "env-a", Tenant: "tenant-a",
		AccountID: "acc-a", EmployeeID: "emp-a", Login: "alice", Actor: "admin-a",
		Reason: "onboard", EvidenceRef: "evidence-a", Key: lifecycleKey}
}

type lifecycleStoreStub struct {
	calls int
	out   AccountMutationOutcome
	err   error
}

func (s *lifecycleStoreStub) ApplyAccountMutation(
	_ context.Context, _ AccountMutation) (AccountMutationOutcome, error) {
	s.calls++
	if s.err != nil {
		return AccountMutationOutcome{}, s.err
	}
	return s.out, nil
}

// TestValidateAccountMutation 验证原语形状与个人租户作用域的登记码。
func TestValidateAccountMutation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*AccountMutation)
		want   int
	}{
		{"开户", func(m *AccountMutation) {
			m.Password = []byte("a-very-long-password")
		}, specconst.CodeSuccess},
		{"开户缺员工", func(m *AccountMutation) { m.EmployeeID = ""; m.Password = []byte("a-very-long-password") },
			specconst.CodeInvalidParameter},
		{"开户携带修订号", func(m *AccountMutation) {
			m.Password = []byte("a-very-long-password")
			m.ExpectedRevision = 1
		}, specconst.CodeInvalidParameter},
		{"改名", func(m *AccountMutation) { m.Kind = AccountRename; m.ExpectedRevision = 3 },
			specconst.CodeSuccess},
		{"改名携带代次", func(m *AccountMutation) {
			m.Kind = AccountRename
			m.ExpectedRevision, m.Generation = 3, 4
		}, specconst.CodeInvalidParameter},
		{"密码重置", func(m *AccountMutation) {
			m.Kind = AccountPasswordReset
			m.Generation, m.Password = 4, []byte("a-very-long-password")
		}, specconst.CodeSuccess},
		{"重置携带修订号", func(m *AccountMutation) {
			m.Kind = AccountPasswordReset
			m.Generation, m.ExpectedRevision, m.Password = 4, 1, []byte("a-very-long-password")
		}, specconst.CodeInvalidParameter},
		{"解锁", func(m *AccountMutation) { m.Kind = AccountUnlock; m.Generation = 4 },
			specconst.CodeSuccess},
		{"解锁携带密码", func(m *AccountMutation) {
			m.Kind = AccountUnlock
			m.Generation, m.Password = 4, []byte("a-very-long-password")
		}, specconst.CodeInvalidParameter},
		{"停用", func(m *AccountMutation) { m.Kind = AccountDisable; m.Generation = 4 },
			specconst.CodeSuccess},
		{"停用缺证据", func(m *AccountMutation) {
			m.Kind = AccountDisable
			m.Generation, m.EvidenceRef = 4, ""
		}, specconst.CodeInvalidParameter},
		{"企业租户", func(m *AccountMutation) { m.Kind = AccountDisable; m.Tenant, m.Generation = "tenant-b", 4 },
			specconst.CodeForbidden},
		{"环境错配", func(m *AccountMutation) { m.Kind = AccountDisable; m.Environment, m.Generation = "env-b", 4 },
			specconst.CodeInvalidParameter},
		{"未登记原语", func(m *AccountMutation) { m.Kind = "unknown" },
			specconst.CodeInvalidParameter},
		{"非法幂等键", func(m *AccountMutation) {
			m.Kind = AccountDisable
			m.Generation, m.Key = 4, "short"
		}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := lifecycleMutation(AccountCreate)
			tc.mutate(&in)
			if got := ValidateAccountMutation(lifecycleScope(), in); got != tc.want {
				t.Fatalf("原语校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// lifecycleOutcome 给出各类原语合格的事务回执。
func lifecycleOutcome(kind string) AccountMutationOutcome {
	out := AccountMutationOutcome{AccountID: "acc-a", Status: AccountActive,
		Revision: 1, Generation: 1, AuditRecorded: true}
	switch kind {
	case AccountCreate:
	case AccountRename:
		out.PreviousRevision, out.Revision = 3, 4
		out.PreviousGeneration, out.Generation = 2, 2
		out.PreviousStatus = AccountActive
	case AccountPasswordReset:
		out.PreviousRevision, out.Revision = 3, 3
		out.PreviousGeneration, out.Generation = 2, 3
		out.PreviousStatus = AccountActive
		out.OldPasswordInvalid, out.SessionsRevoked, out.GatewayExchangeDenied = true, true, true
	case AccountUnlock:
		out.PreviousRevision, out.Revision = 3, 3
		out.PreviousGeneration, out.Generation = 2, 2
		out.PreviousStatus = AccountLocked
	case AccountDisable:
		out.Status, out.PreviousStatus = AccountDisabled, AccountLocked
		out.PreviousRevision, out.Revision = 3, 3
		out.PreviousGeneration, out.Generation = 2, 3
		out.RevocationID, out.RevocationKind = "rv_a", AccountSourceRevocationKind
		out.SessionsRevoked = true
		out.LoginDenied, out.RenewalDenied = true, true
		out.DelegationExchangeDenied, out.GatewayVerificationDenied = true, true
	}
	return out
}

// accountOutcomeCase 描述一次结果不变量核对的输入改写与期望码。
type accountOutcomeCase struct {
	name   string
	kind   string
	mutate func(*AccountMutation, *AccountMutationOutcome)
	want   int
}

// accountOutcomeCases 给出各原语成功与反例的结果清单。
func accountOutcomeCases() []accountOutcomeCase {
	return []accountOutcomeCase{
		{"开户成功", AccountCreate, func(*AccountMutation, *AccountMutationOutcome) {},
			specconst.CodeSuccess},
		{"开户带撤权事实", AccountCreate, func(_ *AccountMutation, o *AccountMutationOutcome) {
			o.RevocationID = "rv_a"
		}, specconst.CodeStateConflict},
		{"改名不改代次", AccountRename,
			func(m *AccountMutation, _ *AccountMutationOutcome) { m.ExpectedRevision = 3 },
			specconst.CodeSuccess},
		{"改名误改代次", AccountRename,
			func(m *AccountMutation, o *AccountMutationOutcome) {
				m.ExpectedRevision = 3
				o.Generation = 3
			}, specconst.CodeStateConflict},
		{"改名修订未递增", AccountRename,
			func(m *AccountMutation, o *AccountMutationOutcome) {
				m.ExpectedRevision = 3
				o.Revision = 3
			}, specconst.CodeStateConflict},
		{"重置旧密码与会话不可恢复", AccountPasswordReset,
			func(m *AccountMutation, _ *AccountMutationOutcome) { m.Generation = 2 },
			specconst.CodeSuccess},
		{"重置旧密码仍可用", AccountPasswordReset,
			func(m *AccountMutation, o *AccountMutationOutcome) {
				m.Generation = 2
				o.OldPasswordInvalid = false
			}, specconst.CodeStateConflict},
		{"重置旧会话可恢复", AccountPasswordReset,
			func(m *AccountMutation, o *AccountMutationOutcome) {
				m.Generation = 2
				o.SessionsRevoked = false
			}, specconst.CodeStateConflict},
		{"重置旧凭据可兑换网关令牌", AccountPasswordReset,
			func(m *AccountMutation, o *AccountMutationOutcome) {
				m.Generation = 2
				o.GatewayExchangeDenied = false
			}, specconst.CodeStateConflict},
		{"重置代次未递增", AccountPasswordReset,
			func(m *AccountMutation, o *AccountMutationOutcome) {
				m.Generation = 2
				o.Generation = 2
			}, specconst.CodeStateConflict},
		{"解锁只清锁定", AccountUnlock, func(*AccountMutation, *AccountMutationOutcome) {},
			specconst.CodeSuccess},
		{"解锁复活禁用账号", AccountUnlock,
			func(_ *AccountMutation, o *AccountMutationOutcome) { o.PreviousStatus = AccountDisabled },
			specconst.CodeStateConflict},
		{"解锁撤销会话", AccountUnlock,
			func(_ *AccountMutation, o *AccountMutationOutcome) { o.SessionsRevoked = true },
			specconst.CodeStateConflict},
		{"停用仅撤账号来源", AccountDisable, func(*AccountMutation, *AccountMutationOutcome) {},
			specconst.CodeSuccess},
		{"停用无撤权事实", AccountDisable,
			func(_ *AccountMutation, o *AccountMutationOutcome) { o.RevocationID = "" },
			specconst.CodeStateConflict},
		{"停用扩大为员工全局停用", AccountDisable,
			func(_ *AccountMutation, o *AccountMutationOutcome) {
				o.RevocationKind = AccountEmployeeRevocationKind
			}, specconst.CodeStateConflict},
		{"停用员工全局撤权标记", AccountDisable,
			func(_ *AccountMutation, o *AccountMutationOutcome) { o.EmployeeGlobalRevoked = true },
			specconst.CodeStateConflict},
		{"停用登录仍放行", AccountDisable,
			func(_ *AccountMutation, o *AccountMutationOutcome) { o.LoginDenied = false },
			specconst.CodeStateConflict},
		{"停用续期仍放行", AccountDisable,
			func(_ *AccountMutation, o *AccountMutationOutcome) { o.RenewalDenied = false },
			specconst.CodeStateConflict},
		{"停用委托兑换仍放行", AccountDisable,
			func(_ *AccountMutation, o *AccountMutationOutcome) {
				o.DelegationExchangeDenied = false
			}, specconst.CodeStateConflict},
		{"停用网关核验仍放行", AccountDisable,
			func(_ *AccountMutation, o *AccountMutationOutcome) {
				o.GatewayVerificationDenied = false
			}, specconst.CodeStateConflict},
	}
}

// TestValidateAccountOutcome 验证各原语的持久结果不变量。
func TestValidateAccountOutcome(t *testing.T) {
	for _, tc := range accountOutcomeCases() {
		t.Run(tc.name, func(t *testing.T) {
			in := lifecycleMutation(tc.kind)
			out := lifecycleOutcome(tc.kind)
			tc.mutate(&in, &out)
			if got := ValidateAccountOutcome(in, out); got != tc.want {
				t.Fatalf("结果不变量返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestAccountLifecycleApply 验证协调器取码、失败关闭与准入闸门。
func TestAccountLifecycleApply(t *testing.T) {
	cases := []struct {
		name      string
		kind      string
		mutate    func(*AccountMutation)
		storeErr  error
		nilStore  bool
		wantCode  int
		wantCalls int
	}{
		{"停用成功", AccountDisable, func(m *AccountMutation) { m.Generation = 2 },
			nil, false, specconst.CodeSuccess, 1},
		{"重置成功", AccountPasswordReset, func(m *AccountMutation) {
			m.Generation, m.Password = 2, []byte("a-very-long-password")
		}, nil, false, specconst.CodeSuccess, 1},
		{"企业租户不发事务", AccountDisable, func(m *AccountMutation) { m.Tenant = "tenant-b" },
			nil, false, specconst.CodeForbidden, 0},
		{"条件写状态冲突", AccountDisable, func(m *AccountMutation) { m.Generation = 2 },
			ErrState, false, specconst.CodeStateConflict, 1},
		{"同键异参冲突", AccountDisable, func(m *AccountMutation) { m.Generation = 2 },
			ErrRequestMismatch, false, specconst.CodeIdempotencyConflict, 1},
		{"版本前置条件", AccountRename, func(m *AccountMutation) { m.ExpectedRevision = 3 },
			ErrPolicyPrecondition, false, specconst.CodePreconditionFailed, 1},
		{"带码依赖不可用", AccountDisable, func(m *AccountMutation) { m.Generation = 2 },
			specconst.Fail(specconst.CodeAuthorizationDown, "", errors.New("权威不可用")),
			false, specconst.CodeAuthorizationDown, 1},
		{"裸错误失败关闭", AccountDisable, func(m *AccountMutation) { m.Generation = 2 },
			errors.New("未带码存储故障"), false, specconst.CodeAuthorizationDown, 1},
		{"缺权威存储", AccountDisable, func(m *AccountMutation) { m.Generation = 2 },
			nil, true, specconst.CodeAuthorizationDown, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &lifecycleStoreStub{out: lifecycleOutcome(tc.kind), err: tc.storeErr}
			coordinator := &AccountLifecycle{Scope: lifecycleScope()}
			if !tc.nilStore {
				coordinator.Store = store
			}
			in := lifecycleMutation(tc.kind)
			tc.mutate(&in)
			out, code := coordinator.Apply(context.Background(), in)
			if code != tc.wantCode || store.calls != tc.wantCalls ||
				AccountMutationAllowed(out, code) != (tc.wantCode == specconst.CodeSuccess) {
				t.Fatalf("协调器判定不符：code=%d calls=%d gate=%t out=%+v",
					code, store.calls, AccountMutationAllowed(out, code), out)
			}
			if code != specconst.CodeSuccess && out != (AccountMutationOutcome{}) {
				t.Fatalf("失败时不得返回部分完成事实：%+v", out)
			}
		})
	}
}

// TestAccountMutationFailureCodes 验证仓储哨兵与登记码的等价映射。
func TestAccountMutationFailureCodes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"对象不可见", ErrNotFound, specconst.CodeNotFound},
		{"权限不足", ErrPolicyForbidden, specconst.CodeForbidden},
		{"业务状态冲突", ErrState, specconst.CodeStateConflict},
		{"参数不合法", ErrInvalidLogin, specconst.CodeInvalidParameter},
		{"裸错误收敛", errors.New("裸错误"), specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := accountMutationFailureCode(tc.err); got != tc.want {
				t.Fatalf("取码 %d，期望 %d", got, tc.want)
			}
		})
	}
}
