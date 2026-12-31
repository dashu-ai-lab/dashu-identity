package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.1 的领域用例只覆盖机制层不变量与四类反例，不联库、不注册候选路由。

func runtimeDelegationModel() WorkerRef {
	return WorkerRef{"model", "v1", "sha256:" + strings.Repeat("b", 64)}
}

func runtimeDelegationConfig() WorkerRef {
	return WorkerRef{"config", "v1", "sha256:" + strings.Repeat("a", 64)}
}

func runtimeDelegationClaim() WorkerClaim {
	return WorkerClaim{"task", "attempt", "claim", 2}
}

func runtimeDelegationBindingFixture(now time.Time) RuntimeDelegationBinding {
	return RuntimeDelegationBinding{
		ServiceIdentityVerified: true, IdempotencyKey: "worker-command-0001",
		AuthorizationRef: "decision", RuntimeConfigRef: "config", ResourceVersionRef: "model-v1",
		ServerAudience: "model-audience", PolicyRevision: "policy",
		ExecutionSubject: RuntimeDelegationSubject, ContextKind: RuntimeDelegationContextKind,
		TaskClaim:     runtimeDelegationClaim(),
		Target:        WorkerTarget{Kind: runtimeModel, Config: runtimeDelegationConfig()},
		TaskExpiresAt: now.Add(4 * time.Minute),
	}
}

func runtimeDelegationReceiptFixture(now time.Time) RuntimeDelegationReceiptCheck {
	claim := runtimeDelegationClaim()
	target := WorkerTarget{Kind: runtimeModel, Config: runtimeDelegationConfig()}
	return RuntimeDelegationReceiptCheck{
		Fields: RuntimeDelegationReceiptFields(),
		Receipt: WorkerDelegationReceipt{
			Ref: "delegation", Subject: RuntimeDelegationSubject, Audience: "model-audience",
			Environment: "env", Context: WorkerContext{Kind: "TASK", WorkerClaim: claim},
			Target: target, Models: []WorkerRef{runtimeDelegationModel()},
			Expires: now.Add(2 * time.Minute), Policy: "policy",
		},
		ExpectedModel: runtimeDelegationModel(), ExpectedAudience: "model-audience",
		ExpectedPolicy: "policy", ExpectedEnvironment: "env", Bootstrap: "bootstrap",
		ExpectedContext: WorkerContext{Kind: "TASK", WorkerClaim: claim}, ExpectedTarget: target,
		TaskDeadline: now.Add(4 * time.Minute), Now: now,
	}
}

func runtimeDelegationReplayFixture(now time.Time) RuntimeDelegationReplay {
	return RuntimeDelegationReplay{
		Key: "worker-command-0001", StoredKey: "worker-command-0001",
		OriginalRef: "delegation", ReturnedRef: "delegation",
		OriginalExpires: now.Add(2 * time.Minute), ReturnedExpires: now.Add(2 * time.Minute),
		InputDigestEqual: true, CallerStillAuthorized: true,
	}
}

// TestValidateRuntimeDelegationIssueFields 覆盖自报员工、自报受众与服务端解析字段。
func TestValidateRuntimeDelegationIssueFields(t *testing.T) {
	cases := []struct {
		name   string
		fields []string
		want   int
	}{
		{"严格三字段", RuntimeDelegationIssueFields(), specconst.CodeSuccess},
		{"自报员工标识", []string{"execution_subject", "context", "employee_id"}, specconst.CodeInvalidStructure},
		{"自报受众", []string{"execution_subject", "context", "audience"}, specconst.CodeForbidden},
		{"自报授权引用", []string{"execution_subject", "context", "authorization_ref"},
			specconst.CodeInvalidStructure},
		{"自报资源版本", []string{"execution_subject", "context", "resource_version_ref"},
			specconst.CodeInvalidStructure},
		{"自报策略版本", []string{"execution_subject", "context", "policy_revision"}, specconst.CodeInvalidStructure},
		{"缺目标", []string{"execution_subject", "context"}, specconst.CodeInvalidStructure},
		{"重复字段", []string{"execution_subject", "context", "context"}, specconst.CodeInvalidStructure},
		{"附加字段", []string{"execution_subject", "context", "target", "audience"}, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateRuntimeDelegationIssueFields(tc.fields); got != tc.want {
				t.Fatalf("字段判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRuntimeDelegationBinding 覆盖 mTLS、幂等键与精确授权绑定反例。
func TestValidateRuntimeDelegationBinding(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		change func(*RuntimeDelegationBinding)
		want   int
	}{
		{"精确绑定", nil, specconst.CodeSuccess},
		{"无 mTLS 服务身份", func(b *RuntimeDelegationBinding) { b.ServiceIdentityVerified = false },
			specconst.CodeUnauthenticated},
		{"缺幂等键", func(b *RuntimeDelegationBinding) { b.IdempotencyKey = "" }, specconst.CodeMissingParameter},
		{"非法幂等键", func(b *RuntimeDelegationBinding) { b.IdempotencyKey = "short" },
			specconst.CodeInvalidParameter},
		{"错误执行主体", func(b *RuntimeDelegationBinding) { b.ExecutionSubject = "HARNESS" },
			specconst.CodeForbidden},
		{"错误上下文类型", func(b *RuntimeDelegationBinding) { b.ContextKind = "INTERACTIVE" },
			specconst.CodeForbidden},
		{"缺授权引用", func(b *RuntimeDelegationBinding) { b.AuthorizationRef = "" },
			specconst.CodeInvalidParameter},
		{"缺运行配置引用", func(b *RuntimeDelegationBinding) { b.RuntimeConfigRef = "" },
			specconst.CodeInvalidParameter},
		{"缺资源版本引用", func(b *RuntimeDelegationBinding) { b.ResourceVersionRef = "" },
			specconst.CodeInvalidParameter},
		{"缺服务端受众", func(b *RuntimeDelegationBinding) { b.ServerAudience = "" },
			specconst.CodeInvalidParameter},
		{"缺策略版本", func(b *RuntimeDelegationBinding) { b.PolicyRevision = "" },
			specconst.CodeInvalidParameter},
		{"运行配置引用与目标不符", func(b *RuntimeDelegationBinding) { b.RuntimeConfigRef = "other-config" },
			specconst.CodeForbidden},
		{"任务截止已过", func(b *RuntimeDelegationBinding) { b.TaskExpiresAt = now.Add(-time.Second) },
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := runtimeDelegationBindingFixture(now)
			if tc.change != nil {
				tc.change(&b)
			}
			if got := ValidateRuntimeDelegationBinding(b, now); got != tc.want {
				t.Fatalf("绑定判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRuntimeDelegationReceiptExactModelVersion 覆盖扩大版本范围与回执漂移。
func TestValidateRuntimeDelegationReceiptExactModelVersion(t *testing.T) {
	now := time.Now()
	other := runtimeDelegationModel()
	other.Version = "v2"
	cases := []struct {
		name   string
		change func(*RuntimeDelegationReceiptCheck)
		want   int
	}{
		{"恰一确切版本", nil, specconst.CodeSuccess},
		{"扩大到多个版本", func(c *RuntimeDelegationReceiptCheck) {
			c.Receipt.Models = []WorkerRef{runtimeDelegationModel(), other}
		}, specconst.CodeForbidden},
		{"版本区间式空数组", func(c *RuntimeDelegationReceiptCheck) { c.Receipt.Models = []WorkerRef{} },
			specconst.CodeForbidden},
		{"模型数组为 nil", func(c *RuntimeDelegationReceiptCheck) { c.Receipt.Models = nil },
			specconst.CodeForbidden},
		{"版本不符", func(c *RuntimeDelegationReceiptCheck) { c.Receipt.Models = []WorkerRef{other} },
			specconst.CodeForbidden},
		{"摘要不符", func(c *RuntimeDelegationReceiptCheck) {
			m := other
			m.Digest = "sha256:" + strings.Repeat("c", 64)
			c.Receipt.Models = []WorkerRef{m}
		}, specconst.CodeForbidden},
		{"自报受众写入回执", func(c *RuntimeDelegationReceiptCheck) { c.Receipt.Audience = "other-audience" },
			specconst.CodeForbidden},
		{"策略版本抄自旧委托", func(c *RuntimeDelegationReceiptCheck) { c.Receipt.Policy = "old-policy" },
			specconst.CodeForbidden},
		{"MCP 空数组", func(c *RuntimeDelegationReceiptCheck) {
			c.ExpectedTarget.Kind, c.Receipt.Target.Kind = runtimeMCP, runtimeMCP
			c.ExpectedTarget.Resources, c.Receipt.Target.Resources = []string{"tool"}, []string{"tool"}
			c.Receipt.Models = []WorkerRef{}
		}, specconst.CodeSuccess},
		{"MCP 附带模型", func(c *RuntimeDelegationReceiptCheck) {
			c.ExpectedTarget.Kind, c.Receipt.Target.Kind = runtimeMCP, runtimeMCP
			c.ExpectedTarget.Resources, c.Receipt.Target.Resources = []string{"tool"}, []string{"tool"}
			c.Receipt.Models = []WorkerRef{runtimeDelegationModel()}
		}, specconst.CodeForbidden},
		{"附加令牌字段", func(c *RuntimeDelegationReceiptCheck) {
			c.Fields = append(RuntimeDelegationReceiptFields(), "access_token")
		}, specconst.CodeInvalidStructure},
		{"字段顺序漂移", func(c *RuntimeDelegationReceiptCheck) {
			c.Fields[0], c.Fields[1] = c.Fields[1], c.Fields[0]
		}, specconst.CodeInvalidStructure},
		{"确知过期回执", func(c *RuntimeDelegationReceiptCheck) {
			c.Receipt.Expires = now.Add(-time.Second)
		}, specconst.CodeStateConflict},
		{"越过任务截止", func(c *RuntimeDelegationReceiptCheck) {
			c.Receipt.Expires = c.TaskDeadline.Add(time.Second)
		}, specconst.CodeStateConflict},
		{"沿用启动引用", func(c *RuntimeDelegationReceiptCheck) { c.Receipt.Ref = c.Bootstrap },
			specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := runtimeDelegationReceiptFixture(now)
			if tc.change != nil {
				tc.change(&c)
			}
			if got := ValidateRuntimeDelegationReceipt(c); got != tc.want {
				t.Fatalf("回执判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateRuntimeDelegationReplayKnownExpired 覆盖确知过期重放与原键查证。
func TestValidateRuntimeDelegationReplayKnownExpired(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		change func(*RuntimeDelegationReplay)
		want   int
	}{
		{"同键有效重放回原结果", nil, specconst.CodeSuccess},
		{"确知过期且仍有权", func(r *RuntimeDelegationReplay) {
			r.OriginalExpires, r.ReturnedExpires = now.Add(-time.Second), now.Add(-time.Second)
		}, specconst.CodeStateConflict},
		{"过期重放延长原截止", func(r *RuntimeDelegationReplay) {
			r.OriginalExpires = now.Add(-time.Second)
			r.ReturnedExpires, r.DeadlineExtended = now.Add(time.Minute), true
		}, specconst.CodeStateConflict},
		{"过期重放恢复终态", func(r *RuntimeDelegationReplay) {
			r.OriginalExpires = now.Add(-time.Second)
			r.TerminalRecovered = true
		}, specconst.CodeStateConflict},
		{"过期重放签发新引用", func(r *RuntimeDelegationReplay) {
			r.OriginalExpires = now.Add(-time.Second)
			r.ReturnedRef = "new-delegation"
		}, specconst.CodeStateConflict},
		{"同键异参", func(r *RuntimeDelegationReplay) { r.InputDigestEqual = false },
			specconst.CodeIdempotencyConflict},
		{"改写原引用", func(r *RuntimeDelegationReplay) { r.ReturnedRef = "new-delegation" },
			specconst.CodeStateConflict},
		{"结果未知换键", func(r *RuntimeDelegationReplay) {
			r.FirstResultUnknown, r.KeyChanged = true, true
		}, specconst.CodeAuthorizationDown},
		{"结果未知伪造成功", func(r *RuntimeDelegationReplay) {
			r.FirstResultUnknown, r.FabricatedSuccess = true, true
		}, specconst.CodeAuthorizationDown},
		{"原键查证无持久事实", func(r *RuntimeDelegationReplay) { r.StoredKey = "" },
			specconst.CodeIdempotencyConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := runtimeDelegationReplayFixture(now)
			if tc.change != nil {
				tc.change(&r)
			}
			if got := ValidateRuntimeDelegationReplay(r, now); got != tc.want {
				t.Fatalf("重放判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type runtimeDelegationIssueStoreStub struct {
	replay RuntimeDelegationReplay
	err    error
	key    string
}

func (s *runtimeDelegationIssueStoreStub) ReadRuntimeDelegationIssue(
	_ context.Context, key string,
) (RuntimeDelegationReplay, error) {
	s.key = key
	return s.replay, s.err
}

// TestRuntimeDelegationIssueAdmissionReplay 覆盖窄端口缺权威、带码错误与过期查证。
func TestRuntimeDelegationIssueAdmissionReplay(t *testing.T) {
	now := time.Now()
	bare := errors.New("依赖不可用")
	cases := []struct {
		name, key   string
		replay      RuntimeDelegationReplay
		err         error
		nilStore    bool
		want, empty int
	}{
		{"有效原键查证", "worker-command-0001", runtimeDelegationReplayFixture(now), nil, false,
			specconst.CodeSuccess, 0},
		{"确知过期查证", "worker-command-0001", func() RuntimeDelegationReplay {
			r := runtimeDelegationReplayFixture(now)
			r.OriginalExpires, r.ReturnedExpires = now.Add(-time.Second), now.Add(-time.Second)
			return r
		}(), nil, false, specconst.CodeStateConflict, 1},
		{"权威未装配", "worker-command-0001", runtimeDelegationReplayFixture(now), nil, true,
			specconst.CodeAuthorizationDown, 1},
		{"非法幂等键", "short", runtimeDelegationReplayFixture(now), nil, false,
			specconst.CodeAuthorizationDown, 1},
		{"同键异参哨兵", "worker-command-0001", runtimeDelegationReplayFixture(now), ErrRequestMismatch,
			false, specconst.CodeIdempotencyConflict, 1},
		{"带码错误沿用原码", "worker-command-0001", runtimeDelegationReplayFixture(now),
			specconst.Fail(specconst.CodeForbidden, "", nil), false, specconst.CodeForbidden, 1},
		{"裸错误失败关闭", "worker-command-0001", runtimeDelegationReplayFixture(now), bare, false,
			specconst.CodeAuthorizationDown, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &runtimeDelegationIssueStoreStub{replay: tc.replay, err: tc.err}
			a := RuntimeDelegationIssueAdmission{}
			if !tc.nilStore {
				a.Store = store
			}
			got, code := a.Replay(context.Background(), tc.key, now)
			if code != tc.want || (got.ReturnedRef != "") != (tc.empty == 0) {
				t.Fatalf("查证结果码 %d，期望 %d；回执 %+v", code, tc.want, got)
			}
			if !tc.nilStore && tc.key != "short" && store.key != tc.key {
				t.Fatal("原键查证未使用入口给出的键")
			}
		})
	}
}
