package identity

import (
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.5 的领域用例只覆盖机制层不变量与来源登记反例，不联库、不注册候选路由。

func taskOriginRequestFixture() TaskOriginRequest {
	return TaskOriginRequest{
		Fields: TaskOriginRequestFields(), BodyBytes: 512,
		Audience: TaskBFFAudience, Action: TargetLineAction, TaskID: "task-0001",
		DedicatedPeerPinned: true,
	}
}

// TestValidateTaskOriginRequest 覆盖专用证书与严格报文。
func TestValidateTaskOriginRequest(t *testing.T) {
	cases := []struct {
		name   string
		change func(*TaskOriginRequest)
		want   int
	}{
		{"目标登记请求", nil, specconst.CodeSuccess},
		{"只读验真证书", func(r *TaskOriginRequest) { r.DedicatedPeerPinned = false },
			specconst.CodeAuthorizationDown},
		{"超过 8192 字节", func(r *TaskOriginRequest) { r.BodyBytes = MaxTaskBFFBody + 1 },
			specconst.CodeInvalidStructure},
		{"缺字段", func(r *TaskOriginRequest) { r.Fields = r.Fields[:7] },
			specconst.CodeInvalidStructure},
		{"附加字段", func(r *TaskOriginRequest) { r.Fields = append(r.Fields, "origin_ref") },
			specconst.CodeInvalidStructure},
		{"缺 action", func(r *TaskOriginRequest) { r.Action = "" },
			specconst.CodeMissingParameter},
		{"受众自报", func(r *TaskOriginRequest) { r.Audience = "other" },
			specconst.CodeMissingParameter},
		{"点段任务标识", func(r *TaskOriginRequest) { r.TaskID = ".." },
			specconst.CodeInvalidParameter},
		{"带幂等键", func(r *TaskOriginRequest) { r.IdempotencyKeyPresent = true },
			specconst.CodeStateConflict},
		{"验真成功冒充登记", func(r *TaskOriginRequest) { r.ReadOnlyVerifySucceeded = true },
			specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := taskOriginRequestFixture()
			if tc.change != nil {
				tc.change(&r)
			}
			if got := ValidateTaskOriginRequest(r); got != tc.want {
				t.Fatalf("登记请求判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateTaskOriginReceipt 覆盖单字段旧回执与回执不匹配。
func TestValidateTaskOriginReceipt(t *testing.T) {
	cases := []struct {
		name, origin string
		receipt      map[string]string
		want         int
	}{
		{"目标双字段回执", "origin-0001",
			map[string]string{"task_id": "task-0001", "origin_ref": "origin-0001"},
			specconst.CodeSuccess},
		{"单字段旧回执", "origin-0001", map[string]string{"task_id": "task-0001"},
			specconst.CodeMissingParameter},
		{"回执不匹配", "origin-0001",
			map[string]string{"task_id": "task-0001", "origin_ref": "origin-0002"},
			specconst.CodeStateConflict},
		{"缺服务端引用", "",
			map[string]string{"task_id": "task-0001", "origin_ref": "origin-0001"},
			specconst.CodeStateConflict},
		{"附加字段", "origin-0001",
			map[string]string{"task_id": "task-0001", "origin_ref": "origin-0001", "extra": "x"},
			specconst.CodeInvalidStructure},
		{"空引用", "origin-0001",
			map[string]string{"task_id": "task-0001", "origin_ref": ""},
			specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateTaskOriginReceipt(tc.receipt, tc.origin); got != tc.want {
				t.Fatalf("回执判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateTaskOriginEnqueue 覆盖不入队条件与 LOCAL 分支。
func TestValidateTaskOriginEnqueue(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		change func(*TaskOriginEnqueue)
		want   int
	}{
		{"BACKGROUND 目标回执入队前判定", nil, specconst.CodeSuccess},
		{"单字段旧回执", func(e *TaskOriginEnqueue) {
			e.Receipt = map[string]string{"task_id": e.TaskID}
		}, specconst.CodeMissingParameter},
		{"回执任务不匹配", func(e *TaskOriginEnqueue) {
			e.Receipt["task_id"] = "other-task"
		}, specconst.CodeStateConflict},
		{"超时", func(e *TaskOriginEnqueue) { e.TimedOut = true },
			specconst.CodeAuthorizationDown},
		{"结果未知", func(e *TaskOriginEnqueue) { e.ResultUnknown = true },
			specconst.CodeAuthorizationDown},
		{"截止不合法", func(e *TaskOriginEnqueue) { e.Deadline = e.RequestedAt },
			specconst.CodeAuthorizationDown},
		{"LOCAL 不走登记", func(e *TaskOriginEnqueue) {
			e.Mode, e.OriginRef, e.Receipt = TaskOriginLocalMode, "", nil
		}, specconst.CodeSuccess},
		{"LOCAL 携带来源引用", func(e *TaskOriginEnqueue) { e.Mode = TaskOriginLocalMode },
			specconst.CodeStateConflict},
		{"LOCAL 误入队", func(e *TaskOriginEnqueue) {
			e.Mode, e.OriginRef, e.Receipt, e.Queued = TaskOriginLocalMode, "", nil, true
		}, specconst.CodeStateConflict},
		{"未登记模式", func(e *TaskOriginEnqueue) { e.Mode = "UNKNOWN" },
			specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := TaskOriginEnqueue{Mode: TaskOriginBackgroundMode, TaskID: "task-0001",
				OriginRef:   "origin-0001",
				Receipt:     map[string]string{"task_id": "task-0001", "origin_ref": "origin-0001"},
				RequestedAt: now, Deadline: now.Add(InternalBudget)}
			if tc.change != nil {
				tc.change(&e)
			}
			if got := ValidateTaskOriginEnqueue(e); got != tc.want {
				t.Fatalf("入队判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateTaskOriginWithdrawal 覆盖来源停用与委托级撤权。
func TestValidateTaskOriginWithdrawal(t *testing.T) {
	cases := []struct {
		name   string
		change func(*TaskOriginWithdrawal)
		want   int
	}{
		{"停用并写撤权", nil, specconst.CodeSuccess},
		{"权威不可用", func(w *TaskOriginWithdrawal) { w.AuthorityAvailable = false },
			specconst.CodeAuthorizationDown},
		{"未标记停用", func(w *TaskOriginWithdrawal) { w.OriginMarkedWithdrawn = false },
			specconst.CodeStateConflict},
		{"未写委托级撤权", func(w *TaskOriginWithdrawal) { w.DelegationRevocationWritten = false },
			specconst.CodeStateConflict},
		{"未归类有效委托仍切换策略", func(w *TaskOriginWithdrawal) {
			w.UnclassifiedDelegationActive, w.PolicySwitchAllowed = true, true
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := TaskOriginWithdrawal{OriginMarkedWithdrawn: true,
				DelegationRevocationWritten: true, AuthorityAvailable: true}
			if tc.change != nil {
				tc.change(&w)
			}
			if got := ValidateTaskOriginWithdrawal(w); got != tc.want {
				t.Fatalf("停用判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}
