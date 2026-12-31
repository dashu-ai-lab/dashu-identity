package identity

import (
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 6.4 的领域用例只覆盖机制层不变量与目标线规反例，不联库、不注册候选路由。

// TestValidateTaskBFFIssueRequest 覆盖严格报文与缺 action 旧报文。
func TestValidateTaskBFFIssueRequest(t *testing.T) {
	cases := []struct {
		name      string
		fields    []string
		bodyBytes int64
		audience  string
		action    string
		want      int
	}{
		{"目标签发", TaskBFFIssueFields(), 256, TaskBFFAudience, TargetLineAction,
			specconst.CodeSuccess},
		{"缺 action 旧报文", []string{"access_token", "audience"}, 256, TaskBFFAudience, "",
			specconst.CodeInvalidStructure},
		{"action 为空", TaskBFFIssueFields(), 256, TaskBFFAudience, "",
			specconst.CodeMissingParameter},
		{"action 非法", TaskBFFIssueFields(), 256, TaskBFFAudience, "OTHER_ACTION",
			specconst.CodeInvalidParameter},
		{"受众自报扩档", TaskBFFIssueFields(), 256, "other", TargetLineAction,
			specconst.CodeForbidden},
		{"超过 8192 字节", TaskBFFIssueFields(), MaxTaskBFFBody + 1, TaskBFFAudience,
			TargetLineAction, specconst.CodeInvalidStructure},
		{"附加字段", append(TaskBFFIssueFields(), "delegation"), 256, TaskBFFAudience,
			TargetLineAction, specconst.CodeInvalidStructure},
		{"字段顺序漂移", []string{"audience", "access_token", "action"}, 256, TaskBFFAudience,
			TargetLineAction, specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ValidateTaskBFFIssueRequest(tc.fields, tc.bodyBytes, tc.audience, tc.action)
			if got != tc.want {
				t.Fatalf("签发判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateTaskBFFVerifyCall 覆盖只读验真不消费凭据。
func TestValidateTaskBFFVerifyCall(t *testing.T) {
	cases := []struct {
		name   string
		change func(*TaskBFFVerifyCall)
		want   int
	}{
		{"目标只读验真", nil, specconst.CodeSuccess},
		{"缺 action 字段", func(c *TaskBFFVerifyCall) { c.Fields = c.Fields[:3] },
			specconst.CodeInvalidStructure},
		{"action 为空", func(c *TaskBFFVerifyCall) { c.Action = "" },
			specconst.CodeMissingParameter},
		{"action 非法", func(c *TaskBFFVerifyCall) { c.Action = "OTHER_ACTION" },
			specconst.CodeForbidden},
		{"受众不符", func(c *TaskBFFVerifyCall) { c.Audience = "other" },
			specconst.CodeForbidden},
		{"带幂等键", func(c *TaskBFFVerifyCall) { c.HasIdempotencyKey = true },
			specconst.CodeStateConflict},
		{"消费凭据", func(c *TaskBFFVerifyCall) { c.ConsumesCredential = true },
			specconst.CodeStateConflict},
		{"写业务状态", func(c *TaskBFFVerifyCall) { c.WritesBusinessState = true },
			specconst.CodeStateConflict},
		{"判断任务受理资格", func(c *TaskBFFVerifyCall) { c.JudgesTaskEligibility = true },
			specconst.CodeStateConflict},
		{"超过 8192 字节", func(c *TaskBFFVerifyCall) { c.BodyBytes = MaxTaskBFFBody + 1 },
			specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := TaskBFFVerifyCall{Fields: TaskBFFVerifyFields(), BodyBytes: 256,
				Action: TargetLineAction, Audience: TaskBFFAudience}
			if tc.change != nil {
				tc.change(&c)
			}
			if got := ValidateTaskBFFVerifyCall(c); got != tc.want {
				t.Fatalf("验真判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateTaskBFFReadOnlyPeer 覆盖只读证书不能签发、登记或兑换。
func TestValidateTaskBFFReadOnlyPeer(t *testing.T) {
	cases := []struct {
		name, operation string
		want            int
	}{
		{"只读验真", TaskBFFVerify, specconst.CodeSuccess},
		{"只读证书签发", TaskBFFIssue, specconst.CodeForbidden},
		{"只读证书登记", TaskLoginOriginOperation, specconst.CodeForbidden},
		{"只读证书兑换", WorkerExchangeOperation, specconst.CodeForbidden},
		{"未登记动作", "unknownOperation", specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateTaskBFFReadOnlyPeer(tc.operation); got != tc.want {
				t.Fatalf("只读判权 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateTaskBFFIssueDeadline 覆盖 30 秒与原凭据截止取较早者。
func TestValidateTaskBFFIssueDeadline(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name     string
		original time.Time
		issued   func(time.Time) time.Time
		want     int
	}{
		{"本地 30 秒上界", now.Add(2 * time.Minute),
			func(n time.Time) time.Time { return n.Add(TaskBFFTargetTTL) }, specconst.CodeSuccess},
		{"原凭据截止较早", now.Add(10 * time.Second),
			func(n time.Time) time.Time { return n.Add(10 * time.Second) }, specconst.CodeSuccess},
		{"沿用本地 30 秒越过原凭据", now.Add(10 * time.Second),
			func(n time.Time) time.Time { return n.Add(TaskBFFTargetTTL) }, specconst.CodeStateConflict},
		{"缩短为任意 TTL", now.Add(2 * time.Minute),
			func(n time.Time) time.Time { return n.Add(time.Second) }, specconst.CodeStateConflict},
		{"缺原凭据截止", time.Time{},
			func(n time.Time) time.Time { return n.Add(TaskBFFTargetTTL) }, specconst.CodeInvalidParameter},
		{"已过期回执", now.Add(2 * time.Minute),
			func(n time.Time) time.Time { return n.Add(-time.Second) }, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ValidateTaskBFFIssueDeadline(now, tc.issued(now), tc.original)
			if got != tc.want {
				t.Fatalf("截止判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestTaskBFFVerifyFailure 断言核验失败不映射成任务不存在。
func TestTaskBFFVerifyFailure(t *testing.T) {
	cases := []struct {
		name, reason string
		want         int
	}{
		{"缺 action", "missing_action", specconst.CodeMissingParameter},
		{"凭据无效", "invalid_credential", specconst.CodeUnauthenticated},
		{"凭据过期", "expired_credential", specconst.CodeExpiredCredential},
		{"受众不符", "audience_mismatch", specconst.CodeForbidden},
		{"权威不可用", "authority_down", specconst.CodeAuthorizationDown},
		{"未知原因", "unknown", specconst.CodeAuthorizationDown},
		{"任务不存在误映射", "task_not_found", specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TaskBFFVerifyFailure(tc.reason)
			if got != tc.want || got == specconst.CodeNotFound {
				t.Fatalf("失败取码 %d，期望 %d 且不得为任务不存在", got, tc.want)
			}
		})
	}
}
