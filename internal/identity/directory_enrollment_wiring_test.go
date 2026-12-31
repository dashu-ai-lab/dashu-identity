package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 4.3 的静态接线断言：核对事务串行、四元组来源键与失败不发码的既有路径。
// 外部 DSN 的真实联库仍按 docs/fixture-blockers.md 登记为阻塞，不在此冒充。

// enrollmentSource 读取相对 internal/identity 的仓内源码或台账。
func enrollmentSource(t *testing.T, parts ...string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(append([]string{".."}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// TestEnrollmentStoreWiring 断言原子建档事务具备串行坐标与提交失败关闭。
func TestEnrollmentStoreWiring(t *testing.T) {
	source := enrollmentSource(t, "pgstore", "first_enrollment.go")
	cases := []struct {
		name, fragment string
		want           bool
	}{
		{"实现领域窄端口", "var _ identity.EnrollmentStore", true},
		{"事务级成员键咨询锁", "pg_advisory_xact_lock", true},
		{"唯一约束竞态兜底", "ON CONFLICT DO NOTHING", true},
		{"复用权威成员锚点", "directory_member_key", true},
		{"复用目录命名空间", "directory_namespace", true},
		{"稳定主体表", "identity_auth.identity_employees", true},
		{"四元组绑定表", "identity_auth.identity_bindings", true},
		{"统一提交", "tx.Commit()", true},
		{"提交未知失败关闭", "specconst.Wrap(specconst.CodeAuthorizationDown, err)", true},
		{"不写兑换码摘要", "exchange_digest", false},
		{"不写兑换码", "exchange_code", false},
		{"不写登录事务", "INSERT INTO identity_login_transaction", false},
		{"不写平台会话", "identity_platform_session", false},
		{"不按邮箱匹配", "email", false},
		{"不按手机号匹配", "phone", false},
		{"不注册候选路由", "NewHandler(", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(source, tc.fragment) != tc.want {
				t.Fatalf("建档事务接线断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
	if strings.Index(source, "if err = lockEnrollmentMember(") >= strings.Index(source, "tx.Commit()") {
		t.Fatal("成员键串行锁未发生在提交之前")
	}
}

// TestEnrollmentExistingPathWiring 核对既有回调、绑定锁与重放串行的顺序。
func TestEnrollmentExistingPathWiring(t *testing.T) {
	cases := []struct {
		name, path, fragment string
		want                 bool
	}{
		{"回调先核验目录", "provider/wecom/callback.go", "directory.ResolveActiveEmployee", true},
		{"回调再提交完成", "provider/wecom/callback.go", "store.Complete", true},
		{"失败统一映射", "provider/wecom/callback.go", "callbackError(w, err)", true},
		{"成功才回跳短码", "provider/wecom/callback.go", "w.WriteHeader(303)", true},
		{"完成前锁绑定", "pgstore/login.go", "lock_active_employee_binding", true},
		{"四元组绑定查询", "pgstore/login.go", "provider_subject_id=$6", true},
		{"同步重放串行插入", "pgstore/binding_sync.go", "ON CONFLICT DO NOTHING", true},
		{"同步重放行锁", "pgstore/binding_sync.go", "FOR UPDATE", true},
		{"候选门禁登记", "docs/gate-pending.md", "MULTI_DIRECTORY_MERGE", true},
		{"门禁状态固定", "docs/gate-pending.md", "GATE_PENDING", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join("..", tc.path)
			if strings.HasPrefix(tc.path, "docs/") {
				path = filepath.Join("..", "..", tc.path)
			}
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(content), tc.fragment) != tc.want {
				t.Fatalf("既有路径接线断言失败：%s %q want=%t", tc.path, tc.fragment, tc.want)
			}
		})
	}
	callback := enrollmentSource(t, "provider", "wecom", "callback.go")
	// 目录核验必须早于 Complete，回跳短码必须晚于 Complete。
	if strings.Index(callback, "directory.ResolveActiveEmployee") >= strings.Index(callback, "store.Complete") ||
		strings.Index(callback, "store.Complete") >= strings.Index(callback, "w.WriteHeader(303)") {
		t.Fatal("回调顺序不符合先核验目录、再原子完成、最后发码")
	}
	// 错误映射函数体内不得出现兑换码或回跳查询串。
	errorFunction := callback[strings.Index(callback, "func callbackError"):]
	if strings.Contains(errorFunction, "exchange_code") ||
		strings.Contains(errorFunction, "w.Header().Set(\"Location\"") {
		t.Fatal("错误分支不得签发兑换码或回跳")
	}
	// 正式错误映射覆盖 403／409／503，失败不得降级为 200。
	for _, status := range []string{"w.WriteHeader(403)", "w.WriteHeader(409)", "w.WriteHeader(503)"} {
		t.Run("错误状态"+status, func(t *testing.T) {
			if !strings.Contains(callback, status) {
				t.Fatalf("缺少正式错误状态 %s", status)
			}
		})
	}
}
