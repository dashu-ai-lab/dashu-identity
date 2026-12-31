package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 8.4 的静态复核断言：六类冲突、GATE_PENDING 台账、SQL 命名裁决、
// 带码错误裁决、候选默认关闭、production 不等于放行与文档未改写。
// 静态复核不是联签、真实联验、归档前置放行或生产放行证据。

// TestFinalReviewConflictRegister 断言六类冲突台账逐行保留。
func TestFinalReviewConflictRegister(t *testing.T) {
	register := passwordSource(t, "..", "docs", "conflict-register.md")
	cases := []struct {
		name, fragment string
	}{
		{"归属冲突", "| 归属冲突 |"},
		{"方案命名与目录冲突", "| 方案命名与目录冲突 |"},
		{"协议冲突", "| 协议冲突 |"},
		{"门禁冲突", "| 门禁冲突 |"},
		{"历史证据冲突", "| 历史证据冲突 |"},
		{"版本状态冲突", "| 版本状态冲突 |"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(register, tc.fragment) {
				t.Fatalf("冲突台账缺少类别 %q", tc.fragment)
			}
		})
	}
}

// TestFinalReviewSQLNaming 断言每库恰一份 schema.sql 且无别名或并行入口。
func TestFinalReviewSQLNaming(t *testing.T) {
	root := filepath.Join("..", "..", "database")
	directories, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
	}{
		{"identity_auth"}, {"employee_org_sync"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := os.ReadDir(filepath.Join(root, tc.name))
			if err != nil {
				t.Fatal(err)
			}
			var sql []string
			for _, entry := range entries {
				if strings.HasSuffix(entry.Name(), ".sql") {
					sql = append(sql, entry.Name())
				}
			}
			if len(sql) != 1 || sql[0] != "schema.sql" {
				t.Fatalf("%s 库 SQL 入口为 %v，期望恰一份 schema.sql", tc.name, sql)
			}
			if _, err := os.Stat(filepath.Join(root, tc.name, tc.name+".sql")); err == nil {
				t.Fatalf("%s 库出现 <库名>.sql 别名", tc.name)
			}
		})
	}
	if len(directories) != len(cases) {
		t.Fatalf("逻辑库目录 %d 个，期望 %d 个", len(directories), len(cases))
	}
	if _, err := os.Stat(filepath.Join("..", "..", "internal", "directorycheckpoint",
		"001_checkpoint.sql")); err != nil {
		t.Fatal("迁移检查点文件缺失")
	}
}

// TestFinalReviewDecisions 断言带码错误、候选开关与 production 口径未漂移。
func TestFinalReviewDecisions(t *testing.T) {
	root := passwordSource(t, "..", "cmd", "identity-api", "root.go")
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	baseline := passwordSource(t, "..", "docs", "evidence-baseline.md")
	cases := []struct {
		name, source, fragment string
		want                   bool
	}{
		{"production 模式", root, `ModeProduction = "production"`, true},
		{"单一组合根", root, "func runProductionRoot", true},
		{"登记码表", baseline, "23 个登记码", true},
		{"候选默认关闭", ledger, "候选默认关闭", true},
		{"放行顺序仍待决", ledger, "| `RELEASE_ORDER` |", true},
		{"台账不提级", ledger, "移交 ≠ 解除 ≠ 启用", true},
		{"最终复核章节", baseline, "## 8.4 最终复核", true},
		{"制品状态", baseline, "4/4 artifacts complete", true},
		{"归档不解除门禁", baseline, "归档不解除 `GATE_PENDING`", true},
		{"无归档前置放行声明", baseline, "不写归档前置放行声明", true},
		{"外部差异不归因本变更", baseline, "不归因本变更", true},
		{"已放行声明", baseline, "已完成生产放行", false},
		{"门禁已解除声明", baseline, "GATE_PENDING 已解除", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.source, tc.fragment) != tc.want {
				t.Fatalf("复核断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}

// TestFinalReviewGateAndCodes 断言登记码数量、候选状态与候选路由为空。
func TestFinalReviewGateAndCodes(t *testing.T) {
	cases := []struct {
		name      string
		got, want int
	}{
		{"已登记错误码", len(specconst.RegisteredCodes()), 23},
		{"候选登记数", len(Candidates()), 17},
		{"候选路由数", len(CandidateRoutes()), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("复核登记数 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	for _, candidate := range Candidates() {
		t.Run(string(candidate.ID), func(t *testing.T) {
			if candidate.Status != GatePendingStatus || candidate.Enabled {
				t.Fatalf("候选 %s 状态或默认关闭行为被提级", candidate.ID)
			}
		})
	}
}
