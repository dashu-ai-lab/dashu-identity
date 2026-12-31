package identity

import (
	"regexp"
	"strings"
	"testing"
)

// 8.3 的静态接线断言：设计侧判据逐项登记、台账仍 GATE_PENDING、无提级或放行措辞。
// 静态核对只证明材料完整性，不写成联签、契约冻结、真实联验或生产放行证据。

// TestGateReviewStaticComparison 断言三组判据逐项登记状态／差异／责任域。
func TestGateReviewStaticComparison(t *testing.T) {
	register := passwordSource(t, "..", "docs", "conflict-register.md")
	cases := []struct {
		name, fragment string
	}{
		{"ERR-01", "1 · `ERR-01` 消费未知选码"},
		{"IDEM-02", "2 · `IDEM-02` 幂等键保留期"},
		{"REV-03", "3 · `REV-03` 撤权封闭生效边界"},
		{"SSE-04", "4 · `SSE-04` 模型网关协议放行"},
		{"AUD-05", "5 · `AUD-05` 审计意图承载"},
		{"BG-S04", "| `BG-S04` | 未测试 |"},
		{"BG-S09", "| `BG-S09` | 未测试 |"},
		{"BG-S27", "| `BG-S27` | 未测试 |"},
		{"BG-S28", "| `BG-S28` | 未测试 |"},
		{"BG-S29", "| `BG-S29` | 未测试 |"},
		{"BG-S30", "| `BG-S30` | 未测试 |"},
		{"BG-S31", "| `BG-S31` | 未测试 |"},
		{"五步①", "| ① 控制面发起"},
		{"五步②", "| ② Task Authority 登记"},
		{"五步③", "| ③ Worker 领取"},
		{"五步④", "| ④ Higress 首验"},
		{"五步⑤", "| ⑤ 原调用对账"},
		{"未联验标注", "设计侧核对，未联验"},
		{"变更顺序", "变更顺序（固化）"},
		{"不写成联签", "静态核对不是联签"},
		{"首份交付物", "首份交付物仍由责任域签认方给出"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(register, tc.fragment) {
				t.Fatalf("设计侧核对缺少登记：%q", tc.fragment)
			}
		})
	}
}

// TestGateReviewNoPromotion 断言台账逐行 GATE_PENDING 且无勾选或提级。
func TestGateReviewNoPromotion(t *testing.T) {
	ledger := passwordSource(t, "..", "docs", "gate-pending.md")
	register := passwordSource(t, "..", "docs", "conflict-register.md")
	rows := regexp.MustCompile("(?m)^\\| `([A-Z0-9_]+)` \\|").FindAllStringSubmatch(ledger, -1)
	statusPattern := regexp.MustCompile("(?m)^\\| `[A-Z0-9_]+` \\|.*\\| `([A-Z_]+)` \\|$")
	status := statusPattern.FindAllStringSubmatch(ledger, -1)
	cases := []struct {
		name      string
		got, want int
	}{
		{"台账行数与代码登记一致", len(rows), len(Candidates())},
		{"逐行状态数", len(status), len(rows)},
		{"台账勾选数", strings.Count(ledger, "[x]"), 0},
		{"核对节勾选数", strings.Count(register, "- [x]"), 0},
		{"候选路由数", len(CandidateRoutes()), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("门禁状态 %d，期望 %d", tc.got, tc.want)
			}
		})
	}
	for _, row := range status {
		t.Run(row[1], func(t *testing.T) {
			if row[1] != GatePendingStatus {
				t.Fatalf("台账状态被提级为 %s", row[1])
			}
		})
	}
}

// TestGateReviewStaticEvidenceBoundary 断言静态核对不写成验收或放行结论。
func TestGateReviewStaticEvidenceBoundary(t *testing.T) {
	register := passwordSource(t, "..", "docs", "conflict-register.md")
	cases := []struct {
		name, fragment string
		want           bool
	}{
		{"登记口径", "只输出逐项状态、差异与责任域", true},
		{"不改推荐口径", "不改五组送审单的推荐口径", true},
		{"不勾选签认", "不勾选签认", true},
		{"不解除门禁", "不解除 `GATE_PENDING`", true},
		{"静态不作放行", "不把 `openspec validate --strict` 或静态断言写成放行证据", true},
		{"不改主规格", "未改写 `dashu-document`", true},
		{"不宣称已联签", "已联签完成", false},
		{"不宣称已放行", "已生产放行", false},
		{"不宣称契约冻结", "契约已冻结", false},
		{"不勾选 BG-S", "BG-S04 已通过", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(register, tc.fragment) != tc.want {
				t.Fatalf("证据边界断言失败：%q want=%t", tc.fragment, tc.want)
			}
		})
	}
}
