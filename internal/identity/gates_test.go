package identity

// 本文件用表驱动 t.Run 核对候选台账的默认关闭行为。
// 覆盖主路径、显式启用请求、未知标识、台账同步与候选入口四类边界。
// 断言只证明代码侧登记一致，不代表门禁已解除或已联签。
// 台账路径相对本包目录解析，不依赖执行时的绝对工作目录。
// 任何失败都按配置缺陷处理，不降级为警告或跳过。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestCandidateRegistryDefaultClosed 核对台账与代码清单一致且候选默认关闭。
func TestCandidateRegistryDefaultClosed(t *testing.T) {
	// 登记表为空属于配置缺陷，先阻断后续逐项断言。
	registered := Candidates()
	if len(registered) == 0 {
		t.Fatal("候选登记不得为空")
	}
	// 表驱动核对每个候选的状态与默认关闭行为。
	// 逐项子测试给出可定位的候选标识，失败时不需要排查整个登记表。
	for _, c := range registered {
		t.Run(string(c.ID), func(t *testing.T) {
			// 状态被提级即视为越权，不以测试结论替代责任域签认。
			if c.Status != GatePendingStatus {
				t.Fatalf("候选 %s 状态被提级为 %s", c.ID, c.Status)
			}
			// 登记表不允许出现默认启用的条目。
			if c.Enabled {
				t.Fatalf("候选 %s 默认不得启用", c.ID)
			}
			// 显式启用请求与实际关闭状态都必须返回 false。
			if CandidateEnabled(c.ID, false) || CandidateEnabled(c.ID, true) {
				t.Fatalf("候选 %s 显式启用请求不得改变默认关闭", c.ID)
			}
		})
	}
}

// TestCandidateRoutesEmpty 核对无候选路由注册，且未知标识不会放通。
// 同时验证返回的登记表副本被修改后不影响默认关闭状态。
func TestCandidateRoutesEmpty(t *testing.T) {
	// 路由为空与未知标识失败关闭共同构成候选默认阻断。
	// 三项断言彼此独立，任一失败都直接判失败而不继续放通。
	if routes := CandidateRoutes(); len(routes) != 0 {
		t.Fatalf("候选默认关闭时不应注册入口：%s", strings.Join(routes, ","))
	}
	// 未登记标识即使携带显式启用请求也必须失败关闭。
	if CandidateEnabled("UNREGISTERED_CANDIDATE", true) {
		t.Fatal("未登记候选不得被显式启用请求放通")
	}
	// 副本修改不得影响登记表，防止调用方绕过默认关闭。
	copyOfRegistry := Candidates()
	copyOfRegistry[0].Enabled = true
	if CandidateEnabled(registeredFirstID(), true) {
		t.Fatal("登记表返回副本被修改后不应影响默认关闭状态")
	}
}

// TestCandidateLedgerInSync 核对代码清单与 docs/gate-pending.md 标识完全一致。
// 双向核对避免只在一侧增删条目，保证台账与代码不会各自漂移。
func TestCandidateLedgerInSync(t *testing.T) {
	// 台账位于仓内 docs 目录，从本包目录上溯两级可达。
	// 读取失败直接判失败，不以「台账暂缺」作为跳过理由。
	path := filepath.Join("..", "..", "docs", "gate-pending.md")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取候选台账失败：%v", err)
	}
	// 只取表格首列的反引号标识，避免正文里的编号被误判为候选。
	// 匹配结果装入集合，重复登记在同一侧不会被漏检。
	pattern := regexp.MustCompile("(?m)^\\| `([A-Z0-9_]+)` \\|")
	ledger := make(map[string]bool)
	for _, match := range pattern.FindAllStringSubmatch(string(content), -1) {
		ledger[match[1]] = true
	}
	// 代码与台账逐项双向核对，任一侧单独增删都视为越权提级。
	// 核对后删除已匹配项，剩余项即台账中多出的候选标识。
	for _, c := range Candidates() {
		if !ledger[string(c.ID)] {
			t.Errorf("候选 %s 未登记在 docs/gate-pending.md", c.ID)
		}
		delete(ledger, string(c.ID))
	}
	for id := range ledger {
		t.Errorf("台账候选 %s 未登记在代码清单", id)
	}
}

// registeredFirstID 返回登记表首项标识，用于副本隔离断言。
// 只取副本首项，不引入额外索引或缓存，避免与登记表状态脱节。
func registeredFirstID() CandidateID {
	return Candidates()[0].ID
}
