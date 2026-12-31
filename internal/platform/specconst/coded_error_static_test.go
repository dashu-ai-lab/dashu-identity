package specconst

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 静态门禁反例注入：验证裸上抛与未登记编号都会令 check_coded_errors.py 非零退出。

// TestStaticGateRejectsCounterexamples 逐项注入反例文件，并保留一个合规对照。
func TestStaticGateRejectsCounterexamples(t *testing.T) {
	script := filepath.Join("..", "..", "..", "scripts", "check_coded_errors.py")
	cases := []struct {
		name, source, want string
	}{
		// 反例源码用拼接构造，避免本测试文件自身被静态门禁误判为裸上抛。
		{"裸 errors.New 上抛",
			"package fixture\nimport \"errors\"\nfunc f() error { return " + "errors.New(\"x\") }\n",
			"裸 error 上抛"},
		{"裸 fmt.Errorf 上抛",
			"package fixture\nimport \"fmt\"\nfunc f() error { return " + "fmt.Errorf(\"x\") }\n",
			"裸 error 上抛"},
		{"未登记六位码",
			"package fixture\nfunc f() int { return 999001 }\n",
			"未登记六位码"},
		{"合规带码错误",
			"package fixture\nimport s " +
				"\"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst\"\n" +
				"func f() error { return s.Fail(s.CodeManagedConfigError, \"\", nil) }\n",
			""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.go")
			if err := os.WriteFile(path, []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("python3", script, "--files", path).CombinedOutput()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("合规文件被拒绝：%s", out)
				}
				return
			}
			// 反例必须以非零码退出，且输出精确指出违规类型。
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("反例未被静态断言拒绝：%s", out)
			}
		})
	}
}
