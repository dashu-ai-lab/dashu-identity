package identity

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 三字段信封与六位错误码的契约断言：静态核对编号来源与状态等式，运行时核对响应。
// 405 无正文属于协议层例外，不套用三字段信封。

var writeJSONCall = regexp.MustCompile(`writeJSON\(\s*([^,]+),\s*([^,]+),\s*([^,]+),`)

// productionSources 收集仓内生产 Go 源码，供静态断言复用。
func productionSources(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	sources := map[string]string{}
	for _, dir := range dirs {
		paths, err := filepath.Glob(filepath.Join("..", "..", dir, "*.go"))
		if err != nil || len(paths) == 0 {
			t.Fatalf("未找到待扫描源码：%s %v", dir, err)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			sources[path] = string(content)
		}
	}
	return sources
}

// TestWriteJSONRegisteredCodes 验证字面量错误码均已登记且满足 floor(code/1000)==HTTP。
func TestWriteJSONRegisteredCodes(t *testing.T) {
	registered := specconst.RegisteredCodes()
	cases := []struct {
		name, source string
	}{}
	for name, content := range productionSources(t, "internal/identity") {
		for _, match := range writeJSONCall.FindAllStringSubmatch(content, -1) {
			status, statusErr := strconv.Atoi(strings.TrimSpace(match[2]))
			code, codeErr := strconv.Atoi(strings.TrimSpace(match[3]))
			if statusErr != nil || codeErr != nil {
				continue // 变量选码由运行时断言覆盖，静态只判定字面量。
			}
			cases = append(cases, struct{ name, source string }{
				strconv.Itoa(status) + "/" + strconv.Itoa(code), name})
		}
	}
	if len(cases) < 100 {
		t.Fatalf("字面量取码调用过少，静态扫描可能失效：%d", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parts := strings.Split(tc.name, "/")
			status, _ := strconv.Atoi(parts[0])
			code, _ := strconv.Atoi(parts[1])
			if code == specconst.CodeSuccess {
				if status != http.StatusOK && status != http.StatusCreated {
					t.Fatalf("成功码 %d 的状态 %d 不合法", code, status)
				}
				return
			}
			if _, ok := registered[code]; !ok {
				t.Fatalf("未登记的六位码 %d 出现在 %s", code, tc.source)
			}
			if want := specconst.StatusOf(code); status != want {
				t.Fatalf("码 %d 的状态 %d 与状态等式 %d 不符", code, status, want)
			}
		})
	}
}

// TestEnvelopeSemantics 验证成功／失败信封恰三字段、描述可安全展示、原因链不进正文。
func TestEnvelopeSemantics(t *testing.T) {
	cause := errors.New("上游内部诊断细节不得外泄")
	cases := []struct {
		name       string
		code       int
		status     int
		wantCode   int
		wantStatus int
		diagnostic bool
	}{
		{"授权依赖不可用", 503002, 503, 503002, 503, false},
		{"权限不足", 403001, 403, 403001, 403, false},
		{"缺必填参数", 400002, 400, 400002, 400, false},
		{"未知编号收敛", 999999, 999, 500002, 500, true},
		{"状态等式被改写", 503002, 403, 500002, 500, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			envelope, status, internal := specconst.Failure(tc.code, tc.status)
			if envelope.Code != tc.wantCode || status != tc.wantStatus {
				t.Fatalf("映射错误：code=%d status=%d", envelope.Code, status)
			}
			wantMessage := specconst.RegisteredCodes()[tc.wantCode]
			if envelope.Message != wantMessage || envelope.Data != nil {
				t.Fatal("失败信封描述或 data 不合规")
			}
			body, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err := json.Unmarshal(body, &fields); err != nil || len(fields) != specconst.EnvelopeFields {
				t.Fatalf("信封字段数不为 3：%s", body)
			}
			if strings.Contains(string(body), cause.Error()) {
				t.Fatal("原因链进入响应正文")
			}
			if (internal != nil) != tc.diagnostic {
				t.Fatalf("内部诊断错误不符合预期：%v", internal)
			}
		})
	}
	t.Run("成功信封", func(t *testing.T) {
		envelope := specconst.Success(map[string]string{"id": "a"})
		if envelope.Code != specconst.CodeSuccess || envelope.Message != specconst.MessageSuccess {
			t.Fatal("成功码或描述不合规")
		}
		body, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(body, &fields); err != nil || len(fields) != specconst.EnvelopeFields {
			t.Fatalf("信封字段数不为 3：%s", body)
		}
	})
}

// TestProtocolExceptions 验证 405 无正文例外与 503002 不被写成 403001。
func TestProtocolExceptions(t *testing.T) {
	handler := NewHandler(Options{})
	cases := []struct {
		name, method, path string
		status             int
		allow              string
		body               bool
		wantCode           int
	}{
		{"405 无正文", http.MethodPost, Public + "/login-providers", 405, "GET", false, 0},
		{"未装配敏感操作", http.MethodPost, Internal + "/gateway-token-verifications", 503, "", true, 503002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
			if recorder.Code != tc.status || recorder.Header().Get("Allow") != tc.allow {
				t.Fatalf("状态或 Allow 不符：%d %v", recorder.Code, recorder.Header())
			}
			requestID := recorder.Header().Get("X-Request-ID")
			cacheControl := recorder.Header().Get("Cache-Control")
			if requestID == "" || cacheControl != "no-store" {
				t.Fatal("405／错误响应缺少请求号或 no-store")
			}
			if !tc.body {
				if recorder.Body.Len() != 0 {
					t.Fatal("405 不得返回正文")
				}
				return
			}
			if !strings.Contains(recorder.Body.String(), strconv.Itoa(tc.wantCode)) ||
				strings.Contains(recorder.Body.String(), "403001") {
				t.Fatalf("授权依赖不可用被写成权限不足：%s", recorder.Body.String())
			}
		})
	}
}

// TestNoPlainTextErrorOrInventedCode 验证不使用纯文本错误与自行编号。
func TestNoPlainTextErrorOrInventedCode(t *testing.T) {
	sources := productionSources(t, "internal/identity", "cmd/identity-api")
	for name, content := range sources {
		t.Run(filepath.Base(name), func(t *testing.T) {
			if strings.Contains(content, "http.Error(") {
				t.Fatal("出现纯文本 http.Error")
			}
			for _, match := range writeJSONCall.FindAllStringSubmatch(content, -1) {
				code, err := strconv.Atoi(strings.TrimSpace(match[3]))
				if err != nil {
					continue
				}
				if code > specconst.MaxRegisteredCode || code != 0 &&
					(code < specconst.MinRegisteredCode || specconst.StatusOf(code) < 400) {
					t.Fatalf("出现未登记的六位码 %d", code)
				}
			}
		})
	}
}
