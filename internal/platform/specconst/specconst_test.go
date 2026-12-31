package specconst

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// 带码错误包的表驱动回归：裸错误收敛、跨层沿用原码、未知编号与原因链不外泄。

var sentinel = errors.New("内部诊断哨兵")

// TestCodedErrorChains 覆盖 Fail／Wrap／CodeOf／Unwrap／Status 的层间选码口径。
func TestCodedErrorChains(t *testing.T) {
	cases := []struct {
		name       string
		build      func() error
		wantCode   int
		wantStatus int
		wantOK     bool
		wantCause  error
	}{
		{"Fail 带原因链", func() error {
			return Fail(CodeAuthorizationDown, "", sentinel)
		}, CodeAuthorizationDown, 503, true, sentinel},
		{"未知编号收敛", func() error {
			return Fail(999999, "外部文案", sentinel)
		}, CodeManagedConfigError, 500, true, ErrUnregisteredCode},
		{"Wrap 裸错误", func() error {
			return Wrap(CodeRequiredDatabaseDown, sentinel)
		}, CodeRequiredDatabaseDown, 503, true, sentinel},
		{"跨层包装沿用原码", func() error {
			inner := Fail(CodeStateConflict, "", sentinel)
			return Wrap(CodeInvalidStructure, inner)
		}, CodeStateConflict, 409, true, nil},
		{"多层包装仍沿用原码", func() error {
			inner := Fail(CodeExpiredCredential, "", sentinel)
			return Wrap(CodeInternalError, Wrap(CodeForbidden, inner))
		}, CodeExpiredCredential, 401, true, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.build()
			if err == nil {
				t.Fatal("期望带码错误")
			}
			code, message, ok := CodeOf(err)
			if ok != tc.wantOK || code != tc.wantCode || message != RegisteredCodes()[tc.wantCode] {
				t.Fatalf("取码不符：code=%d message=%q ok=%t", code, message, ok)
			}
			var coded *CodedError
			if !errors.As(err, &coded) || coded.Status() != tc.wantStatus {
				t.Fatal("类型断言或状态等式失败")
			}
			if strings.Contains(err.Error(), sentinel.Error()) {
				t.Fatal("原因链原文进入错误文本或响应正文")
			}
			if !errors.Is(err, sentinel) && tc.wantCause == sentinel {
				t.Fatal("Unwrap 原因链不可诊断")
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Fatalf("原因链未保留 %v", tc.wantCause)
			}
		})
	}
	t.Run("裸错误上抛返回收敛值", func(t *testing.T) {
		code, message, ok := CodeOf(fmt.Errorf("包装：%w", sentinel))
		if ok || code != CodeManagedConfigError || message != RegisteredCodes()[code] {
			t.Fatalf("裸错误未按 %d 收敛：%d %q %t", CodeManagedConfigError, code, message, ok)
		}
	})
}

// TestRegisteredCodes 验证登记码均为六位、状态等式成立且描述可安全展示。
func TestRegisteredCodes(t *testing.T) {
	codes := RegisteredCodes()
	if len(codes) < 20 {
		t.Fatalf("登记码过少：%d", len(codes))
	}
	cases := []struct {
		name string
		code int
	}{}
	for code := range codes {
		cases = append(cases, struct {
			name string
			code int
		}{strconv.Itoa(code), code})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.code < MinRegisteredCode || tc.code > MaxRegisteredCode {
				t.Fatalf("编号 %d 不是六位十进制", tc.code)
			}
			status := StatusOf(tc.code)
			if status < 400 || status > 504 {
				t.Fatalf("编号 %d 的状态 %d 不在同步错误段", tc.code, status)
			}
			envelope, got, diagnostic := Failure(tc.code, status)
			if envelope.Code != tc.code || envelope.Message != codes[tc.code] ||
				envelope.Data != nil || got != status || diagnostic != nil {
				t.Fatal("合法登记码的失败映射不合规")
			}
			bad, badStatus, badDiagnostic := Failure(tc.code, status+1)
			if bad.Code != CodeManagedConfigError || badStatus != StatusOf(CodeManagedConfigError) ||
				!errors.Is(badDiagnostic, ErrStatusMismatch) {
				t.Fatal("状态等式被改写时未收敛为托管配置错误")
			}
		})
	}
}

// TestNoSecondErrorFramework 静态断言无跨 module 导入与第二套错误框架。
func TestNoSecondErrorFramework(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	crossModule := regexp.MustCompile(`"[^"]*internal/platform/specconst"`)
	framework := regexp.MustCompile(`"[^"]*/(errcode|apierror|errorx)(/[^"]*)?"`)
	paths, err := filepath.Glob(filepath.Join(root, "*", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") ||
			strings.HasSuffix(path, "_test.go") {
			return err
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := string(content)
		for _, match := range crossModule.FindAllString(text, -1) {
			if !strings.Contains(match,
				"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst") {
				t.Errorf("%s 出现跨 module 导入 %s", path, match)
			}
		}
		if framework.MatchString(text) {
			t.Errorf("%s 出现第二套错误框架", path)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("没有 Go 文件进入静态断言")
	}
}
