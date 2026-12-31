package main

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

func TestConfigureTaskVerificationPeer(t *testing.T) {
	pin := strings.Repeat("a", 64)
	fifo := filepath.Join(t.TempDir(), "client-ca")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, pin, ca, oldPin, want string
		verificationOff             bool
	}{
		{name: "disabled"},
		{name: "missing pin", ca: fifo, want: "distinct"},
		{name: "missing CA", pin: pin, want: "invalid dashu-task verification client CA"},
		{name: "shared pin", pin: pin, ca: fifo, oldPin: strings.ToUpper(pin), want: "distinct"},
		{name: "FIFO CA", pin: pin, ca: fifo, want: "invalid dashu-task verification client CA"},
		{name: "verification off", pin: pin, ca: fifo, verificationOff: true, want: "requires enabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{taskVerifyPinEnv: tc.pin, taskVerifyCAEnv: tc.ca,
				"IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256": tc.oldPin}
			opts := identity.Options{
				Operations: map[string]http.Handler{},
				Internal:   func(_ *http.Request, op string) bool { return op == "old-operation" },
			}
			if !tc.verificationOff {
				opts.Operations[identity.TaskBFFVerify] = http.NotFoundHandler()
			}
			pool := x509.NewCertPool()
			err := configureTaskVerificationPeer(&opts, pool, func(key string) string { return env[key] })
			// 配置错误必须带登记码与安全描述，诊断原文只保留在原因链中。
			if tc.want == "" {
				if err != nil {
					t.Fatalf("不应返回配置错误：%v", err)
				}
			} else {
				code, message, ok := specconst.CodeOf(err)
				if err == nil || !ok || code != specconst.CodeManagedConfigError ||
					message != specconst.RegisteredCodes()[code] {
					t.Fatalf("配置错误未带已登记码与描述：%v", err)
				}
				if strings.Contains(err.Error(), tc.want) {
					t.Fatal("原因链原文进入了错误文本")
				}
				var coded *specconst.CodedError
				if !errors.As(err, &coded) || coded.Unwrap() == nil ||
					!strings.Contains(coded.Unwrap().Error(), tc.want) {
					t.Fatalf("原因链丢失诊断文本：%v", err)
				}
			}
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			if !pool.Equal(x509.NewCertPool()) || !opts.Internal(req, "old-operation") ||
				opts.Internal(req, identity.TaskBFFVerify) {
				t.Fatal("未装配时不能修改信任根或旧判权器")
			}
		})
	}
}
