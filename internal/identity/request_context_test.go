package identity

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 公共头、追踪上下文与 Bearer 401 挑战的表驱动断言。

// trustedRequest 构造已验证证书链的 mTLS 请求，用于区分可信上游。
func trustedRequest(t *testing.T, headers map[string]string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, Public+"/login-providers", nil)
	r.TLS = &tls.ConnectionState{
		VerifiedChains:   [][]*x509.Certificate{{{}}},
		PeerCertificates: []*x509.Certificate{{}},
	}
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	return r
}

// TestRebuildTraceContext 验证可信／不可信 W3C 上下文的接续与重建口径。
func TestRebuildTraceContext(t *testing.T) {
	const valid = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
	cases := []struct {
		name       string
		trusted    bool
		headers    map[string]string
		wantTrust  bool
		wantParent string
		wantState  bool
	}{
		{"可信上游有效上下文", true, map[string]string{"traceparent": valid,
			"tracestate": "vendor=a"}, true, valid, true},
		{"不可信上游有效上下文", false, map[string]string{"traceparent": valid,
			"tracestate": "vendor=a"}, false, "", false},
		{"可信上游全零标识", true, map[string]string{
			"traceparent": "00-" + traceZeroIDText + "-" + traceZeroParent + "-01"}, false, "", false},
		{"可信上游格式非法", true, map[string]string{"traceparent": "00-invalid"}, false, "", false},
		{"多值追踪头", true, map[string]string{}, false, "", false},
		{"tracestate 超限", true, map[string]string{"traceparent": valid,
			"tracestate": strings.Repeat("a", maxTraceState+1)}, true, valid, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var r *http.Request
			if tc.trusted {
				r = trustedRequest(t, tc.headers)
			} else {
				r = httptest.NewRequest(http.MethodGet, Public+"/login-providers", nil)
				for key, value := range tc.headers {
					r.Header.Set(key, value)
				}
			}
			if tc.name == "多值追踪头" {
				r.Header.Add("traceparent", valid)
				r.Header.Add("traceparent", valid)
			}
			context := rebuildTraceContext(r)
			if context.Trusted != tc.wantTrust || !w3cTraceparent.MatchString(context.Traceparent) {
				t.Fatalf("上下文判定不合规：%+v", context)
			}
			if tc.wantParent != "" && context.Traceparent != tc.wantParent {
				t.Fatal("可信上下文未按原值接续")
			}
			if tc.wantParent == "" && context.Traceparent == valid {
				t.Fatal("不可信上下文被直接采信")
			}
			if (context.Tracestate != "") != tc.wantState {
				t.Fatal("tracestate 接续范围不符")
			}
			outbound := http.Header{}
			context.Apply(outbound)
			if outbound.Get("traceparent") != context.Traceparent {
				t.Fatal("出站未使用已确认上下文")
			}
		})
	}
}

// TestUntrustedHeadersNotAuthoritative 验证伪造请求号、自报服务身份与追踪头不被采信。
func TestUntrustedHeadersNotAuthoritative(t *testing.T) {
	const fakeParent = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
	cases := []struct {
		name, method, path string
		status             int
	}{
		{"公开路由", http.MethodGet, Public + "/login-providers", 200},
		{"405 例外", http.MethodPost, Public + "/login-providers", 405},
		{"未知路径", http.MethodGet, Public + "/unknown", 404},
	}
	handler := NewHandler(Options{Internal: func(r *http.Request, _ string) bool {
		return r.Header.Get("X-Service-Identity") == "" && TraceContextFrom(r.Context()).Traceparent != ""
	}})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, tc.path, nil)
			request.Header.Set("X-Request-ID", "untrusted")
			request.Header.Set("X-Service-Identity", "gateway")
			request.Header.Set("traceparent", fakeParent)
			request.Header.Set("tracestate", "vendor=a")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			id := recorder.Header().Get("X-Request-ID")
			if recorder.Code != tc.status || id == "" || id == "untrusted" ||
				recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("请求号或状态不合规：%d %v", recorder.Code, recorder.Header())
			}
			if request.Header.Get("traceparent") == fakeParent ||
				request.Header.Get("tracestate") != "" {
				t.Fatal("不可信追踪上下文未被重建")
			}
			if !w3cTraceparent.MatchString(request.Header.Get("traceparent")) {
				t.Fatal("重建后的 traceparent 不符合 W3C 格式")
			}
		})
	}
}

// TestBearer401Challenges 验证凭据缺失与确认无效／过期两分支的 WWW-Authenticate。
func TestBearer401Challenges(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		missing   bool
		challenge string
		code      int
	}{
		{"凭据缺失", ErrCredentialInvalid, true, "Bearer", 401001},
		{"凭据确认无效", ErrCredentialInvalid, false, `Bearer error="invalid_token"`, 401001},
		{"凭据确认过期", ErrCredentialExpired, false, `Bearer error="invalid_token"`, 401002},
		{"过期且标记缺失", ErrCredentialExpired, true, "Bearer", 401002},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			writeSessionError(recorder, tc.err, tc.missing)
			if recorder.Code != 401 || recorder.Header().Get("WWW-Authenticate") != tc.challenge ||
				!strings.Contains(recorder.Body.String(), strconv.Itoa(tc.code)) {
				t.Fatalf("401 挑战不合规：%d %v %s", recorder.Code,
					recorder.Header(), recorder.Body.String())
			}
		})
	}
}

// TestNoSelfReportedServiceIdentity 静态断言服务身份不来自普通 Header。
func TestNoSelfReportedServiceIdentity(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "cmd", "identity-api", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, mustGlob(t, "*.go")...)
	checked := 0
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(content), "X-Service-Identity") {
			// 唯一例外是目标线规判定文件：登记该头只为拒绝，并须带登记拒绝码。
			rejectionOnly := filepath.Base(path) == "target_line.go" &&
				strings.Contains(string(content), "specconst.CodeForbidden")
			if !rejectionOnly {
				t.Errorf("%s 出现自报服务身份 Header", path)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("没有生产代码进入断言")
	}
}

// mustGlob 读取当前包的生产源码清单。
func mustGlob(t *testing.T, pattern string) []string {
	t.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return paths
}
