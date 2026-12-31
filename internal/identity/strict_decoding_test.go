package identity

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// IDCA-04 的表驱动反例：严格解码、载荷分档、预算与路径策略，且拒绝不触发业务写入。

// TestContractLimitTiers 验证 64 KiB／8192／4 KiB 与 10 秒／3 秒／300 ms 具名分档。
func TestContractLimitTiers(t *testing.T) {
	cases := []struct {
		name       string
		path       string
		wantBody   int64
		wantBudget time.Duration
	}{
		{"公开登录列表", Public + "/login-providers", MaxJSONBody, PublicBudget},
		{"内部通用入口", Internal + "/accounts", MaxJSONBody, InternalBudget},
		{"网关审核", pathGatewayVerify, MaxJSONBody, GatewayAuditBudget},
		{"TaskBFF 签发", pathTaskBFFCredentials, MaxTaskBFFBody, InternalBudget},
		{"TaskBFF 验真", pathTaskBFFVerify, MaxTaskBFFBody, InternalBudget},
		{"来源登记", pathTaskLoginOrigins, MaxTaskBFFBody, InternalBudget},
		{"INPUT_READ 核验", pathWorkflowInput, MaxInputReadBody, InternalBudget},
		{"未知路径", "/unknown", MaxJSONBody, InternalBudget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := BodyLimitFor(tc.path); got != tc.wantBody {
				t.Fatalf("载荷分档 %d，期望 %d", got, tc.wantBody)
			}
			if got := BudgetFor(tc.path); got != tc.wantBudget {
				t.Fatalf("预算 %v，期望 %v", got, tc.wantBudget)
			}
		})
	}
	t.Run("分档数值", func(t *testing.T) {
		if MaxJSONBody != 65536 || MaxTaskBFFBody != 8192 || MaxInputReadBody != 4096 ||
			PublicBudget != 10*time.Second || InternalBudget != 3*time.Second ||
			GatewayAuditBudget != 300*time.Millisecond {
			t.Fatal("分档数值与协议 V1 §0 不符")
		}
		request := httptest.NewRequest(http.MethodGet, pathGatewayVerify, nil)
		budgeted, cancel := withBudget(request)
		defer cancel()
		deadline, ok := budgeted.Context().Deadline()
		if !ok || time.Until(deadline) > GatewayAuditBudget {
			t.Fatal("网关审核未建立 300 ms 预算")
		}
	})
}

// TestStrictDecodingRejects 验证未知字段、重复键、null、非规范 id 与尾随数据。
func TestStrictDecodingRejects(t *testing.T) {
	type passwordBody struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"合法报文", `{"tenant":"a","nonce":"b"}`, 0},
		{"未知字段", `{"tenant":"a","nonce":"b","extra":"c"}`, 400001},
		{"重复键", `{"tenant":"a","tenant":"b","nonce":"c"}`, 400001},
		{"可选字段 null", `{"tenant":null,"nonce":"b"}`, 400001},
		{"缺字段", `{"tenant":"a"}`, 400002},
		{"尾随数据", `{"tenant":"a","nonce":"b"}{}`, 400001},
		{"非对象", `[]`, 400001},
		{"非字符串值", `{"tenant":1,"nonce":"b"}`, 400001},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenant, nonce := "", ""
			fields := map[string]*string{"tenant": &tenant, "nonce": &nonce}
			if got := decodeRequiredStrings(strings.NewReader(tc.body), fields); got != tc.want {
				t.Fatalf("严格解码返回 %d，期望 %d", got, tc.want)
			}
			var out passwordBody
			if got := decodePasswordLogin(strings.NewReader(tc.body), &out); got == 0 {
				t.Fatal("结构解码未拒绝未知字段或重复键")
			}
		})
	}
	// 正式协议把 id 定为 ^[A-Za-z0-9_.:-]{1,128}$，点段由路由 match 单独拒绝；
	// 两层判定职责分离，不因路径规则收窄 id 字符类。
	ids := []struct {
		value        string
		idOK, pathOK bool
	}{
		{"tenant_a", true, true}, {"a.b:c-d", true, true},
		{"..", true, false}, {".", true, false},
		{"a/b", false, false}, {"含空格", false, false},
		{strings.Repeat("a", 129), false, false},
	}
	for _, tc := range ids {
		t.Run("id="+strconv.Itoa(len(tc.value)), func(t *testing.T) {
			if identifier.MatchString(tc.value) != tc.idOK {
				t.Fatalf("id %q 的规范性判定不符", tc.value)
			}
			_, ok := match(Public+"/sessions/{session_id}", Public+"/sessions/"+tc.value)
			if ok != tc.pathOK {
				t.Fatalf("id %q 的路径点段判定不符", tc.value)
			}
		})
	}
}

// TestOversizedPayloadsRejected 验证三档超限拒绝且不截断降级。
func TestOversizedPayloadsRejected(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		limit int64
	}{
		{"通用 JSON", Public + "/login-providers", MaxJSONBody},
		{"TaskBFF", pathTaskBFFCredentials, MaxTaskBFFBody},
		{"INPUT_READ", pathWorkflowInput, MaxInputReadBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Repeat("a", int(tc.limit)+1)
			tenant, nonce := "", ""
			fields := map[string]*string{"tenant": &tenant, "nonce": &nonce}
			// MaxBytesReader 需要 io.ReadCloser，用 NopCloser 包装后可复现入口读取上限。
			reader := http.MaxBytesReader(nil, io.NopCloser(strings.NewReader(body)), tc.limit)
			if got := decodeRequiredStrings(reader, fields); got != 400001 {
				t.Fatalf("超限报文返回 %d，期望 400001", got)
			}
			if tenant != "" || nonce != "" {
				t.Fatal("超限报文被部分解码或截断降级")
			}
		})
	}
}

// TestBodyLimitAppliedAtEntry 验证外层入口按路径分档收紧，而非只依赖处理器内部限制。
func TestBodyLimitAppliedAtEntry(t *testing.T) {
	cases := []struct {
		name, path, op string
		limit          int64
	}{
		{"通用 JSON", Internal + "/accounts", "createInternalAccount", MaxJSONBody},
		{"TaskBFF 签发", pathTaskBFFCredentials, TaskBFFIssue, MaxTaskBFFBody},
		{"来源登记", pathTaskLoginOrigins, TaskLoginOriginOperation, MaxTaskBFFBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			handler := NewHandler(Options{
				Internal: func(*http.Request, string) bool { return true },
				Operations: map[string]http.Handler{
					tc.op: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						// 超限读取必须在外层失败，处理器不能拿到可继续写入的完整报文。
						if _, err := io.ReadAll(r.Body); err != nil {
							writeJSON(w, 400, 400001, "request body too large", nil)
							return
						}
						writes++
						w.WriteHeader(http.StatusNoContent)
					}),
				},
			})
			recorder := httptest.NewRecorder()
			body := strings.Repeat("a", int(tc.limit)+1)
			request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(body))
			handler.ServeHTTP(recorder, request)
			if recorder.Code != 400 || !strings.Contains(recorder.Body.String(), "400001") {
				t.Fatalf("入口分档未拒绝超限报文：%d %s", recorder.Code, recorder.Body.String())
			}
			if writes != 0 {
				t.Fatal("超限报文触发了业务写入")
			}
		})
	}
}

// TestPathRewritingRejected 验证四类路径反例拒绝且不触发业务写入。
func TestPathRewritingRejected(t *testing.T) {
	calls := 0
	counting := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	})
	handler := NewHandler(Options{
		Internal: func(*http.Request, string) bool { return true },
		Operations: map[string]http.Handler{
			"listLoginProviders": counting, "getPlatformSession": counting,
			"createInternalAccount": counting, "issueTaskBFFCredentials": counting,
		},
	})
	cases := []struct {
		name, method, path string
	}{
		{"尾斜杠", http.MethodGet, Public + "/login-providers/"},
		{"大小写变体", http.MethodGet, "/API/v1/identity/login-providers"},
		{"重复编码", http.MethodGet, Public + "/login-providers%2F"},
		{"重复编码路径段", http.MethodGet, "/api/v1/identity/sess%69ons/s1"},
		{"未知路径", http.MethodGet, Public + "/does-not-exist"},
		{"越界内部路径", http.MethodPost, Internal + "/accounts/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := calls
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
			if recorder.Code != 404 || !strings.Contains(recorder.Body.String(), "404001") {
				t.Fatalf("路径反例未被拒绝：%d %s", recorder.Code, recorder.Body.String())
			}
			if calls != before {
				t.Fatal("路径反例触发了业务写入")
			}
			if recorder.Header().Get("X-Request-ID") == "" ||
				recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("404 响应缺少统一响应头")
			}
		})
	}
}
