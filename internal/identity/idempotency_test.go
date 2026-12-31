package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDCA-05 的表驱动反例：键域、规范化摘要、重复先验权与原键查证。
// 每个拒绝用例都断言状态与副作用，不把拒绝写成通过或放行证据。

var errUnknownResult = errors.New("写结果未知")

const (
	testIdempotencyKey     = "abcdefghijklmnop"
	testIdempotencyDigest  = "digest-a"
	testIdempotencyReceipt = `{"revocation_id":"r1"}`
	testIdempotencyBodyA   = `{"target_kind":"ACCOUNT","target_id":"a1","reason":"LEAVE"}`
	testIdempotencyBodyB   = `{"target_kind":"ACCOUNT","target_id":"a2","reason":"LEAVE"}`
)

func testIdempotencyScope() IdempotencyScope {
	return IdempotencyScope{Tenant: "t1", Environment: "env1",
		Caller: "svc1", Operation: "submitIdentityRevocation"}
}

func idempotencyRequest(t *testing.T, h http.Handler, keys []string, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, Public+"/revocations", strings.NewReader(body))
	for _, key := range keys {
		request.Header.Add(idempotencyKeyHeader, key)
	}
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)
	return recorder
}

// assertIdempotencyResponse 核对三字段信封、登记描述与状态等式。
func assertIdempotencyResponse(t *testing.T, recorder *httptest.ResponseRecorder, code int, receipt string) {
	t.Helper()
	var response struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("响应不是三字段信封：%v", err)
	}
	if code == specconst.CodeSuccess {
		if recorder.Code != http.StatusOK || response.Code != code ||
			response.Message != specconst.MessageSuccess || string(response.Data) != receipt {
			t.Fatalf("成功回执不符：%d %s", recorder.Code, recorder.Body.String())
		}
		return
	}
	// 拒绝必须同时带登记码与可安全展示描述，且不返回部分业务数据。
	if recorder.Code != specconst.StatusOf(code) || response.Code != code ||
		response.Message != specconst.RegisteredCodes()[code] || string(response.Data) != "null" {
		t.Fatalf("拒绝响应不符：%d %s", recorder.Code, recorder.Body.String())
	}
}

// TestIdempotencyKeyDomain 验证键格式与重复头，键域不采信请求头自报范围。
func TestIdempotencyKeyDomain(t *testing.T) {
	cases := []struct {
		name string
		keys []string
		want int
	}{
		{"合规键", []string{testIdempotencyKey}, specconst.CodeSuccess},
		{"缺键", nil, specconst.CodeMissingParameter},
		{"空键", []string{""}, specconst.CodeMissingParameter},
		{"重复头", []string{testIdempotencyKey, testIdempotencyKey}, specconst.CodeInvalidParameter},
		{"过短", []string{"short"}, specconst.CodeInvalidParameter},
		{"非法字符", []string{"abcdefghijklmnop+"}, specconst.CodeInvalidParameter},
		{"超长", []string{strings.Repeat("a", 129)}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, Public+"/revocations", nil)
			for _, key := range tc.keys {
				request.Header.Add(idempotencyKeyHeader, key)
			}
			key, code := ReadIdempotencyKey(request)
			if code != tc.want {
				t.Fatalf("键校验返回 %d，期望 %d", code, tc.want)
			}
			if tc.want == specconst.CodeSuccess && key != testIdempotencyKey {
				t.Fatal("合规键被改写")
			}
			if tc.want != specconst.CodeSuccess && key != "" {
				t.Fatal("拒绝用例返回了可用键")
			}
		})
	}
}

// TestNormalizedDigest 验证字段顺序无关、异参摘要不同与重复键／尾随值拒绝。
func TestNormalizedDigest(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		{"规范对象", testIdempotencyBodyA, specconst.CodeSuccess},
		{"字段重排", `{"reason":"LEAVE","target_id":"a1","target_kind":"ACCOUNT"}`, specconst.CodeSuccess},
		{"嵌套重排", `{"nested":{"b":2,"a":1}}`, specconst.CodeSuccess},
		{"数组对象", `{"items":[{"a":1},{"b":2}]}`, specconst.CodeSuccess},
		{"重复键", `{"a":1,"a":2}`, specconst.CodeInvalidStructure},
		{"嵌套重复键", `{"nested":{"a":1,"a":2}}`, specconst.CodeInvalidStructure},
		{"尾随数据", testIdempotencyBodyA + `{}`, specconst.CodeInvalidStructure},
		{"截断报文", `{"a":`, specconst.CodeInvalidStructure},
		{"非对象", `[]`, specconst.CodeInvalidStructure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			digest, code := NormalizedDigest([]byte(tc.body))
			if code != tc.want || (tc.want == specconst.CodeSuccess) != (digest != "") {
				t.Fatalf("摘要判定不符：code=%d digest=%q", code, digest)
			}
		})
	}
	t.Run("同参同摘要异参异摘要", func(t *testing.T) {
		first, _ := NormalizedDigest([]byte(testIdempotencyBodyA))
		reordered, _ := NormalizedDigest([]byte(`{"reason":"LEAVE","target_id":"a1","target_kind":"ACCOUNT"}`))
		other, _ := NormalizedDigest([]byte(testIdempotencyBodyB))
		if first != reordered || first == other || len(first) != 64 {
			t.Fatal("规范化摘要未按业务参数稳定区分")
		}
	})
}

// TestIdempotencyGuardPriorRights 验证已确认回执的先验权与四元组隔离。
func TestIdempotencyGuardPriorRights(t *testing.T) {
	scope := testIdempotencyScope()
	guard := NewIdempotencyGuard()
	first := guard.Prior(scope, testIdempotencyKey, testIdempotencyDigest)
	if first.Code != specconst.CodeSuccess || !first.Write || first.Receipt != nil {
		t.Fatal("首次提交未取得先验权")
	}
	if !guard.Confirm(scope, testIdempotencyKey, testIdempotencyDigest, []byte(testIdempotencyReceipt)) {
		t.Fatal("首次写入未确认")
	}
	otherScopes := []struct {
		name  string
		scope IdempotencyScope
	}{
		{"异租户", IdempotencyScope{"t2", "env1", "svc1", "submitIdentityRevocation"}},
		{"异环境", IdempotencyScope{"t1", "env2", "svc1", "submitIdentityRevocation"}},
		{"异调用方", IdempotencyScope{"t1", "env1", "svc2", "submitIdentityRevocation"}},
		{"异操作", IdempotencyScope{"t1", "env1", "svc1", "putAuthPolicy"}},
	}
	cases := []struct {
		name, key, digest string
		scope             IdempotencyScope
		wantCode          int
		wantReceipt       bool
		wantWrite         bool
	}{
		{"同键同参", testIdempotencyKey, testIdempotencyDigest, scope, specconst.CodeSuccess, true, false},
		{"同键异参", testIdempotencyKey, "digest-b", scope, specconst.CodeIdempotencyConflict, false, false},
		{"空作用域", testIdempotencyKey, testIdempotencyDigest,
			IdempotencyScope{}, specconst.CodeInvalidParameter, false, false},
	}
	for _, item := range otherScopes {
		cases = append(cases, struct {
			name, key, digest string
			scope             IdempotencyScope
			wantCode          int
			wantReceipt       bool
			wantWrite         bool
		}{item.name, testIdempotencyKey, testIdempotencyDigest, item.scope, specconst.CodeSuccess, false, true})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision := guard.Prior(tc.scope, tc.key, tc.digest)
			if decision.Code != tc.wantCode || decision.Write != tc.wantWrite ||
				(decision.Receipt != nil) != tc.wantReceipt {
				t.Fatalf("先验权判定不符：%+v", decision)
			}
			if tc.wantReceipt && string(decision.Receipt) != testIdempotencyReceipt {
				t.Fatal("重放的不是原回执")
			}
			// 拒绝后原键记录不变，不能因异参或空作用域覆盖首次结论。
			original := guard.Inspect(scope, testIdempotencyKey)
			if original.Code != specconst.CodeSuccess ||
				string(original.Receipt) != testIdempotencyReceipt {
				t.Fatal("拒绝用例改动了原键状态")
			}
		})
	}
}

// TestIdempotencyUnknownResultKeepsOriginalKey 验证结果未知不换键重做、不伪造成功。
func TestIdempotencyUnknownResultKeepsOriginalKey(t *testing.T) {
	scope := testIdempotencyScope()
	guard := NewIdempotencyGuard()
	if !guard.Prior(scope, testIdempotencyKey, testIdempotencyDigest).Write {
		t.Fatal("首次提交未取得先验权")
	}
	cases := []struct {
		name, key, digest string
		want              int
	}{
		{"原键重复提交", testIdempotencyKey, testIdempotencyDigest, specconst.CodeAuthorizationDown},
		{"原键异参提交", testIdempotencyKey, "digest-b", specconst.CodeIdempotencyConflict},
		{"原键查证", testIdempotencyKey, "", specconst.CodeAuthorizationDown},
		{"换键查证", "other-key-00000001", "", specconst.CodeNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var decision IdempotencyDecision
			if tc.digest == "" {
				decision = guard.Inspect(scope, tc.key)
			} else {
				decision = guard.Prior(scope, tc.key, tc.digest)
			}
			if decision.Code != tc.want || decision.Write || decision.Receipt != nil {
				t.Fatalf("未知结果被写成可执行或成功：%+v", decision)
			}
		})
	}
	if guard.Confirm(scope, testIdempotencyKey, testIdempotencyDigest, nil) {
		t.Fatal("空回执被确认成功")
	}
	// 只有权威写入方按原键原摘要补确认，才允许返回原回执。
	if !guard.Confirm(scope, testIdempotencyKey, testIdempotencyDigest, []byte(testIdempotencyReceipt)) {
		t.Fatal("原键补确认失败")
	}
	t.Run("补确认后仅返回原回执", func(t *testing.T) {
		decision := guard.Prior(scope, testIdempotencyKey, testIdempotencyDigest)
		if decision.Code != specconst.CodeSuccess || decision.Write ||
			string(decision.Receipt) != testIdempotencyReceipt {
			t.Fatalf("补确认后未返回原回执：%+v", decision)
		}
	})
}

// TestIdempotencyWriteHandlerSequence 验证拒绝后的状态码与写入副作用。
func TestIdempotencyWriteHandlerSequence(t *testing.T) {
	writes := 0
	guard := NewIdempotencyGuard()
	handler := IdempotencyWriteHandler(testIdempotencyScope(), guard,
		func(context.Context, []byte) ([]byte, error) {
			writes++
			return []byte(testIdempotencyReceipt), nil
		})
	steps := []struct {
		name        string
		keys        []string
		body        string
		wantCode    int
		wantWrites  int
		wantReceipt string
	}{
		{"缺键拒绝", nil, testIdempotencyBodyA, specconst.CodeMissingParameter, 0, ""},
		{"重复头拒绝", []string{testIdempotencyKey, testIdempotencyKey},
			testIdempotencyBodyA, specconst.CodeInvalidParameter, 0, ""},
		{"重复 JSON 键拒绝", []string{testIdempotencyKey},
			`{"a":1,"a":2}`, specconst.CodeInvalidStructure, 0, ""},
		{"首次写入", []string{testIdempotencyKey}, testIdempotencyBodyA,
			specconst.CodeSuccess, 1, testIdempotencyReceipt},
		{"同键同参原回执", []string{testIdempotencyKey},
			`{"reason":"LEAVE","target_id":"a1","target_kind":"ACCOUNT"}`,
			specconst.CodeSuccess, 1, testIdempotencyReceipt},
		{"同键异参", []string{testIdempotencyKey}, testIdempotencyBodyB,
			specconst.CodeIdempotencyConflict, 1, ""},
	}
	for _, tc := range steps {
		t.Run(tc.name, func(t *testing.T) {
			recorder := idempotencyRequest(t, handler, tc.keys, tc.body)
			assertIdempotencyResponse(t, recorder, tc.wantCode, tc.wantReceipt)
			if writes != tc.wantWrites {
				t.Fatalf("业务写入 %d 次，期望 %d 次", writes, tc.wantWrites)
			}
		})
	}
}

// TestIdempotencyWriteHandlerUnknownResult 验证超时／无响应后沿用原键查证。
func TestIdempotencyWriteHandlerUnknownResult(t *testing.T) {
	writes := 0
	unknown := false
	guard := NewIdempotencyGuard()
	handler := IdempotencyWriteHandler(testIdempotencyScope(), guard,
		func(context.Context, []byte) ([]byte, error) {
			writes++
			if unknown {
				// 层间错误必须带登记码，裸错误只留在原因链中。
				return nil, specconst.Fail(specconst.CodeAuthorizationDown, "", errUnknownResult)
			}
			return []byte(testIdempotencyReceipt), nil
		})
	steps := []struct {
		name        string
		key         string
		body        string
		wantCode    int
		wantWrites  int
		wantReceipt string
	}{
		{"首次写入结果未知", "unknown-key-0000001", testIdempotencyBodyA,
			specconst.CodeAuthorizationDown, 1, ""},
		{"原键重试", "unknown-key-0000001", testIdempotencyBodyA,
			specconst.CodeAuthorizationDown, 1, ""},
		{"原键异参重试", "unknown-key-0000001", testIdempotencyBodyB,
			specconst.CodeIdempotencyConflict, 1, ""},
	}
	unknown = true
	for _, tc := range steps {
		t.Run(tc.name, func(t *testing.T) {
			recorder := idempotencyRequest(t, handler, []string{tc.key}, tc.body)
			assertIdempotencyResponse(t, recorder, tc.wantCode, tc.wantReceipt)
			if writes != tc.wantWrites {
				t.Fatalf("业务写入 %d 次，期望 %d 次", writes, tc.wantWrites)
			}
			check := guard.Inspect(testIdempotencyScope(), tc.key)
			if check.Code != specconst.CodeAuthorizationDown || check.Receipt != nil {
				t.Fatalf("未知结果被伪造成原回执：%+v", check)
			}
		})
	}
}
