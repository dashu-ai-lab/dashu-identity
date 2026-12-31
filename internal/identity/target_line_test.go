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

// IDCA-06／IDCA-07 的表驱动反例：目标/试点线规分离与三种职责分离。
// 五类反例都断言拒绝码、状态与是否回落旧适配器或补造字段。

var errTargetAuthorityDown = errors.New("目标权威不可用")

const (
	targetVerifyBody = `{"service_token":"s","delegation":"d","audience":"taskBff",` +
		`"action":"BACKGROUND_TASK_SUBMIT"}`
	targetPilotBody   = `{"service_token":"s","delegation":"d","audience":"taskBff"}`
	targetTaskID      = "task-a1"
	targetOriginRef   = "origin-a1"
	targetIdentityHdr = "X-Service-Identity"
)

func targetProjection() map[string]string {
	return map[string]string{
		"session_id": "s1", "employee_id": "e1", "tenant_id": "t1",
		"environment_ref": "env1", "audience": TaskBFFAudience,
		"action": TargetLineAction, "access_expires_at": "2026-12-30T00:00:00Z",
		"device_thumbprint": "device-a1",
	}
}

// targetAnyPeer 只用于隔离受众层反例，使证书判权层不先失败关闭。
func targetAnyPeer() func(*http.Request, string) bool {
	return func(*http.Request, string) bool { return true }
}

func targetPeer(allow bool) func(*http.Request, string) bool {
	return func(_ *http.Request, operation string) bool {
		// 判权器按证书固定值判权，操作名不符也不得沿用其他服务结论。
		return allow && operation == TaskBFFVerify
	}
}

// assertTargetFailure 核对登记码、描述与状态等式，且不返回部分业务数据。
func assertTargetFailure(t *testing.T, recorder *httptest.ResponseRecorder, code int) {
	t.Helper()
	var response struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("响应不是三字段信封：%v", err)
	}
	if recorder.Code != specconst.StatusOf(code) || response.Code != code ||
		response.Message != specconst.RegisteredCodes()[code] || string(response.Data) != "null" {
		t.Fatalf("拒绝响应不符：%d %s", recorder.Code, recorder.Body.String())
	}
}

// TestTargetLineStrictDecoding 验证缺 action 旧报文、未知字段与受众自报被拒绝。
func TestTargetLineStrictDecoding(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		{"目标报文", targetVerifyBody, specconst.CodeSuccess},
		{"缺 action 旧报文", targetPilotBody, specconst.CodeMissingParameter},
		{"未知字段", `{"service_token":"s","delegation":"d","audience":"taskBff",` +
			`"action":"BACKGROUND_TASK_SUBMIT","extra":"x"}`, specconst.CodeInvalidStructure},
		{"重复键", `{"service_token":"s","service_token":"s","delegation":"d",` +
			`"audience":"taskBff","action":"BACKGROUND_TASK_SUBMIT"}`, specconst.CodeInvalidStructure},
		{"可选字段 null", `{"service_token":null,"delegation":"d",` +
			`"audience":"taskBff","action":"BACKGROUND_TASK_SUBMIT"}`, specconst.CodeInvalidStructure},
		{"改写 action", strings.Replace(targetVerifyBody, TargetLineAction, "OTHER", 1),
			specconst.CodeInvalidParameter},
		{"受众自报", strings.Replace(targetVerifyBody, TaskBFFAudience, "other", 1),
			specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, code := DecodeTargetVerifyRequest(strings.NewReader(tc.body))
			if code != tc.want {
				t.Fatalf("目标解码返回 %d，期望 %d", code, tc.want)
			}
			if tc.want == specconst.CodeSuccess {
				if in.Action != TargetLineAction || in.Audience != TaskBFFAudience ||
					in.ServiceToken == "" || in.Delegation == "" {
					t.Fatal("目标报文字段被改写")
				}
				return
			}
			// 拒绝时不得补造 action 或 audience，也不得回落试点字段集合。
			if in != (TargetVerifyInput{}) {
				t.Fatalf("拒绝用例补造了字段：%+v", in)
			}
		})
	}
}

// TestTargetOriginReceiptRejectsPilotShape 验证单字段试点回执与多余字段被拒绝。
func TestTargetOriginReceiptRejectsPilotShape(t *testing.T) {
	cases := []struct {
		name string
		data map[string]string
		want int
	}{
		{"目标回执", map[string]string{"task_id": targetTaskID,
			"origin_ref": targetOriginRef}, specconst.CodeSuccess},
		{"单字段试点回执", map[string]string{"task_id": targetTaskID},
			specconst.CodeMissingParameter},
		{"多余字段", map[string]string{"task_id": targetTaskID,
			"origin_ref": targetOriginRef, "extra": "x"}, specconst.CodeInvalidStructure},
		{"点段任务号", map[string]string{"task_id": "..",
			"origin_ref": targetOriginRef}, specconst.CodeInvalidParameter},
		{"空来源引用取值", map[string]string{"task_id": targetTaskID,
			"origin_ref": ""}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(tc.data)
			if code := ValidateTargetOriginReceipt(tc.data); code != tc.want {
				t.Fatalf("来源回执返回 %d，期望 %d", code, tc.want)
			}
			// 校验不补造 origin_ref，也不修改调用方传入的回执。
			if len(tc.data) != before {
				t.Fatal("来源回执字段被补造或删减")
			}
		})
	}
}

// TestTargetRevisionPrecondition 验证版本前置条件用 412001 而非 409001。
func TestTargetRevisionPrecondition(t *testing.T) {
	cases := []struct {
		name              string
		expected, current int64
		want              int
	}{
		{"版本一致", 3, 3, specconst.CodeSuccess},
		{"版本不一致", 2, 3, specconst.CodePreconditionFailed},
		{"非正版本", 0, 3, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := ValidateTargetRevision(tc.expected, tc.current)
			if code != tc.want || code == specconst.CodeStateConflict {
				t.Fatalf("版本判定返回 %d，期望 %d 且不得为 409001", code, tc.want)
			}
		})
	}
}

// TestTargetServiceIdentitySeparation 验证 mTLS、受众与 DPoP 三者职责分离。
func TestTargetServiceIdentitySeparation(t *testing.T) {
	cases := []struct {
		name, operation, reported string
		peer                      func(*http.Request, string) bool
		headers                   map[string]string
		proofBound, managed       bool
		want                      int
	}{
		{"三项分离成立", TaskBFFVerify, TaskBFFAudience, targetPeer(true), nil,
			true, true, specconst.CodeSuccess},
		{"普通 Header 自报服务身份", TaskBFFVerify, TaskBFFAudience, targetPeer(false),
			map[string]string{targetIdentityHdr: "gateway"}, true, true, specconst.CodeForbidden},
		{"降级纯 Bearer", TaskBFFVerify, TaskBFFAudience, targetPeer(false),
			map[string]string{"Authorization": "Bearer token"}, true, true, specconst.CodeForbidden},
		{"判权器未装配", TaskBFFVerify, TaskBFFAudience, nil, nil,
			true, true, specconst.CodeAuthorizationDown},
		{"受众自报扩档", TaskBFFVerify, "other", targetPeer(true), nil,
			true, true, specconst.CodeForbidden},
		{"未登记操作", "unknown", TaskBFFAudience, targetAnyPeer(), nil,
			true, true, specconst.CodeForbidden},
		{"DPoP 不证明受管", TaskBFFVerify, TaskBFFAudience, targetPeer(true), nil,
			true, false, specconst.CodeForbidden},
		{"缺持有证明", TaskBFFVerify, TaskBFFAudience, targetPeer(true), nil,
			false, true, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost,
				Internal+"/task-bff-credential-verifications", nil)
			for key, value := range tc.headers {
				request.Header.Set(key, value)
			}
			peerCode := ValidateTargetPeer(request, tc.peer, tc.operation)
			audienceCode := ValidateTargetAudience(tc.operation, tc.reported)
			deviceCode := ValidateManagedDevice(tc.proofBound, tc.managed)
			// 任一层拒绝即整体拒绝，不能用其他层的成功覆盖。
			codes := []int{peerCode, audienceCode, deviceCode}
			got := specconst.CodeSuccess
			for _, code := range codes {
				if code != specconst.CodeSuccess {
					got = code
					break
				}
			}
			if got != tc.want {
				t.Fatalf("职责分离判定 %v，期望 %d", codes, tc.want)
			}
		})
	}
}

// TestTargetVerifyHandlerCounterexamples 验证五类反例不回落旧适配器或补造字段。
func TestTargetVerifyHandlerCounterexamples(t *testing.T) {
	cases := []struct {
		name, body string
		headers    map[string]string
		peer       func(*http.Request, string) bool
		projection map[string]string
		verifyErr  error
		want       int
		wantCalls  int
	}{
		{"缺 action 旧报文", targetPilotBody, nil, targetPeer(true),
			targetProjection(), nil, specconst.CodeMissingParameter, 0},
		{"普通 Header 自报", targetVerifyBody,
			map[string]string{targetIdentityHdr: "gateway"}, targetPeer(true),
			targetProjection(), nil, specconst.CodeForbidden, 0},
		{"降级纯 Bearer", targetVerifyBody,
			map[string]string{"Authorization": "Bearer token"}, targetPeer(false),
			targetProjection(), nil, specconst.CodeForbidden, 0},
		{"受众自报", strings.Replace(targetVerifyBody, TaskBFFAudience, "other", 1), nil,
			targetPeer(true), targetProjection(), nil, specconst.CodeForbidden, 0},
		{"试点单字段投影", targetVerifyBody, nil, targetPeer(true),
			map[string]string{"task_id": targetTaskID}, nil,
			specconst.CodeUpstreamInvalidResponse, 1},
		{"目标权威不可用", targetVerifyBody, nil, targetPeer(true),
			targetProjection(), specconst.Fail(specconst.CodeAuthorizationDown, "",
				errTargetAuthorityDown), specconst.CodeAuthorizationDown, 1},
		{"目标投影", targetVerifyBody, nil, targetPeer(true),
			targetProjection(), nil, specconst.CodeSuccess, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			handler := NewTargetVerifyHandler(tc.peer,
				func(context.Context, TargetVerifyInput) (map[string]string, error) {
					calls++
					return tc.projection, tc.verifyErr
				})
			request := httptest.NewRequest(http.MethodPost,
				Internal+"/task-bff-credential-verifications", strings.NewReader(tc.body))
			for key, value := range tc.headers {
				request.Header.Set(key, value)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if calls != tc.wantCalls {
				t.Fatalf("目标权威调用 %d 次，期望 %d 次", calls, tc.wantCalls)
			}
			if tc.want != specconst.CodeSuccess {
				assertTargetFailure(t, recorder, tc.want)
				return
			}
			var response struct {
				Code    int             `json:"code"`
				Message string          `json:"message"`
				Data    json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			var data map[string]string
			if err := json.Unmarshal(response.Data, &data); err != nil {
				t.Fatal(err)
			}
			// 成功响应不得补造字段或回落试点投影字段集合。
			success := recorder.Code == http.StatusOK && response.Code == specconst.CodeSuccess &&
				response.Message == specconst.MessageSuccess && len(data) == len(targetProjectionFields)
			if !success {
				t.Fatalf("目标投影不符：%s", recorder.Body.String())
			}
		})
	}
}
