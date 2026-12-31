package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDCA-08 传输层取码映射的表驱动反例：裸错误收敛、跨层沿用原码、原因链不外泄。

var errTransportCause = errors.New("上游诊断原文 sentinel")

// TestWriteCodedFailure 验证传输层只取码映射，不猜码、不改写状态或泄漏原因链。
func TestWriteCodedFailure(t *testing.T) {
	cases := []struct {
		name  string
		build func() error
		want  int
	}{
		{"裸错误收敛", func() error {
			return errTransportCause
		}, specconst.CodeManagedConfigError},
		{"fmt 包装裸错误收敛", func() error {
			wrapped := fmt.Errorf("包装：%w", errTransportCause)
			return wrapped
		}, specconst.CodeManagedConfigError},
		{"带码错误沿用原码", func() error {
			return specconst.Fail(specconst.CodeRequiredDatabaseDown, "", errTransportCause)
		}, specconst.CodeRequiredDatabaseDown},
		{"跨层包装沿用原码", func() error {
			inner := specconst.Fail(specconst.CodeStateConflict, "", errTransportCause)
			outer := specconst.Wrap(specconst.CodeForbidden, inner)
			return specconst.Wrap(specconst.CodeInternalError, outer)
		}, specconst.CodeStateConflict},
		{"未知编号收敛", func() error {
			return specconst.Fail(999999, "外部文案", errTransportCause)
		}, specconst.CodeManagedConfigError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			writeCodedFailure(recorder, tc.build())
			var response struct {
				Code    int             `json:"code"`
				Message string          `json:"message"`
				Data    json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatalf("响应不是三字段信封：%v", err)
			}
			// 状态等式与描述均由登记表给出，data 固定为空。
			valid := recorder.Code == specconst.StatusOf(tc.want) && response.Code == tc.want &&
				response.Message == specconst.RegisteredCodes()[tc.want] &&
				string(response.Data) == "null"
			if !valid {
				t.Fatalf("取码映射不符：%d %s", recorder.Code, recorder.Body.String())
			}
			// 原因链原文与自造文案都不能进入响应正文。
			body := recorder.Body.String()
			if strings.Contains(body, errTransportCause.Error()) || strings.Contains(body, "外部文案") ||
				strings.Contains(body, "包装") {
				t.Fatalf("原因链或自造文案进入响应正文：%s", body)
			}
		})
	}
}
