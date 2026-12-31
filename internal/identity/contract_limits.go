package identity

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// 本文件按 IDCA-04 集中登记载荷分档与请求预算，避免阈值散落在各处理器。
// 分档只约束入口读取与在途时长，不改变业务判定、不因超长报文降级截断。
// 阈值未压测前不作生产承诺，仍按 04 §3.1 四级证据口径登记为开发线约束。
// 外层按路径取档，处理器内部更窄的限制仍独立保留，两层不互相替代。
// 预算上下文只覆盖本次入口，不跨请求、回调或异步任务续用。
// 未登记路径按内部档失败关闭，不给未知入口更宽的预算或载荷口径。
// 网关审核的短预算只作时点判定，不缓存正向许可或改写授权结论。

// 载荷上限与预算具名声明：64 KiB 通用 JSON、8192 字节目标分支、4 KiB INPUT_READ。
const (
	// 通用 JSON 上限是外层兜底，较窄分支在此之内再收紧。
	MaxJSONBody = 64 << 10
	// TaskBFF 签发／只读验真与来源登记共用 8192 字节分档，不合并为通用档。
	MaxTaskBFFBody = 8192
	// INPUT_READ 核验单独使用 4 KiB 分档，不与 TaskBFF 档混用。
	MaxInputReadBody = 4 << 10
	// 公开入口、内部入口与网关审核分别使用独立预算常量。
	PublicBudget       = 10 * time.Second
	InternalBudget     = 3 * time.Second
	GatewayAuditBudget = 300 * time.Millisecond
)

// 分档路径的稳定标识集中声明，避免路径字符串在各处理器重复硬编码。
const (
	pathTaskBFFCredentials = "/internal/v1/identity/task-bff-credentials"
	pathTaskBFFVerify      = "/internal/v1/identity/task-bff-credential-verifications"
	pathTaskLoginOrigins   = "/internal/v1/identity/task-login-origins"
	pathWorkflowInput      = "/internal/v1/identity/workflow-input-verifications"
	pathGatewayVerify      = "/internal/v1/identity/gateway-token-verifications"
)

// BodyLimitFor 按路径给出载荷上限；未登记类别按通用分档处理。
// 返回的是读取上限而非业务上限，超限时由 MaxBytesReader 产生读取错误。
func BodyLimitFor(path string) int64 {
	// 目标后台分支共用 8192 字节档，避免同族接口出现两种上限。
	// 路径按规范形式精确比较，不做大小写归一、尾斜杠修补或二次解码。
	// 同族签发、验真与来源登记共用一档，不因方法不同而放宽。
	switch path {
	case pathTaskBFFCredentials, pathTaskBFFVerify, pathTaskLoginOrigins:
		return MaxTaskBFFBody
	}
	// INPUT_READ 目标受众切换单独收紧到 4 KiB。
	if path == pathWorkflowInput {
		return MaxInputReadBody
	}
	return MaxJSONBody
}

// BudgetFor 按路径类别给出请求预算：公开 10 秒、内部 3 秒、网关审核 300ms。
// 网关审核只作单次时点判定，不因预算较短而缓存正向许可。
func BudgetFor(path string) time.Duration {
	// 网关审核是唯一 300 ms 分档，优先于内部通用档。
	// 具名常量不合并为通用超时，也不从报文或请求头读取覆盖值。
	// 未知路径与非公开前缀按内部档处理，避免未知入口取得公开档时长。
	if path == pathGatewayVerify {
		return GatewayAuditBudget
	}
	// 内部 mTLS 入口统一 3 秒，未知路径也按内部档失败关闭。
	if strings.HasPrefix(path, Internal+"/") || !strings.HasPrefix(path, Public+"/") {
		return InternalBudget
	}
	return PublicBudget
}

// withBudget 在入口建立本次请求预算，超时后上下文自动取消。
// 调用方必须执行返回的 cancel，避免预算上下文与监听协程一并滞留。
func withBudget(r *http.Request) (*http.Request, context.CancelFunc) {
	// 预算只约束本次入口，不跨请求、不跨回调或异步任务续用。
	ctx, cancel := context.WithTimeout(r.Context(), BudgetFor(r.URL.Path))
	return r.WithContext(ctx), cancel
}
