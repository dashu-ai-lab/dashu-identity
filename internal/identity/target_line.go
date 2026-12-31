package identity

import (
	"context"
	"io"
	"net/http"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCA-06／IDCA-07 把目标线规与试点线规分离，并把 mTLS 服务身份、
// 受众与 DPoP 证明三者分开判定；依据为 API 分册目标档与 P0-BG 评审稿。
// 目标分支不宽松解码、不补造字段、不回落旧适配器，也不为旧草案保留别名双轨。
// 受众由服务端按登记边界解析，不由正文自报扩大范围或由反代普通 Header 代替。
// 本文件只提供判定与装配点，不注册候选路由、不把静态校验写成联签或放行证据。
// 五类反例的固定口径：缺 action 旧报文、单字段来源回执、版本前置条件误用、
// 受众自报与降级纯 Bearer，均在进入业务权威之前由登记码拒绝。
// 目标操作不使用 Idempotency-Key，也不接受查询参数或二次解码后的路径。
// 证书固定值判权器由启动期装配注入，各服务证书固定值互不重合。
// 服务端解析受众与正文等值校验分开陈述：等值不是对自报值的采信。
// DPoP 持有证明与权威目录的受管结论是两类输入，不得互相顶替。
// 目标身份投影只说明当前身份，不代表业务许可或来源登记已完成。
// 失败一律失败关闭，不返回部分投影、成功空列表或上游诊断正文。

const (
	// 目标动作固定为正式分册常量，缺 action 的试点报文不能进入目标分支。
	TargetLineAction = "BACKGROUND_TASK_SUBMIT"
	// 普通 Header 自报服务身份一律不采信，只作拒绝判定的输入。
	targetServiceIdentityHeader = "X-Service-Identity"
)

// 目标只读验真投影的固定字段，additionalProperties 为 false，不允许补造或删减。
// device_thumbprint 是绑定密钥标识，不是设备受管状态的证据。
// 字段集合来自正式评审稿，不按试点投影裁剪或补字段。
var targetProjectionFields = [...]string{
	"session_id", "employee_id", "tenant_id", "environment_ref",
	"audience", "action", "access_expires_at", "device_thumbprint",
}

// TargetVerifyInput 是目标只读验真的四字段请求，秘密字段不进日志或诊断。
type TargetVerifyInput struct {
	ServiceToken string
	Delegation   string
	Audience     string
	Action       string
}

// TargetAudienceFor 由操作解析已登记受众，未登记操作没有受众边界。
// 解析只依赖操作名，不读取租户、环境或调用方自报的受众字符串。
func TargetAudienceFor(operation string) string {
	// 三项 TaskBFF 目标操作共用分册登记的 taskBff 受众，不按正文扩档。
	switch operation {
	case TaskBFFIssue, TaskBFFVerify, TaskLoginOriginOperation:
		return TaskBFFAudience
	}
	return ""
}

// ValidateTargetPeer 只接受证书固定值判权器，拒绝自报服务身份与纯 Bearer 降级。
// mTLS 证书链验证发生在传输层，本判定只读其固定值判权结果。
func ValidateTargetPeer(r *http.Request, peer func(*http.Request, string) bool, operation string) int {
	// 反代普通 Header 不是证书链，出现即拒绝，不据此授予写或登记动作。
	if r.Header.Get(targetServiceIdentityHeader) != "" {
		return specconst.CodeForbidden
	}
	// 固定证书 pin 判权器复用既有 PinnedServicePeer 语义，不新造身份来源。
	if peer == nil || !peer(r, operation) {
		// 只有 Bearer 而无证书链属于降级，按权限不足拒绝而不是回落试点适配器。
		if r.Header.Get("Authorization") != "" {
			return specconst.CodeForbidden
		}
		// 判权器未装配按权威不可用失败关闭，不给未知对端正向结论。
		return specconst.CodeAuthorizationDown
	}
	return specconst.CodeSuccess
}

// ValidateTargetAudience 只接受服务端解析出的登记受众，拒绝自报扩大受众。
// 等值判定只防止正文漂移，不作为把自报值写入授权结论的依据。
func ValidateTargetAudience(operation, reported string) int {
	// 未登记操作没有受众边界，任何自报受众都不能凭空建立授权范围。
	want := TargetAudienceFor(operation)
	if want == "" || reported != want {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// ValidateManagedDevice 区分 DPoP 持有证明与权威目录的受管结论。
func ValidateManagedDevice(proofBound, managedByDirectory bool) int {
	// DPoP 只证明请求持有绑定密钥，不能单独推导设备已入管。
	// 权威目录未确认受管时，即便证明有效也不给受管判定。
	if !proofBound || !managedByDirectory {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// DecodeTargetVerifyRequest 严格解码目标报文，缺 action 或未知字段都拒绝。
// 字段集合与评审稿 VerifyRequest 一致，秘密字段只在层间传递。
// 拒绝时返回零值输入，避免上层拿到被部分补造的报文。
func DecodeTargetVerifyRequest(body io.Reader) (TargetVerifyInput, int) {
	var in TargetVerifyInput
	// 复用严格解码：未知字段、重复键、null 与缺字段分别取登记码。
	code := decodeRequiredStrings(body, map[string]*string{
		"service_token": &in.ServiceToken, "delegation": &in.Delegation,
		"audience": &in.Audience, "action": &in.Action})
	if code != specconst.CodeSuccess {
		return TargetVerifyInput{}, code
	}
	// 旧报文缺 action 已在解码阶段拒绝，此处只校验常量不被改写。
	if in.Action != TargetLineAction {
		return TargetVerifyInput{}, specconst.CodeInvalidParameter
	}
	// 受众等值校验由服务端登记边界给出，不采信其他受众档。
	if in.Audience != TaskBFFAudience {
		return TargetVerifyInput{}, specconst.CodeForbidden
	}
	return in, specconst.CodeSuccess
}

// ValidateTargetOriginReceipt 拒绝单字段试点回执，目标回执恰含两个登记字段。
func ValidateTargetOriginReceipt(data map[string]string) int {
	// 结构校验先于缺字段判定，多余字段不能伪装成缺字段回执。
	// 不补造 origin_ref，也不把单字段回执宽松解码成目标格式。
	for key, value := range data {
		// additionalProperties 为 false，多余字段一律判为结构不合法。
		if key != "task_id" && key != "origin_ref" {
			return specconst.CodeInvalidStructure
		}
		// 标识符沿用正式 id 字符类，点段按路径层口径另行拒绝。
		if !identifier.MatchString(value) || value == "." || value == ".." {
			return specconst.CodeInvalidParameter
		}
	}
	// 两个登记字段必须同时存在，顺序或数量都不能由服务端补齐。
	if len(data) != 2 || data["task_id"] == "" || data["origin_ref"] == "" {
		return specconst.CodeMissingParameter
	}
	return specconst.CodeSuccess
}

// ValidateTargetRevision 把版本前置条件不匹配判为 412001，不写成 409001。
// If-Match 类前置条件与业务状态冲突是两类判定，不静默覆盖新版本。
func ValidateTargetRevision(expected, current int64) int {
	// 非正版本号属于参数不合法，不与业务状态冲突混用。
	if expected < 1 || current < 1 {
		return specconst.CodeInvalidParameter
	}
	if expected != current {
		return specconst.CodePreconditionFailed
	}
	return specconst.CodeSuccess
}

// ValidateTargetVerifyProjection 核对目标身份投影的固定字段，不回落试点投影。
// 投影字段不合规属于上游响应不符合契约，不改写为成功空回执。
func ValidateTargetVerifyProjection(data map[string]string) int {
	// 字段集合与分册一致，缺失或增补都视为上游响应不符合契约。
	if len(data) != len(targetProjectionFields) {
		return specconst.CodeUpstreamInvalidResponse
	}
	for _, field := range targetProjectionFields {
		if data[field] == "" {
			return specconst.CodeUpstreamInvalidResponse
		}
	}
	// 受众与动作必须由服务端登记值填充，不接受正文改写。
	if data["audience"] != TaskBFFAudience || data["action"] != TargetLineAction {
		return specconst.CodeUpstreamInvalidResponse
	}
	return specconst.CodeSuccess
}

// NewTargetVerifyHandler 装配目标只读验真：先验权、严格解码、受众与投影逐层判定。
// verify 是目标权威窄端口；不注入试点适配器，也不把成功推定为来源登记已完成。
// 装配点按「判权、解码、受众、权威、投影」顺序执行，任一层拒绝即终止。
// 请求号与 no-store 由外层入口统一处理，本装配点不重复生成诊断头。
func NewTargetVerifyHandler(peer func(*http.Request, string) bool,
	verify func(context.Context, TargetVerifyInput) (map[string]string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 证书固定值判权先于任何报文读取与业务调用。
		if code := ValidateTargetPeer(r, peer, TaskBFFVerify); code != specconst.CodeSuccess {
			writeIdempotencyFailure(w, code)
			return
		}
		// 载荷上限由外层入口施加，此处只做严格解码。
		in, code := DecodeTargetVerifyRequest(r.Body)
		if code != specconst.CodeSuccess {
			writeIdempotencyFailure(w, code)
			return
		}
		if code = ValidateTargetAudience(TaskBFFVerify, in.Audience); code != specconst.CodeSuccess {
			writeIdempotencyFailure(w, code)
			return
		}
		if verify == nil {
			// 权威未装配按失败关闭，不伪造身份投影。
			writeIdempotencyFailure(w, specconst.CodeAuthorizationDown)
			return
		}
		projection, err := verify(r.Context(), in)
		if err != nil {
			// 上游原因只留在层间，传输层按带码错误取码并映射响应。
			writeCodedFailure(w, err)
			return
		}
		if code = ValidateTargetVerifyProjection(projection); code != specconst.CodeSuccess {
			writeIdempotencyFailure(w, code)
			return
		}
		writeJSON(w, http.StatusOK, specconst.CodeSuccess, specconst.MessageSuccess, projection)
	})
}
