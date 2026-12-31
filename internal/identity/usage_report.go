package identity

import (
	"maps"
	"net/http"
	"strings"
)

// UsageReportAudience 与执行计量受众隔离，报表凭据不参与预占、释放或结算。
// Identity 只证明员工会话，项目、组织和计量对象权限继续由 Governance 决策。
const UsageReportAudience = "governance-metering-report"
const UsageReportIssue = "issueUsageReportCredentials"
const UsageReportVerify = "verifyUsageReportCredentials"

// WithUsageReportCredentials 仅在显式注入当前会话库、短期签发密钥及两个专用服务证书后启用。
// 签发只允许控制面，在线校验只允许 Governance。其他内部操作继续使用原有授权规则。
// 源 Options 的处理器映射不被修改，以免把试点路由泄漏到共享默认配置。
func WithUsageReportCredentials(opts Options, store TaskSessionAuthority, key []byte,
	controlPin, governancePin string) (Options, error) {
	if strings.EqualFold(controlPin, governancePin) || opts.Operations[UsageReportIssue] != nil ||
		opts.Operations[UsageReportVerify] != nil {
		return Options{}, ErrInvalidLogin
	}
	issue, err := PinnedServicePeer(controlPin, UsageReportIssue)
	if err != nil {
		return Options{}, err
	}
	verify, err := PinnedServicePeer(governancePin, UsageReportVerify)
	if err != nil {
		return Options{}, err
	}
	exchange, err := newSessionCredentialExchange(store, key, UsageReportAudience)
	if err != nil {
		return Options{}, err
	}
	ops := maps.Clone(opts.Operations)
	if ops == nil {
		ops = make(map[string]http.Handler)
	}
	ops[UsageReportIssue], ops[UsageReportVerify] = exchange.Handler(true), exchange.Handler(false)
	old := opts.Internal
	opts.Operations = ops
	opts.Internal = func(r *http.Request, op string) bool {
		switch op {
		case UsageReportIssue:
			return issue(r, op)
		case UsageReportVerify:
			return verify(r, op)
		default:
			return old != nil && old(r, op)
		}
	}
	return opts, nil
}
