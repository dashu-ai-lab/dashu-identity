package pgstore

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-04 补齐账号／租户／设备／来源四维共享限流窄端口。
// 候选参数沿用既有每分钟漏斗口径，正式容量仍须压测后由责任域确认。
// 四维桶键都由独立服务端 HMAC 密钥派生，不保存可离线猜测的裸摘要。
// 四维消耗在独立事务提交，认证事务回滚不会撤销已消耗的限流额度。
// 租户桶先于账号桶，伪造账号不能绕过租户上限或无限增长计数器。
// 设备桶取核验后的持有证明指纹，来源桶只取可信装配侧解析的来源。
// 失败锁定仍由既有账号行锁与同成本虚拟校验事务承担，不在此改写。
// 限流结论一律返回带码错误；裸存储故障收敛为身份依赖不可用。
// 漏斗顺序固定为租户、账号、设备、来源，不随请求参数改写。
// 已消耗额度与认证事务分离，避免失败认证无限重试。
// 候选上限不是正式冻结值，容量与可信网关口径须压测确认。
// 桶键派生使用独立服务端密钥，不保存可离线猜测的裸摘要。
// 设备指纹必须是已核验的持有证明结论，不接受自报设备 ID。
// 来源值只作桶键输入，不参与身份、租户或授权判定。
// 超限后仍提交事务，保证共享漏斗计数不被回滚消去。
// 提交结果未知一律失败关闭，不推测限流额度是否生效。

// 设备与来源漏斗的候选上限及作用域值长度集中登记。
const (
	passwordDeviceRate = 8
	passwordSourceRate = 60
	passwordRateMaxID  = 128
)

// 编译期断言候选密码后端实现正式入口声明的四维限流窄端口。
var _ identity.PasswordRateLimiter = (*PasswordSessions)(nil)

// AdmitPasswordAttempt 顺序消耗四维共享漏斗并返回已登记的限流结论。
// 任何一维超限都不继续消耗后续维度，已消耗额度仍随事务提交。
func (s *PasswordSessions) AdmitPasswordAttempt(
	ctx context.Context, scope identity.PasswordRateScope) error {
	// 租户必须与受管作用域一致，其余三维须是可比较的稳定标识。
	if s == nil || s.core.scope.DB == nil || scope.Tenant != s.core.scope.Tenant ||
		!passwordRateID(scope.Account) || !passwordRateID(scope.Device) ||
		!passwordRateID(scope.Source) {
		return specconst.Fail(specconst.CodeInvalidParameter, "",
			errors.New("password rate scope mismatch"))
	}
	// 限流额度与认证事务分离提交，保证失败认证不能回滚计数。
	tx, err := s.core.scope.DB.BeginTx(ctx, nil)
	if err != nil {
		return specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 任一异常都由 defer 回滚，不留下部分消耗结论。
	defer tx.Rollback()
	buckets := [...]struct {
		domain string
		values []string
		limit  int
	}{
		{"password-tenant-rate/v1", nil, passwordTenantRate},
		{"password-account-rate/v1", []string{scope.Account}, passwordAccountRate},
		{"password-device-rate/v1", []string{scope.Device}, passwordDeviceRate},
		{"password-source-rate/v1", []string{scope.Source}, passwordSourceRate},
	}
	var limited error
	for _, bucket := range buckets {
		// 每维单独取服务端密钥保护的桶键，互不混用。
		err = s.consumeRate(ctx, tx, s.fingerprint(bucket.domain, bucket.values...), bucket.limit)
		if err == nil {
			continue
		}
		// 明确的超限结论保留到提交之后再返回。
		if errors.Is(err, identity.ErrPasswordRateLimited) {
			limited = err
			break
		}
		return specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 提交失败按依赖不可用失败关闭，不推测额度是否生效。
	if commitErr := tx.Commit(); commitErr != nil {
		return specconst.Wrap(specconst.CodeAuthorizationDown, commitErr)
	}
	if limited != nil {
		return specconst.Wrap(specconst.CodeRateLimit, limited)
	}
	return nil
}

// passwordRateID 只校验作用域值的长度与字符集，不解释账号语义。
// 控制字符、首尾空白与不完整字节都不得进入规范化桶键。
func passwordRateID(value string) bool {
	// 长度与 UTF-8 先行，避免对超长或不完整字节做字符遍历。
	if len(value) == 0 || len(value) > passwordRateMaxID || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {
		return false
	}
	// 控制字符会破坏桶键的确定性，按不合规作用域值拒绝。
	return !strings.ContainsFunc(value, unicode.IsControl)
}
