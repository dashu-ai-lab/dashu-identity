package main

import (
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件是生产组合根的窄端口装配点，只接受部署层显式提供的真实适配器。
// 领域契约声明接口，适配层实现接口，组合根只做注入，不反向依赖适配层。
// 数据库驱动、连接池与事务句柄都不经过这里，避免把 DB 带进领域规则。

// NarrowPorts 是生产装配允许注入的窄端口集合，字段均为领域契约类型。
// 策略存储与授权回调必须来自已核验权威，管理证书固定值由启动期判权器提供。
// 网关后端只做在线会话、设备绑定、委托与受众核验，不转发平台会话令牌。
type NarrowPorts struct {
	PolicyStore     identity.AuthPolicyBackend
	PolicyAuthorize identity.AuthPolicyAuthorizer
	ManagementPins  []string
	GatewayBackend  identity.NativeGatewayBackend
	PublicOrigin    string
}

// portsSupplied 判断部署层是否请求接入窄端口；空集合表示不注入任何适配器。
// 生产装配此时返回空选项集合，由未装配操作给出正式依赖错误而非伪造成功。
func portsSupplied(ports NarrowPorts) bool {
	// 任一字段非零都视为一次装配请求，随后按完整依赖判定失败关闭。
	return ports.PolicyStore != nil || ports.PolicyAuthorize != nil ||
		len(ports.ManagementPins) != 0 || ports.GatewayBackend != nil || ports.PublicOrigin != ""
}

// installNarrowPorts 把两类窄端口装配点接入同一个选项集合，缺一即失败关闭。
// 这里只调用既有的 configureAuthPolicy 与 configureNativeGatewayExchange。
// 测试 stub、内存 fixture 与试点适配器都不属于可注入类型，装配结果不回落。
func installNarrowPorts(opts *identity.Options, ports NarrowPorts) error {
	// 完整依赖是装配前提，任何部分注入都按托管配置错误收敛。
	if opts == nil || ports.PolicyStore == nil || ports.PolicyAuthorize == nil ||
		len(ports.ManagementPins) == 0 || ports.GatewayBackend == nil || ports.PublicOrigin == "" {
		return specconst.Wrap(specconst.CodeManagedConfigError,
			errors.New("窄端口装配依赖不完整"))
	}
	// 策略管理装配通过窄端口注入，不把 *sql.DB 或 pgx 连接池传入领域。
	if err := configureAuthPolicy(opts, PolicyManagementDependencies{
		Store: ports.PolicyStore, Authorize: ports.PolicyAuthorize,
		ManagementPins: ports.ManagementPins,
	}); err != nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, err)
	}
	// 原生网关兑换同样只经领域后端接口，不注入本地演示后端。
	if err := configureNativeGatewayExchange(opts, ports.GatewayBackend, ports.PublicOrigin); err != nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, err)
	}
	return nil
}
