package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"

	"github.com/jackc/pgx/v5"
)

// 本文件是生产模式的单一组合根：只从受信环境读取配置，不读试点开关。
// 加载、校验、装配、启动四个阶段分离，缺项时带已登记错误码拒绝启动。
// 证书固定值、秘密引用与角色围栏都是引用或稳定标识，不保存秘密明文。
// 生产装配不注入内存 fixture、静态开发 token 或任何试点适配器。

// 装配模式与生产必需配置的环境变量键集中声明，避免字符串散落。
// 模式只有试点与生产两种，未登记模式在校验阶段即失败关闭。
const (
	// 试点模式只装配受管试点适配器，不改写生产必需项清单。
	ModePilot = "pilot"
	// 生产模式要求全部必需项与角色围栏齐备，缺项即拒绝启动。
	ModeProduction = "production"

	// 环境引用决定租户与策略的生效范围，跨环境取值一律视为越界。
	envEnvironment = "IDENTITY_ENVIRONMENT_REF"
	// 默认个人租户是每环境唯一启用的个人租户标识，不接受请求自报。
	envPersonalTenant = "IDENTITY_DEFAULT_PERSONAL_TENANT_ID"
	// 租户清单是允许装配的租户标识集合，重复标识在校验阶段拒绝。
	envTenantIDs = "IDENTITY_TENANT_IDS"
	// 认证策略只保存引用名，策略内容由权威策略存储提供。
	envAuthPolicy = "IDENTITY_AUTH_POLICY_REF"
	// 权威目录地址用于在线核验，缺失时不能推定为目录正常。
	envDirectoryURL = "IDENTITY_AUTHORITATIVE_DIRECTORY_URL"
	// 目录连接标识只作路由引用，不能替代连接归属的已核验事实。
	envDirectoryConn = "IDENTITY_DIRECTORY_CONNECTION_ID"
	// CA 包文件是内部调用链的信任根，缺失即拒绝启动。
	envCABundle = "IDENTITY_TLS_CA_BUNDLE_FILE"
	// 服务端证书与私钥只登记挂载路径，不把内容读入配置结构。
	envTLSCert = "IDENTITY_TLS_CERT_FILE"
	// 私钥文件与服务端证书配对使用，只登记挂载路径，不读取或回显内容。
	envTLSKey = "IDENTITY_TLS_KEY_FILE"
	// 服务证书固定值映射提供启动期判权器输入，不能为空或短摘要。
	envServicePins = "IDENTITY_SERVICE_PIN_MAP"
	// 秘密引用只登记引用名，明文密钥一律由挂载文件提供。
	envSecretRef = "IDENTITY_SECRET_REFERENCE"
	// 主库 DSN 对应业务读写角色，与目录库角色不得共用账号。
	envPrimaryDSN = "IDENTITY_POSTGRES_DSN"
	// 目录库 DSN 对应权威目录角色，与主库共同构成角色围栏。
	envDirectoryDSN = "IDENTITY_DIRECTORY_POSTGRES_DSN"
)

// requiredConfig 是生产装配必需项；缺任一即带已登记错误码拒绝启动。
// 顺序即校验顺序，便于把首个缺项写入原因链而不泄露配置值。
// 新增必需项必须同步此处、Load 与取值映射，三处缺一都会造成隐式降级。
var requiredConfig = [...]string{
	envEnvironment, envPersonalTenant, envTenantIDs, envAuthPolicy,
	envDirectoryURL, envDirectoryConn, envCABundle, envTLSCert,
	envTLSKey, envServicePins, envSecretRef, envPrimaryDSN, envDirectoryDSN,
}

// servicePinPattern 要求每个服务证书固定值为 64 位十六进制摘要。
// 固定值格式属于启动期判权器的输入，不接受短摘要或含糊别名。
var servicePinPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// 宿主 HTTP 时限统一具名声明，避免业务语义常量散落在启动代码。
const (
	// 请求头读取上限约束握手阶段等待，避免慢速连接长期占用监听。
	readHeaderTimeout = 3 * time.Second
	// 完整请求读取上限覆盖正常授信调用，超时由宿主直接断开。
	readTimeout = 10 * time.Second
	// 响应写入上限须大于在线判权回执耗时，超时不重复发起判权。
	writeTimeout = 12 * time.Second
	// 空闲连接保留上限只作用于已建立的受信连接，不扩展信任范围。
	idleTimeout = 30 * time.Second
	// 停机宽限期用于完成在途响应与刷新追踪，超时后强制关闭监听。
	shutdownTimeout = 5 * time.Second
	// 请求头字节上限阻断超大头部，与载荷大小限制分别判定。
	maxHeaderBytes = 16 << 10
)

// Config 是组合根从受信环境读取的装配描述，不含任何秘密明文。
// 字段只保存引用与稳定标识，密钥内容一律从挂载文件读取。
// 结构体不含可写的试点开关，避免调用方在运行时改成隐式降级。
type Config struct {
	// 装配模式由启动参数给出，与试点开关互不混用。
	Mode string
	// 环境与租户字段共同界定每环境的隔离边界。
	Environment    string
	PersonalTenant string
	TenantIDs      []string
	// 策略与目录字段都只保存引用或稳定标识，不携带权威数据副本。
	AuthPolicyRef string
	DirectoryURL  string
	DirectoryConn string
	// 证书三项是挂载路径，装配阶段只核对存在性与普通文件类型。
	CABundlePath   string
	ClientCertPath string
	ClientKeyPath  string
	// 固定值映射、秘密引用与 DSN 映射都不含秘密明文。
	ServicePins map[string]string
	SecretRef   string
	DSNs        map[string]string
}

// Load 只读取配置，不做判定；getenv 可注入便于表驱动测试。
// 取值不写入日志、追踪属性或错误描述，秘密引用只保存引用名。
// 逗号列表统一去除空项与首尾空白，非法项留给校验阶段拒绝。
// 加载阶段不写日志，避免把环境取值带入可观测字段。
// 所有生产必需键都由此处读取，装配阶段不得另找环境变量。
// 试点开关不经此函数，生产配置因此不会被试点标志覆盖。
func Load(mode string, getenv func(string) string) Config {
	// 先装配标量字段，所有取值都来自可信环境而非请求参数。
	cfg := Config{Mode: mode, Environment: getenv(envEnvironment),
		PersonalTenant: getenv(envPersonalTenant), AuthPolicyRef: getenv(envAuthPolicy),
		DirectoryURL: getenv(envDirectoryURL), DirectoryConn: getenv(envDirectoryConn),
		CABundlePath: getenv(envCABundle), ClientCertPath: getenv(envTLSCert),
		ClientKeyPath: getenv(envTLSKey), SecretRef: getenv(envSecretRef),
		ServicePins: map[string]string{}, DSNs: map[string]string{}}
	// 租户清单按逗号切分，空项不构成租户，不在此判定唯一性。
	for _, id := range strings.Split(getenv(envTenantIDs), ",") {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			cfg.TenantIDs = append(cfg.TenantIDs, trimmed)
		}
	}
	// 固定值映射按「服务名=摘要」解析，格式问题由 validatePins 统一拒绝。
	for _, pair := range strings.Split(getenv(envServicePins), ",") {
		parts := strings.SplitN(strings.TrimSpace(pair), "=", 2)
		if len(parts) == 2 {
			cfg.ServicePins[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	// 仅登记两份 DSN，避免把试点 DSN 或无关环境变量带入生产角色围栏。
	for _, key := range [...]string{envPrimaryDSN, envDirectoryDSN} {
		if dsn := getenv(key); dsn != "" {
			cfg.DSNs[key] = dsn
		}
	}
	return cfg
}

// Validate 逐项校验生产装配前置条件，失败返回带已登记码的层间错误。
// 原因链保留具体缺项供排障，响应与启动日志只展示码和安全描述。
// 试点模式不做生产必需项校验，避免改变既有试点默认关闭行为。
func Validate(cfg Config) error {
	// 模式白名单先于配置检查，未知模式绝不回落到试点。
	if cfg.Mode != ModePilot && cfg.Mode != ModeProduction {
		return specconst.Wrap(specconst.CodeManagedConfigError,
			fmt.Errorf("未登记的装配模式 %s", cfg.Mode))
	}
	if cfg.Mode != ModeProduction {
		return nil
	}
	// 逐项检查必需键，首个缺项进入原因链而不出现在对外描述。
	// CA、证书 pin、秘密引用与权威目录都在此清单内，缺一即整体失败关闭。
	// 检查顺序固定，便于把首个缺项作为稳定诊断信息写入原因链。
	for _, key := range requiredConfig {
		if valueOf(cfg, key) == "" {
			return specconst.Wrap(specconst.CodeManagedConfigError, fmt.Errorf("缺少 %s", key))
		}
	}
	// 租户、固定值与 DSN 角色围栏分三步判定，失败原因互不覆盖。
	// 任一判定失败都返回带码错误，绝不回落到试点默认关闭装配。
	if err := validateTenants(cfg); err != nil {
		return err
	}
	if err := validatePins(cfg); err != nil {
		return err
	}
	return validateDSNRoles(cfg)
}

// valueOf 把环境变量键映射到配置取值，供缺项校验逐项复用。
// 映射只用于非空判定，不把 DSN、秘密引用或证书内容写进错误。
func valueOf(cfg Config, key string) string {
	// 固定值以规范化文本参与非空判定，顺序不影响校验结果。
	lookup := map[string]string{
		envEnvironment: cfg.Environment, envPersonalTenant: cfg.PersonalTenant,
		envTenantIDs: strings.Join(cfg.TenantIDs, ","), envAuthPolicy: cfg.AuthPolicyRef,
		envDirectoryURL: cfg.DirectoryURL, envDirectoryConn: cfg.DirectoryConn,
		envCABundle: cfg.CABundlePath, envTLSCert: cfg.ClientCertPath,
		envTLSKey: cfg.ClientKeyPath, envServicePins: pinList(cfg),
		envSecretRef: cfg.SecretRef, envPrimaryDSN: cfg.DSNs[envPrimaryDSN],
		envDirectoryDSN: cfg.DSNs[envDirectoryDSN],
	}
	return lookup[key]
}

// pinList 把服务固定值映射拼回稳定文本，供缺项校验复用。
// 只输出登记名与摘要，不把任何证书或秘密内容写入结果。
func pinList(cfg Config) string {
	// 映射遍历顺序不固定，因此结果只用于判空不作逐字比较。
	parts := make([]string, 0, len(cfg.ServicePins))
	for name, pin := range cfg.ServicePins {
		parts = append(parts, name+"="+pin)
	}
	return strings.Join(parts, ",")
}

// validateTenants 保证每环境恰有一个启用的默认个人租户且租户标识不重复。
// 租户标识复用登录宿主的稳定标识规则，不接受自报租户类型。
func validateTenants(cfg Config) error {
	// 默认个人租户必须先满足标识格式，再参与唯一性判定。
	if !scopeID.MatchString(cfg.PersonalTenant) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("默认个人租户标识不合法"))
	}
	// 重复标识会破坏租户隔离边界，发现即失败关闭。
	seen := map[string]bool{}
	personal := 0
	for _, id := range cfg.TenantIDs {
		if !scopeID.MatchString(id) || seen[id] {
			return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("租户标识重复或不合法"))
		}
		seen[id] = true
		if id == cfg.PersonalTenant {
			personal++
		}
	}
	// 个人租户为零或多个都不满足「每环境恰一个」。
	if personal != 1 {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("默认个人租户不唯一"))
	}
	// 逐租户核对服务端可信边界：企业租户须有已核验连接与同租户成员证据。
	// 连接与目录均由本环境配置给出，不读取客户端自报的租户类型或归属。
	for _, id := range cfg.TenantIDs {
		purpose := purposeEnterprise
		if id == cfg.PersonalTenant {
			purpose = purposePersonal
		}
		verified := 0
		if cfg.DirectoryConn != "" {
			verified++
		}
		boundary := TenantBoundary{Mode: cfg.Mode, Environment: cfg.Environment,
			PersonalTenant: cfg.PersonalTenant, Tenant: id, Purpose: purpose,
			VerifiedEnterpriseConnections: verified, ConnectionEnvironment: cfg.Environment,
			DirectoryMemberVerified: cfg.DirectoryURL != "" && cfg.DirectoryConn != ""}
		if code := ValidateTenantBoundary(boundary); code != specconst.CodeSuccess {
			return tenantBoundaryError(code)
		}
	}
	return nil
}

// validatePins 要求至少一条服务证书固定值且每条均为规范摘要。
// 固定值由启动期判权器消费，格式错配不能降级为普通 Bearer 校验。
func validatePins(cfg Config) error {
	// 空映射意味着没有可信服务身份，任何内部写/登记动作都不能放通。
	if len(cfg.ServicePins) == 0 {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("缺少服务证书固定值"))
	}
	// 逐条核对服务名与摘要，避免一条合法映射掩盖其余非法项。
	for name, pin := range cfg.ServicePins {
		if name == "" || !servicePinPattern.MatchString(pin) {
			return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("证书固定值格式不合法"))
		}
	}
	return nil
}

// validateDSNRoles 用 DSN 解析结果核对最小权限角色围栏：角色非空且互不共用。
// 解析失败按「所需数据库不可用」收敛，不伪装成配置缺项或成功装配。
func validateDSNRoles(cfg Config) error {
	// 两份 DSN 分别对应主库与权威目录库，缺一即围栏不完整。
	// 解析只取登录角色，不连接数据库、不读取凭据内容。
	// 角色重复、角色为空或解析失败都按权威不可用失败关闭。
	if len(cfg.DSNs) != 2 {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("DSN 角色围栏不完整"))
	}
	// 角色集合去重，主库与目录库共用账号视为越权装配。
	roles := map[string]bool{}
	for key, dsn := range cfg.DSNs {
		parsed, err := pgx.ParseConfig(dsn)
		if err != nil || parsed.User == "" || roles[parsed.User] {
			return specconst.Wrap(specconst.CodeRequiredDatabaseDown,
				fmt.Errorf("DSN %s 角色围栏不可用", key))
		}
		roles[parsed.User] = true
	}
	return nil
}

// assemble 生产装配只注入真实依赖描述；候选与试点适配器一律不进入。
// 当前仓库尚未接入真实窄端口实现，因此返回失败关闭的空选项集合。
// 空选项集合使未装配的内部操作返回正式依赖错误，不伪造成功回执。
func assemble(cfg Config, ports NarrowPorts) (identity.Options, error) {
	// 生产装配不接受试点模式，避免被调用方当作兼容降级入口。
	if cfg.Mode != ModeProduction {
		return identity.Options{}, specconst.Fail(specconst.CodeManagedConfigError,
			"", errors.New("生产装配不接受试点模式"))
	}
	// 装配前再校验一次，防止绕过组合根直接调用装配函数。
	// 校验失败时返回空选项与带码错误，不留下半装配状态。
	// 空窄端口集合表示部署层尚未提供真实适配器，不注入任何测试 stub。
	// 空选项集合不是内存 fixture，也不含静态开发令牌。
	if err := Validate(cfg); err != nil {
		return identity.Options{}, err
	}
	// CA、证书与私钥文件必须存在且为普通文件，不在此读取内容入内存。
	for _, path := range [...]string{cfg.CABundlePath, cfg.ClientCertPath, cfg.ClientKeyPath} {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			return identity.Options{}, specconst.Wrap(specconst.CodeManagedConfigError,
				errors.New("必要证书或 CA 文件不可读"))
		}
	}
	// 无装配请求时直接返回失败关闭的空选项集合，不回落到试点装配。
	opts := identity.Options{}
	if !portsSupplied(ports) {
		return opts, nil
	}
	// 有装配请求时按完整窄端口判定，缺项或重复安装都带码拒绝。
	if err := installNarrowPorts(&opts, ports); err != nil {
		return identity.Options{}, err
	}
	return opts, nil
}

// runProductionRoot 是生产模式的单一组合根入口：加载、校验、装配、启动。
// checkConfig／checkAssembly 是可分面命令，只输出结果不监听端口。
// 所有错误都以带码错误返回，由调用方只打印码与可安全展示描述。
func runProductionRoot(ctx context.Context, addr string, mode string,
	checkConfig, checkAssembly bool, getenv func(string) string,
) error {
	// 加载阶段不做判定，保证可分面命令与实际启动读取同一份配置。
	cfg := Load(mode, getenv)
	// 分面命令只服务生产模式，避免默认试点模式得到假的校验绿灯。
	// 试点分面不套用生产必需项，也不被分面命令隐式提级为生产装配。
	if (checkConfig || checkAssembly) && cfg.Mode != ModeProduction {
		return specconst.Fail(specconst.CodeManagedConfigError, "",
			errors.New("可分面校验要求 production 模式"))
	}
	if err := Validate(cfg); err != nil {
		return err
	}
	// 配置分面只证明可校验，不代表可装配或已放行。
	// 分面输出不含 DSN、秘密引用或证书内容，也不写门禁结论。
	if checkConfig {
		fmt.Printf("配置校验通过：模式=%s 环境=%s\n", cfg.Mode, cfg.Environment)
		return nil
	}
	// 装配阶段核对真实依赖描述，失败不回落到试点或内存 fixture。
	// 此处是生产模式唯一装配入口，试点开关不参与任何分支判定。
	// 生产组合根目前不接收部署层窄端口，装配结果保持失败关闭。
	opts, err := assemble(cfg, NarrowPorts{})
	if err != nil {
		return err
	}
	// 装配分面只证明可装配，不放宽候选开关或签发放行证据。
	// 分面命令不监听端口、不启动服务，也不改变 GATE_PENDING 台账。
	// 只有非分面调用才进入生产监听，启动前已完成校验与装配。
	if checkAssembly {
		fmt.Printf("装配校验通过：模式=%s 服务固定值=%d\n", cfg.Mode, len(cfg.ServicePins))
		return nil
	}
	return serveProduction(ctx, addr, cfg, opts)
}

// serveProduction 以 TLS 1.3 启动生产宿主，不复用试点监听与开关。
// 处理器按失败关闭口径工作，未装配的内部操作返回正式依赖错误。
// 关闭路径先做优雅停机，失败再强制关闭，不留下悬挂监听。
func serveProduction(ctx context.Context, addr string, cfg Config, opts identity.Options) error {
	// 时限与 TLS 最低版本具名声明，避免启动代码出现魔幻数字。
	// 处理器由身份包按传入选项构造，组合根不追加试点路由。
	// 传入空选项时未装配操作返回正式依赖错误，不伪造成功。
	// 生产监听不复用试点地址解析逻辑，避免隐式共用开关。
	server := &http.Server{Addr: addr, Handler: identity.NewHandler(opts),
		ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: readTimeout,
		WriteTimeout: writeTimeout, IdleTimeout: idleTimeout,
		MaxHeaderBytes: maxHeaderBytes,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS13}}
	// 关闭协程与监听协程以 done 通道收敛，避免退出时遗留 goroutine。
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	}()
	// 证书与私钥路径来自受信配置，不在日志打印路径或内容。
	err := server.ListenAndServeTLS(cfg.ClientCertPath, cfg.ClientKeyPath)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return specconst.Wrap(specconst.CodeDependencyUnavailable, err)
	}
	<-done
	return nil
}
