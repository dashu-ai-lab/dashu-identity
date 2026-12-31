package main

import (
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-01／IDTA-07 登记服务端可信的租户边界与六层隔离口径。
// 正式租户只有默认个人租户与独立企业租户两类；隔离联调是用途不是第三类租户。
// 判定输入全部来自可信装配配置，不接受请求头、查询参数或正文自报租户类型。
// tenant_hint 只作展示筛选，connection_id 只作外部连接路由配置引用。
// 六层隔离为受众、租户、环境、主体、会话/任务、目标，逐层独立不互相顶替。
// 本文件不注册候选路由、不生成生产客户端，也不把静态判定写成联签或放行。
// 企业租户须先接通至少一家已核验的企业级连接并具备同租户有效成员证据。
// 禁止以平台密码、个人微信或测试身份作为企业登录来源，也不自动回退到个人租户。
// 默认个人租户每环境恰一个，个人注册不得创建独立租户或迁入企业租户。
// 隔离联调只允许使用 local-managed 用途的预授权测试身份与独立数据库。
// 不同环境的密钥、连接和状态不混用，恢复资格不复活旧会话或旧委托。
// 跨租户拒绝统一不暴露对象存在，也不枚举租户或返回密码校验材料。
// 判定只给登记码与失败关闭结论，不裁定责任域取值或冻结任何门禁。

// 六层隔离的稳定名称集中登记，供台账与断言逐层核对。
const (
	layerAudience = "audience"
	layerTenant   = "tenant"
	layerEnv      = "environment"
	layerSubject  = "subject"
	layerSession  = "session_or_task"
	layerTarget   = "target"
	layerCount    = 6
)

// 用途分类只存在于服务端装配侧，不进入协议报文或 OpenAPI 字段。
type tenantPurpose string

const (
	purposePersonal   tenantPurpose = "personal"
	purposeEnterprise tenantPurpose = "enterprise"
	purposeIsolated   tenantPurpose = "isolated"
)

// TenantBoundary 由可信装配配置给出，字段不是客户端可写的租户断言。
type TenantBoundary struct {
	Mode, Environment, PersonalTenant, Tenant string
	Purpose                                   tenantPurpose
	VerifiedEnterpriseConnections             int
	ConnectionEnvironment                     string
	DirectoryMemberVerified                   bool
}

// IsolationLayers 返回六层隔离的固定清单，顺序与技术方案登记一致。
func IsolationLayers() [layerCount]string {
	// 逐项列出而非从配置推导，避免漏层或重复登记。
	return [layerCount]string{layerAudience, layerTenant, layerEnv,
		layerSubject, layerSession, layerTarget}
}

// ValidateTenantBoundary 校验租户类型与认证来源的绑定，返回已登记码。
// 企业租户无已核验连接或有效成员证据时拒绝开通，不回落到密码或个人来源。
func ValidateTenantBoundary(b TenantBoundary) int {
	// 环境是隔离的第一道边界，连接与密钥不跨环境复用。
	if b.Environment == "" || !scopeID.MatchString(b.Tenant) ||
		!scopeID.MatchString(b.PersonalTenant) {
		return specconst.CodeInvalidParameter
	}
	switch b.Purpose {
	case purposePersonal:
		// 个人租户恒为环境内唯一默认租户，不允许另立第二个个人租户。
		if b.Tenant != b.PersonalTenant {
			return specconst.CodeForbidden
		}
	case purposeEnterprise:
		// 企业租户不得与默认个人租户共用主体，也不得由个人注册提权。
		if b.Tenant == b.PersonalTenant {
			return specconst.CodeForbidden
		}
		// 至少一家已核验企业连接与同租户有效成员证据同时成立才允许开通。
		if b.VerifiedEnterpriseConnections < 1 || !b.DirectoryMemberVerified {
			return specconst.CodeStateConflict
		}
		// 跨环境连接与密钥混用一律拒绝，不复活旧会话或旧委托。
		if b.ConnectionEnvironment != b.Environment {
			return specconst.CodeForbidden
		}
	case purposeIsolated:
		// 隔离联调夹具不构成正式企业租户，只能存在于试点用途。
		if b.Mode != ModePilot {
			return specconst.CodeForbidden
		}
	default:
		// 未登记用途按失败关闭处理，不静默归入个人租户。
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidatePolicyAccess 拒绝跨租户读取，不暴露对象是否存在。
// 认证策略、账号资料与密码校验材料都不跨租户披露。
// 返回登记码而非布尔值，便于传输层统一取码映射。
func ValidatePolicyAccess(actorTenant, targetTenant string) int {
	// 租户不一致统一返回 404001，避免枚举租户或泄露策略内容。
	if !scopeID.MatchString(actorTenant) || !scopeID.MatchString(targetTenant) ||
		actorTenant != targetTenant {
		return specconst.CodeNotFound
	}
	return specconst.CodeSuccess
}

// ValidateConnectionScope 校验连接所属环境，拒绝其他环境的连接或密钥。
// 环境错配不改写为版本冲突，也不由服务端代选另一个连接。
func ValidateConnectionScope(environment, connectionEnvironment string) int {
	// 环境错配时事务拒绝，不做自动切换、不恢复旧状态。
	if environment == "" || connectionEnvironment != environment {
		return specconst.CodeForbidden
	}
	return specconst.CodeSuccess
}

// tenantBoundaryError 把登记码包装为层间带码错误，供组合根直接返回。
// 描述取登记表唯一文案，原因链只保留判定类别便于排障。
func tenantBoundaryError(code int) error {
	// 原因链只保留判定类别，不含租户清单或连接配置原文。
	return specconst.Wrap(code, errors.New("租户边界校验失败"))
}
