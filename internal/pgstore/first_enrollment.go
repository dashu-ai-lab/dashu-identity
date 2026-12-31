package pgstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-03／设计 D5 在身份库事务内实现首次入驻原子建档。
// 权威目录成员键是事务级串行坐标，外部四元组只作来源键与唯一绑定键。
// 既有主体按同一命名空间下的成员键复用，不按姓名、邮箱或手机号匹配。
// 连接标识只作可信路由配置引用，不参与员工主体的唯一性判定。
// 事务内先取成员键咨询锁，再复用或建立主体与绑定，最后统一提交。
// 提交结果未知一律按依赖不可用失败关闭，不返回部分完成的入驻事实。
// 本适配器只被调用方显式注入，不改既有试点仓储表名与 SQL 基线。
// 正式表结构来自 database/identity_auth/schema.sql，本文件只作只读适配。
// 权威目录事实由领域窄端口核验后传入，适配器不自行在线查询厂商目录。
// 首期只接受单一目录命名空间，不开放多目录自动归并或别名映射。
// 失败关闭结论必须带已登记码，原因链只用于排障、不进入响应正文。
// 事务回滚由 defer 统一处理，任一步失败都不留下部分建档事实。
// 连接与四元组组合唯一约束是成员键咨询锁之外的第二道并发防线。

// 事务锁与稳定引用前缀集中登记，避免散落业务数字或字面量。
// 咨询锁取摘要前八字节，主体与绑定标识沿用仓内确定性派生口径。
const (
	advisoryLockBytes = 8
	employeeIDPrefix  = "emp_"
	bindingIDPrefix   = "bnd_"
	enrollmentActive  = "active"
)

// 复用与建档语句固定，回调值一律作查询参数，不拼接目录正文。
// 员工表按目录命名空间与成员键定位主体，绑定表按外部四元组定位来源键。
// 插入统一使用 ON CONFLICT DO NOTHING，随后回读得出权威结论。
// 绑定查询同时取回目录锚点，用于拒绝跨目录归并与历史换绑。
const (
	queryEnrollmentEmployee = `SELECT employee_id, employment_state FROM identity_auth.identity_employees
 WHERE environment_ref=$1 AND tenant_id=$2 AND directory_namespace=$3 AND directory_member_key=$4`
	insertEnrollmentEmployee = `INSERT INTO identity_auth.identity_employees
 (environment_ref,tenant_id,employee_id,employment_state,directory_namespace,directory_member_key)
 VALUES ($1,$2,$3,'active',$4,$5) ON CONFLICT DO NOTHING`
	insertEnrollmentBinding = `INSERT INTO identity_auth.identity_bindings
 (environment_ref,tenant_id,binding_id,employee_id,connection_id,provider,provider_tenant_id,
  provider_app_id,provider_subject_id,binding_state,directory_namespace,directory_member_key)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',$10,$11) ON CONFLICT DO NOTHING`
	queryEnrollmentBinding = `SELECT binding_id,employee_id,binding_state,
 COALESCE(directory_namespace,''),COALESCE(directory_member_key,'') FROM identity_auth.identity_bindings
 WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3 AND provider=$4
 AND provider_tenant_id=$5 AND provider_app_id=$6 AND provider_subject_id=$7`
)

// 层间带码错误只在此登记，原因文本不进入响应正文。
// 映射冲突与成员停用分别对应正式的业务冲突与权限不足语义。
// 作用域错配说明装配侧注入了与连接不一致的可信事实。
var (
	errEnrollmentConflict = specconst.Fail(specconst.CodeStateConflict, "",
		errors.New("enrollment mapping conflict"))
	errEnrollmentForbidden = specconst.Fail(specconst.CodeForbidden, "",
		errors.New("enrollment member not active"))
	errEnrollmentScope = specconst.Fail(specconst.CodeStateConflict, "",
		errors.New("enrollment scope mismatch"))
)

// FirstEnrollmentStore 是身份库侧的原子建档适配器，字段由可信装配给出。
// 环境、租户与连接标识必须与领域作用域逐项一致，不采信请求自报值。
type FirstEnrollmentStore struct {
	DB                                *sql.DB
	Environment, Tenant, ConnectionID string
}

// 编译期断言适配器实现领域声明的原子建档窄端口。
var _ identity.EnrollmentStore = (*FirstEnrollmentStore)(nil)

// AtomicallyEnroll 在同一事务内串行复用或建立主体与四元组绑定。
// 只有提交成功才返回稳定 employee_id 与 binding_id 的持久回执。
func (s *FirstEnrollmentStore) AtomicallyEnroll(ctx context.Context,
	scope identity.EnrollmentScope, fact identity.DirectoryMemberFact) (identity.EnrollmentOutcome, error) {
	var out identity.EnrollmentOutcome
	// 作用域必须来自同一可信连接，目录事实必须是当前有效成员。
	if s == nil || s.DB == nil || scope.Environment != s.Environment || scope.Tenant != s.Tenant ||
		scope.ConnectionID != s.ConnectionID || fact.State != identity.DirectoryFactCurrent {
		return out, errEnrollmentScope
	}
	// 读已提交隔离加上成员键咨询锁，保证同键首次建档串行。
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		// 事务无法开始即依赖不可用，不得推导成已核验成员。
		return out, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 任何提前返回都触发回滚，不留半条主体或绑定。
	defer tx.Rollback()
	// 先取锁再读写，锁的生命周期与事务一致。
	if err = lockEnrollmentMember(ctx, tx, scope, fact); err != nil {
		return out, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 主体步骤先于绑定步骤，绑定外键依赖已生效的主体。
	employee, reused, err := reuseOrCreateEmployee(ctx, tx, scope, fact)
	if err != nil {
		return out, err
	}
	// 绑定子步骤沿用同一事务句柄，不另开连接或独立提交。
	binding, err := reuseOrCreateBinding(ctx, tx, scope, fact, employee)
	if err != nil {
		return out, err
	}
	// 提交结果未知不签发兑换码，也不声称主体或绑定已生效。
	if err = tx.Commit(); err != nil {
		return out, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 成功回执只含稳定引用与复用标志，不含目录正文或凭据。
	return identity.EnrollmentOutcome{EmployeeID: employee, BindingID: binding, Reused: reused}, nil
}

// lockEnrollmentMember 按权威成员键取事务级咨询锁，与唯一索引形成双保险。
// 坐标不含连接与来源四元组，保证同目录成员跨应用只建一个主体。
func lockEnrollmentMember(ctx context.Context, tx *sql.Tx,
	scope identity.EnrollmentScope, fact identity.DirectoryMemberFact) error {
	// 摘要取前八字节并去符号位，保持 bigint 咨询锁键稳定非负。
	// 零字节分隔避免不同作用域拼接出同一坐标。
	sum := sha256.Sum256([]byte(strings.Join([]string{scope.Environment, scope.Tenant,
		scope.DirectoryNamespace, fact.Namespace, fact.MemberKey}, "\x00")))
	key := int64(binary.BigEndian.Uint64(sum[:advisoryLockBytes]) >> 1)
	// 咨询锁只用于串行，不承载授权或准入结论。
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, key)
	return err
}

// reuseOrCreateEmployee 按成员键复用既有主体，缺失时原子建档并回读。
// 停用主体不复活，回读到不同主体说明并发命中冲突，一律拒绝。
func reuseOrCreateEmployee(ctx context.Context, tx *sql.Tx,
	scope identity.EnrollmentScope, fact identity.DirectoryMemberFact) (string, bool, error) {
	// 稳定主体标识由成员键确定性派生，同键重复建档结果一致。
	employee := employeeIDPrefix + deterministicID(scope.Environment, scope.Tenant,
		scope.DirectoryNamespace, fact.MemberKey)
	var current, state string
	var inserted bool
	// 先按目录成员唯一索引查既有主体，命中即沿用原 employee_id。
	err := tx.QueryRowContext(ctx, queryEnrollmentEmployee,
		scope.Environment, scope.Tenant, scope.DirectoryNamespace, fact.MemberKey).Scan(&current, &state)
	if errors.Is(err, sql.ErrNoRows) {
		// 首次建档标志只由查询未命中确定，不把回读结果冒充插入结论。
		inserted = true
		// ON CONFLICT DO NOTHING 与回读共同处理锁外的竞态建档。
		_, err = tx.ExecContext(ctx, insertEnrollmentEmployee, scope.Environment, scope.Tenant,
			employee, scope.DirectoryNamespace, fact.MemberKey)
		if err != nil {
			return "", false, specconst.Wrap(specconst.CodeAuthorizationDown, err)
		}
		// 回读由事务内可见性保证，不采信插入影响行数作为主体结论。
		err = tx.QueryRowContext(ctx, queryEnrollmentEmployee, scope.Environment, scope.Tenant,
			scope.DirectoryNamespace, fact.MemberKey).Scan(&current, &state)
	}
	if err != nil {
		return "", false, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 回读主体必须与确定性标识一致，且不能复活已停用主体。
	if current != employee {
		return "", false, errEnrollmentConflict
	}
	if state != enrollmentActive {
		return "", false, errEnrollmentForbidden
	}
	// 复用标志只区分本次是否建档，不改变稳定主体标识。
	return employee, !inserted, nil
}

// reuseOrCreateBinding 按外部四元组复用或建立唯一绑定。
// 已绑定到不同员工、目录锚点不一致或绑定已停用均按冲突拒绝。
func reuseOrCreateBinding(ctx context.Context, tx *sql.Tx,
	scope identity.EnrollmentScope, fact identity.DirectoryMemberFact, employee string) (string, error) {
	// 绑定标识只由作用域与来源四元组派生，不含成员键正文。
	binding := bindingIDPrefix + deterministicID(scope.Environment, scope.Tenant, scope.ConnectionID,
		scope.Subject.Provider, scope.Subject.ProviderTenantID, scope.Subject.ProviderAppID,
		scope.Subject.ProviderSubjectID)
	// 插入时写入目录锚点，供后续对账核验来源与成员键一致。
	_, err := tx.ExecContext(ctx, insertEnrollmentBinding, scope.Environment, scope.Tenant, binding,
		employee, scope.ConnectionID, scope.Subject.Provider, scope.Subject.ProviderTenantID,
		scope.Subject.ProviderAppID, scope.Subject.ProviderSubjectID,
		scope.DirectoryNamespace, fact.MemberKey)
	if err != nil {
		return "", specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	var current, currentEmployee, state, namespace, member string
	// 回读绑定结论，既处理重复插入也识别历史换绑。
	err = tx.QueryRowContext(ctx, queryEnrollmentBinding, scope.Environment, scope.Tenant,
		scope.ConnectionID, scope.Subject.Provider, scope.Subject.ProviderTenantID,
		scope.Subject.ProviderAppID, scope.Subject.ProviderSubjectID).
		Scan(&current, &currentEmployee, &state, &namespace, &member)
	if err != nil {
		return "", specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 来源键不得换绑、不得跨目录归并，也不得复活终态绑定。
	if current != binding || currentEmployee != employee || namespace != scope.DirectoryNamespace ||
		member != fact.MemberKey {
		return "", errEnrollmentConflict
	}
	if state != enrollmentActive {
		return "", errEnrollmentForbidden
	}
	// 单连接解绑不影响其他有效连接，回执只给本连接绑定标识。
	// 绑定结论只表示本连接来源键有效，不表示员工全局启用状态。
	// 目录锚点一致才允许沿用历史绑定，避免跨目录自动归并。
	// 回执不含厂商密钥、目录正文或任何可用于离线猜测的材料。
	return current, nil
}
