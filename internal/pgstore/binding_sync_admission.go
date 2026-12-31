package pgstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-06／设计 D5、D14 实现目录同步机制的身份库事务适配口径。
// 本期企业侧能力仍为「延期」，本适配器不进组合根、不注册、不调用企业连接。
// 只交付来源修订单调、active 当前连接语义与失败关闭的开发线可复验接线。
// source_revision 既是源事件排序坐标也是条件写坐标，不用到达时间替代。
// 旧版本与同版本异参在事务内再次拒绝，不依赖领域层的一次性判定。
// directory_member_ref 只作锚点复用或原子建档坐标，不按目录正文匹配。
// 原子建档沿用 ON CONFLICT DO NOTHING 与事务内回读，不采信插入影响行数。
// 终态撤销事实与 invalid_before 不因迟到或重复事件回退或复活旧会话。
// 会话撤销限定环境、租户、连接与来源键，单连接解绑不撤销其他有效连接。
// active 只表示本连接绑定有效，绝不写成员工全局停用或跨连接撤权。
// 新鲜度超期、权威读回不可用与提交未知统一收敛为身份依赖不可用。
// 层间错误一律取已登记码与安全描述，原因链不进入响应正文。
// 事务句柄不离开适配层，领域协调器不接触连接池或事务对象。
// 复用既有试点表名与正式绑定锚点字段，不改两份正式 SQL 基线。
// 真实联库效果仍受外部 DSN 夹具阻塞，静态接线只作开发线证据。
// 目录侧重放水位由 internal/directorycheckpoint 单独比较并推进。
// 本文件不读取厂商目录、不刷新核验有效期、不生成或转发任何凭据。
// 读已提交隔离加绑定行锁共同串行同一来源键的并发同步事件。
// 任何提前返回都由 defer 回滚，不留半条绑定事实或撤销结论。
// 水位读回与条件写使用同一作用域，避免读到的修订来自另一个连接。
// 事务内重读水位是第二道防线，领域层决策不等价于并发串行结论。
// 旧版本在事务内返回业务状态冲突，与传输层 409001 保持同一语义。
// 同版本异参在事务内返回幂等冲突，与传输层 409002 保持同一语义。
// 迟到事件不发 412001，也不触碰任何撤销列或核验有效期列。
// 条件写以原 source_revision 为坐标，未命中即并发推进后重读。
// invalid_before 只在修订跳跃或解绑时推进，连续复核不注销旧会话。
// 解绑撤销语句带连接标识与来源键，不带员工标识做全局撤权。
// 其他有效连接由独立计数语句核对，计数失败按权威不可用收敛。
// 成员锚点回读不一致说明并发建档命中不同主体，按冲突拒绝。
// 原子建档的标识由作用域与成员引用确定性派生，重放结果一致。
// ON CONFLICT DO NOTHING 只处理并发插入，不改写既有锚点字段。
// 终态 unbound 与 suspended 都不由目录同步事件自动复活。
// 提交未知返回空回执，调用方不得据此继续放行敏感操作。
// 回执里的终态保持、其他连接撤销与员工全局停用是恒定不变量。
// 领域层不接触 SQL 语句，传输层不读取 SQL 约束名或原因链。
// 正式 SQL 基线与 OpenAPI 评审稿保持只读，本文件不新增别名。
// 目录侧检查点由独立连接与角色维护，身份库事务不写检查点表。
// 重放确认由目录侧比较并推进，HTTP 冲突不推进检查点水位。
// 缺外部 DSN 时真实条件写、并发串行与提交未知注入未实测。
// 静态接线断言只覆盖语句形状与层间带码错误，不覆盖真实联库效果。
// 本期不装配该适配器进组合根，也不新增企业侧路由或调用。
// 企业侧能力恢复启用须按门禁、责任域签认与真实联验另行评审。
// 水位读回的零修订只用于首次事件，不作为可放行的正向许可。
// 旧版本冲突与并发条件写未命中都返回业务状态冲突码。
// 同版本异参冲突与领域层幂等冲突共用同一已登记编号。
// 迟到事件不写 APPLIED 事实，也不产生新的审计或发件箱记录。
// 条件写语句的 WHERE 同时带作用域、来源键与原修订坐标。
// 不连续判定只取权威读回值与本次事件值，不看客户端提示。
// 会话撤销语句按登录事务来源键关联，避免误伤其他来源会话。
// 撤销结果不读取影响行数，只以本连接标识作为回执证据。
// 其他有效连接计数不进入条件写，避免把计数当成授权判定。
// 终态挂起与解绑都按权限不足收敛，不用业务冲突码改义。
// 目录成员引用不写入日志、追踪属性或对外响应正文字段。
// 核验期限只由权威事件给出，事务不延长、不截断、不重写。
// 回执不含厂商密钥、目录正文、员工资料或证书指纹。
// 带码错误的登记描述来自唯一登记表，原因链只用于排障。
// 本适配器不参与候选开关装配，也不改变默认关闭状态。
// 领域用例与静态断言属于模拟／隔离组件级证据，不作放行。
// 外部 DSN 与正式验收等级缺失时按阻塞项精确登记。
// 证据等级与门禁台账状态以开发线登记为准，不由代码自行提级。

// 绑定状态与来源类型的稳定登记值集中声明，避免散落业务字面量。
const (
	dirBindingStateActive    = "active"
	dirBindingStateSuspended = "suspended"
	dirBindingStateUnbound   = "unbound"
	dirBindingIDPrefix       = "bnd_"
	dirWatermarkUnset        = 0
)

// 水位、锚点、条件写与撤销语句固定，事件值一律作查询参数。
// 语句不拼接成员引用、目录正文或租户断言，避免注入与信息回显。
// 字面量 wecom 是既有试点绑定表的 provider 固定值，不代表企业连接启用。
const (
	queryDirectoryWatermark = `SELECT source_revision,active,verified_until
	 FROM identity_employee_binding WHERE environment_ref=$1 AND tenant_id=$2
	 AND connection_id=$3 AND provider_subject_id=$4`
	lockDirectoryWatermark = `SELECT source_revision,active,verified_until
	 FROM identity_employee_binding WHERE environment_ref=$1 AND tenant_id=$2
	 AND connection_id=$3 AND provider_subject_id=$4 FOR UPDATE`
	queryDirectoryBindingAnchor = `SELECT binding_id,binding_state FROM identity_auth.identity_bindings
	 WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3 AND directory_member_key=$4`
	insertDirectoryBindingAnchor = `INSERT INTO identity_auth.identity_bindings
	 (environment_ref,tenant_id,binding_id,employee_id,connection_id,provider,provider_tenant_id,
	  provider_app_id,provider_subject_id,binding_state,directory_namespace,directory_member_key)
	 VALUES ($1,$2,$3,$4,$5,'wecom',$6,$7,$8,'active',$9,$10) ON CONFLICT DO NOTHING`
	countOtherValidConnections = `SELECT count(*) FROM identity_auth.identity_bindings
	 WHERE environment_ref=$1 AND tenant_id=$2 AND employee_id=$3
	 AND connection_id<>$4 AND binding_state='active'`
	insertDirectoryWatermark = `INSERT INTO identity_employee_binding
	 (environment_ref,provider,provider_tenant_id,provider_app_id,provider_subject_id,
	  tenant_id,employee_id,active,verified_until,connection_id,source_revision)
	 VALUES ($1,'wecom',$2,$3,$4,$5,$6,false,$7,$8,$9) ON CONFLICT DO NOTHING`
	advanceDirectoryWatermark = `UPDATE identity_employee_binding SET active=$5,verified_until=$6,
	 source_revision=$7,invalid_before=CASE WHEN $8 THEN clock_timestamp() ELSE invalid_before END
	 WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3
	 AND provider_subject_id=$4 AND source_revision=$9`
	revokeConnectionSessions = `UPDATE identity_platform_session s SET revoked_at=clock_timestamp(),
	 logout_key_digest=NULL,recovery_ciphertext=NULL FROM identity_login_transaction l
	 WHERE s.login_transaction_id=l.id AND s.environment_ref=$1 AND s.tenant_id=$2
	 AND s.connection_id=$3 AND l.provider_subject_id=$4 AND s.revoked_at IS NULL`
)

// 层间带码错误只在此登记，SQL 约束名与目录存在性不进入响应正文。
var (
	errDirectorySyncScope = specconst.Fail(specconst.CodeStateConflict, "",
		errors.New("directory sync scope mismatch"))
	errDirectorySyncOld = specconst.Fail(specconst.CodeStateConflict, "",
		errors.New("directory snapshot below watermark"))
	errDirectorySyncSameParams = specconst.Fail(specconst.CodeIdempotencyConflict, "",
		errors.New("directory snapshot same revision different parameters"))
	errDirectorySyncTerminal = specconst.Fail(specconst.CodeForbidden, "",
		errors.New("directory binding terminal state"))
	errDirectorySyncUnknown = specconst.Fail(specconst.CodeAuthorizationDown, "",
		errors.New("directory sync authoritative state unavailable"))
)

// DirectorySyncEventStore 是身份库侧的水位读回与原子事务适配器。
// 环境、租户、连接与目录命名空间必须与可信作用域逐项一致。
type DirectorySyncEventStore struct {
	DB                                                    *sql.DB
	Environment, Tenant, ConnectionID, DirectoryNamespace string
}

// 编译期断言适配器实现领域声明的两个窄端口。
var _ identity.BindingSyncWatermarkReader = (*DirectorySyncEventStore)(nil)
var _ identity.BindingSyncEventStore = (*DirectorySyncEventStore)(nil)

// ReadBindingWatermark 在线读回当前权威水位与其他有效连接数量。
// 无绑定行不是不可核验状态，只表示尚未建立来源事件水位。
func (s *DirectorySyncEventStore) ReadBindingWatermark(ctx context.Context,
	scope identity.DirectorySyncScope, event identity.BindingSyncEvent) (identity.DirectorySyncWatermark, error) {
	var mark identity.DirectorySyncWatermark
	if err := s.checkScope(scope); err != nil {
		return mark, err
	}
	// 回执连接标识取可信作用域，不采信事件正文或请求路径。
	mark.ConnectionID = scope.ConnectionID
	// 水位查询只按环境、租户、连接与来源键定位，不按员工姓名查。
	// 水位读回失败一律按权威不可用收敛，不推定成员停用或正常。
	err := s.DB.QueryRowContext(ctx, queryDirectoryWatermark, scope.Environment, scope.Tenant,
		scope.ConnectionID, event.ProviderSubjectID).
		Scan(&mark.SourceRevision, &mark.Active, &mark.VerifiedUntil)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return identity.DirectorySyncWatermark{},
			specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 无水位行时返回零修订，由领域层按新版本判定处理。
	// 终态绑定与权威读回分开判定，禁止用布尔值表达不可核验。
	// 锚点查询只按成员引用定位，不按四元组或目录正文反推。
	var state string
	err = s.DB.QueryRowContext(ctx, queryDirectoryBindingAnchor, scope.Environment,
		scope.Tenant, scope.ConnectionID, event.DirectoryMemberRef).Scan(new(string), &state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return identity.DirectorySyncWatermark{},
			specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	mark.BindingState = state
	mark.TerminalDisabled = state == dirBindingStateUnbound ||
		state == dirBindingStateSuspended
	// 其他有效连接数量只用于单连接解绑边界核对，不参与准入放行。
	if err = s.DB.QueryRowContext(ctx, countOtherValidConnections, scope.Environment,
		scope.Tenant, event.EmployeeID, scope.ConnectionID).Scan(&mark.OtherValidConnections); err != nil {
		return identity.DirectorySyncWatermark{},
			specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	return mark, nil
}

// ApplyBindingSyncEvent 在同一事务内复用或原子建档并比较推进水位。
// 只有提交成功才返回回执，提交未知不带任何部分完成事实。
func (s *DirectorySyncEventStore) ApplyBindingSyncEvent(ctx context.Context,
	scope identity.DirectorySyncScope, event identity.BindingSyncEvent) (identity.BindingSyncOutcome, error) {
	var out identity.BindingSyncOutcome
	if err := s.checkScope(scope); err != nil {
		return out, err
	}
	// 读已提交隔离与绑定行锁共同串行同来源键的并发事件。
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return out, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	defer tx.Rollback()
	// 事务开始与回滚都由本函数持有，子步骤只接收事务句柄。
	// 事务内再次比较水位，领域层判定不作为唯一并发防线。
	// 各子步骤顺序固定：重读、判版本、锚点、条件写、会话撤销。
	current, err := readDirectoryWatermark(ctx, tx, scope, event)
	if err != nil {
		return out, err
	}
	if err = checkDirectoryAdvance(current, event); err != nil {
		return out, err
	}
	reused, created, err := reuseOrCreateDirectoryAnchor(ctx, tx, scope, event)
	if err != nil {
		return out, err
	}
	// 条件写命中原修订后才允许写入新版本与核验期限。
	if err = advanceDirectoryBinding(ctx, tx, scope, event, current); err != nil {
		return out, err
	}
	// 解绑只撤销本连接会话，不触及员工全局撤权或其他连接。
	revoked, err := revokeDirectoryConnection(ctx, tx, scope, event, current)
	if err != nil {
		return out, err
	}
	if err = tx.Commit(); err != nil {
		return identity.BindingSyncOutcome{}, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	return directorySyncReceipt(event, reused, created, revoked), nil
}

// checkScope 逐项核对可信作用域，拒绝请求自报的环境或连接。
func (s *DirectorySyncEventStore) checkScope(scope identity.DirectorySyncScope) error {
	if s == nil || s.DB == nil || scope.Environment != s.Environment ||
		scope.Tenant != s.Tenant || scope.ConnectionID != s.ConnectionID ||
		scope.DirectoryNamespace != s.DirectoryNamespace || s.DirectoryNamespace == "" {
		return errDirectorySyncScope
	}
	return nil
}

// readDirectoryWatermark 在事务内取行锁并读回权威修订与核验期限。
func readDirectoryWatermark(ctx context.Context, tx *sql.Tx,
	scope identity.DirectorySyncScope, event identity.BindingSyncEvent) (identity.DirectorySyncWatermark, error) {
	var mark identity.DirectorySyncWatermark
	err := tx.QueryRowContext(ctx, lockDirectoryWatermark, scope.Environment, scope.Tenant,
		scope.ConnectionID, event.ProviderSubjectID).
		Scan(&mark.SourceRevision, &mark.Active, &mark.VerifiedUntil)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return mark, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	return mark, nil
}

// checkDirectoryAdvance 拒绝旧版本、同版本异参与权威状态不可读回。
// 迟到事件不发 412001，也不回退终态或改写已停用状态。
func checkDirectoryAdvance(mark identity.DirectorySyncWatermark,
	event identity.BindingSyncEvent) error {
	if event.SourceRevision < mark.SourceRevision {
		return errDirectorySyncOld
	}
	if event.SourceRevision == mark.SourceRevision &&
		(mark.SourceRevision > dirWatermarkUnset || event.Active != mark.Active ||
			!event.VerifiedUntil.Equal(mark.VerifiedUntil)) {
		return errDirectorySyncSameParams
	}
	return nil
}

// reuseOrCreateDirectoryAnchor 按成员引用复用既有锚点或原子建档。
// 终态绑定不复活，回读到不同标识说明并发命中冲突，一律拒绝。
func reuseOrCreateDirectoryAnchor(ctx context.Context, tx *sql.Tx,
	scope identity.DirectorySyncScope, event identity.BindingSyncEvent) (bool, bool, error) {
	// 先查锚点再决定建档，查询未命中不等于权威不可用。
	var binding, state string
	err := tx.QueryRowContext(ctx, queryDirectoryBindingAnchor, scope.Environment,
		scope.Tenant, scope.ConnectionID, event.DirectoryMemberRef).Scan(&binding, &state)
	reused := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, false, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 建档路径的标识只由作用域与成员引用派生，重放不改标识。
	// 查询失败且不是无行时按权威不可用收敛，不继续写入。
	if !reused {
		id := dirBindingIDPrefix + deterministicID(scope.Environment, scope.Tenant,
			scope.ConnectionID, event.DirectoryMemberRef)
		_, err = tx.ExecContext(ctx, insertDirectoryBindingAnchor, scope.Environment,
			scope.Tenant, id, event.EmployeeID, scope.ConnectionID, scope.Tenant,
			scope.ConnectionID, event.ProviderSubjectID, scope.DirectoryNamespace,
			event.DirectoryMemberRef)
		if err != nil {
			return false, false, specconst.Wrap(specconst.CodeAuthorizationDown, err)
		}
		// 插入后必须回读，插入影响行数不作为锚点已生效的结论。
		// 回读仍在同一事务内，其他并发建档由唯一约束串行。
		err = tx.QueryRowContext(ctx, queryDirectoryBindingAnchor, scope.Environment,
			scope.Tenant, scope.ConnectionID, event.DirectoryMemberRef).Scan(&binding, &state)
		if err != nil {
			return false, false, specconst.Wrap(specconst.CodeAuthorizationDown, err)
		}
		if binding != id {
			return false, false, errDirectorySyncUnknown
		}
	}
	// unbound 是终态，目录同步事件不能自动复活或改写绑定锚点。
	if state != dirBindingStateActive {
		return false, false, errDirectorySyncTerminal
	}
	return reused, !reused, nil
}

// advanceDirectoryBinding 用原修订作条件写，命中后才推进水位。
// 不连续事件更新 invalid_before，使旧会话与旧委托无法恢复。
func advanceDirectoryBinding(ctx context.Context, tx *sql.Tx,
	scope identity.DirectorySyncScope, event identity.BindingSyncEvent,
	mark identity.DirectorySyncWatermark) error {
	if mark.SourceRevision == dirWatermarkUnset {
		_, err := tx.ExecContext(ctx, insertDirectoryWatermark, scope.Environment, scope.Tenant,
			scope.ConnectionID, event.ProviderSubjectID, scope.Tenant, event.EmployeeID,
			event.VerifiedUntil, scope.ConnectionID, dirWatermarkUnset)
		if err != nil {
			return specconst.Wrap(specconst.CodeAuthorizationDown, err)
		}
	}
	// 修订跳跃、当前绑定失效或解绑都构成不连续，需更新在线拒绝事实。
	discontinuity := mark.SourceRevision == dirWatermarkUnset ||
		event.SourceRevision-mark.SourceRevision > 1 || !mark.Active || !event.Active
	res, err := tx.ExecContext(ctx, advanceDirectoryWatermark, scope.Environment, scope.Tenant,
		scope.ConnectionID, event.ProviderSubjectID, event.Active, event.VerifiedUntil,
		event.SourceRevision, discontinuity, mark.SourceRevision)
	if err != nil {
		return specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 条件写未命中说明存在并发推进，按旧版本冲突拒绝并重读权威水位。
	if n != 1 {
		return errDirectorySyncOld
	}
	return nil
}

// revokeDirectoryConnection 只按本连接与来源键撤销会话。
// 其他有效连接与员工全局授权不受单连接解绑影响。
func revokeDirectoryConnection(ctx context.Context, tx *sql.Tx,
	scope identity.DirectorySyncScope, event identity.BindingSyncEvent,
	mark identity.DirectorySyncWatermark) (string, error) {
	discontinuous := !event.Active || !mark.Active ||
		event.SourceRevision-mark.SourceRevision > 1
	if !discontinuous {
		return "", nil
	}
	_, err := tx.ExecContext(ctx, revokeConnectionSessions, scope.Environment,
		scope.Tenant, scope.ConnectionID, event.ProviderSubjectID)
	if err != nil {
		return "", specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	return scope.ConnectionID, nil
}

// directorySyncReceipt 只给可核对的不变量结论，不含目录正文或凭据。
// 终态保持恒为真，其他连接撤销与员工全局停用恒为假。
func directorySyncReceipt(event identity.BindingSyncEvent,
	reused, created bool, revoked string) identity.BindingSyncOutcome {
	return identity.BindingSyncOutcome{
		DirectoryMemberRef: event.DirectoryMemberRef,
		SourceRevision:     event.SourceRevision,
		Active:             event.Active,
		VerifiedUntil:      event.VerifiedUntil,
		Reused:             reused,
		AtomicallyCreated:  created,
		TerminalPreserved:  true,
		RevokedConnection:  revoked,
	}
}
