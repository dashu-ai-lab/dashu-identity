package pgstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-05 在同一事务内实现账号生命周期原语的原子提交。
// 账号变更、审计记录、登录来源撤权与依赖账号的会话撤销共用事务句柄。
// 停用只提交 binding 登录来源撤权，不提交 employee 员工全局撤权。
// 密码重置递增密码代次并撤销该账号来源的本地会话与恢复材料。
// 改名只递增资料修订，不改写密码代次、账号标识或员工稳定主体。
// 解锁只清除临时锁定状态并保留审计事实，不复活已禁用终态账号。
// 四类消费点拒绝结论依赖事务撤销与在线代次复核，不缓存正向许可。
// 原子事务外不返回结果，提交未知统一收敛为身份依赖不可用。
// 复用既有 pilot SQL 函数与表名，不改两份正式 SQL 基线或新建别名。
// 真实联库效果仍受外部 DSN 夹具阻塞，静态接线只作开发线证据。
// 账号行锁先于 SQL 函数调用，串行同账号的并发条件写与撤权。
// 开户由既有受管函数的唯一约束串行，SQL 只接收不可逆校验材料。
// 改名沿用 update_internal_account 的 expected_revision 条件写。
// 重置、解锁与停用沿用 change_internal_account 的代次条件写。
// 重置先在事务内读回当前材料并比较新密码，拒绝旧密码复用。
// 停用提交 binding 目标的事实，并按账号标识撤销本地会话。
// 同一事务内不清空恢复材料之外的历史审计或任务归属。
// 撤销范围限定 environment_ref、tenant_id、account_id 与来源类型。
// 撤权回执按环境、租户、调用方、审计主体与幂等键确定性派生。
// 幂等键只作用于命令去重，不作为授权证据或目标标识。
// SQL 错误经既有映射收敛，不把约束名或账号存在性写入响应。
// 事务句柄不离开适配层，领域层不接触连接池或事务对象。
// 提交前不返回任何回执，回滚不留下半条账号状态或撤权事实。
// 四类在线消费点的逐次复核仍由既有会话/委托/网关核验承担。
// 候选 SQL 函数与 pilot 表名只作适配，不写成正式空库基线。
// 静态断言核对事务顺序与目标类型，不替代真实联库与放行验收。
// 停用、重置与解锁的原因、操作者与证据由可信管理授权侧给出。
// 恢复资格不复活旧会话、旧委托或旧密码校验材料。

// 账号来源、撤权事实与调用方标识集中登记，避免散落业务字面量。
// 调用方是受控管理后端，不是桌面客户端或自报服务身份。
const (
	accountSourceKind    = "localaccount"
	accountCaller        = "identity-account-management"
	accountReceiptPrefix = "rv_"
)

// 账号状态读回、会话撤销与来源撤权语句固定，命令值一律作查询参数。
// 语句不拼接账号标识、密码材料或目录正文，避免注入与信息回显。
const (
	queryAccountState = `SELECT status,password_generation FROM identity_account
	 WHERE tenant_id=$1 AND account_id=$2 FOR UPDATE`
	revokeAccountSessions = `UPDATE identity_platform_session SET revoked_at=clock_timestamp(),
	 logout_key_digest=NULL,recovery_ciphertext=NULL
	 WHERE source_kind='localaccount' AND environment_ref=$1 AND tenant_id=$2
	 AND account_id=$3 AND revoked_at IS NULL`
	submitAccountRevocation = `SELECT receipt_id FROM identity_auth.submit_identity_revocation
	 ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
)

// 层间带码错误只在此登记，SQL 细节与账号存在性不进入响应正文。
var (
	errAccountLifecycleScope = specconst.Fail(specconst.CodeStateConflict, "",
		errors.New("account lifecycle scope mismatch"))
	errAccountLifecycleState = specconst.Fail(specconst.CodeStateConflict, "",
		errors.New("account lifecycle state unavailable"))
)

// AccountLifecycleStore 是账号管理原语的事务适配器，作用域由可信装配给出。
// 环境与默认个人租户逐项一致才允许进入事务。
type AccountLifecycleStore struct {
	DB                          *sql.DB
	Environment, PersonalTenant string
}

// 编译期断言适配器实现领域声明的原子生命周期窄端口。
var _ identity.AccountMutationStore = (*AccountLifecycleStore)(nil)

// ApplyAccountMutation 在同一事务内执行条件写、审计、来源撤权与会话撤销。
// 只有提交成功才返回生命周期回执，提交未知不带任何部分完成事实。
func (s *AccountLifecycleStore) ApplyAccountMutation(
	ctx context.Context, in identity.AccountMutation) (identity.AccountMutationOutcome, error) {
	// 空回执保证任何提前返回都不带部分提交结论。
	var out identity.AccountMutationOutcome
	// 作用域与租户必须来自同一可信连接，不采信请求自报环境。
	if s == nil || s.DB == nil || in.Environment != s.Environment ||
		in.Tenant != s.PersonalTenant || in.AccountID == "" {
		return out, errAccountLifecycleScope
	}
	// 事务开始失败即权威不可用，不推导账号状态。
	// 读已提交隔离与账号行锁共同串行并发条件写。
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return out, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 任一提前返回都触发回滚，不留半条账号或撤权事实。
	defer tx.Rollback()
	// 行锁与条件写共用事务句柄，不另开连接或独立提交。
	if err = lockAccountLifecycle(ctx, tx, in, &out); err != nil {
		return out, err
	}
	// 条件写成功后才执行会话撤销与来源撤权子步骤。
	if err = applyAccountChange(ctx, tx, in, &out); err != nil {
		return out, err
	}
	// 提交结果未知不签发凭据，也不声称账号变更已生效。
	if err = tx.Commit(); err != nil {
		return out, specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	return out, nil
}

// lockAccountLifecycle 在事务内取账号行锁并读回权威状态与密码代次。
// 开户尚无账号行，故开户原语跳过行锁、由开户函数的唯一约束串行。
func lockAccountLifecycle(ctx context.Context, tx *sql.Tx,
	in identity.AccountMutation, out *identity.AccountMutationOutcome) error {
	// 读回值作为 Previous* 字段，供领域层核对条件写未越过并发修改。
	if in.Kind == identity.AccountCreate {
		return nil
	}
	err := tx.QueryRowContext(ctx, queryAccountState, in.Tenant, in.AccountID).
		Scan(&out.PreviousStatus, &out.PreviousGeneration)
	if errors.Is(err, sql.ErrNoRows) {
		return errAccountLifecycleState
	}
	if err != nil {
		return specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	// 改名条件写所需的资料修订由命令给出，事务内仍由 SQL 函数复核。
	if in.Kind == identity.AccountRename {
		out.PreviousRevision = in.ExpectedRevision
	}
	return nil
}

// applyAccountChange 按原语分派事务内条件写与后续原子动作。
func applyAccountChange(ctx context.Context, tx *sql.Tx,
	in identity.AccountMutation, out *identity.AccountMutationOutcome) error {
	// 分派只按已登记原语，未知原语不进入任何 SQL 函数。
	// 开户使用既有受管开户函数，SQL 只接收 Argon2id 校验材料。
	switch in.Kind {
	case identity.AccountCreate:
		material, err := identity.HashPassword(in.Password)
		if err != nil {
			return specconst.Wrap(specconst.CodeInvalidParameter, err)
		}
		const provision = `SELECT identity_auth.provision_internal_account($1,$2,$3,$4,$5,$6,$7)`
		if _, err = tx.ExecContext(ctx, provision, in.Tenant, in.EmployeeID, in.AccountID,
			in.Login, material, in.Actor, in.Reason); err != nil {
			return mapAccountError(err)
		}
		// 开户回执只给初始代次与启用状态，不附撤权事实。
		out.AccountID, out.Status = in.AccountID, identity.AccountActive
		out.Revision, out.Generation, out.AuditRecorded = 1, 1, true
		return nil
	case identity.AccountRename:
		return renameAccountInTx(ctx, tx, in, out)
	}
	return changeAccountInTx(ctx, tx, in, out)
}

// renameAccountInTx 只取资料修订结论，不改写密码代次与状态。
// 回执按原命令返回，不用当前账号状态覆盖历史结果。
// 账号标识与员工稳定主体在改名事务中保持不变。
func renameAccountInTx(ctx context.Context, tx *sql.Tx,
	in identity.AccountMutation, out *identity.AccountMutationOutcome) error {
	// 既有函数按 expected_revision 条件写并返回本次原回执。
	const query = `SELECT revision,generation,status FROM identity_auth.update_internal_account
	 ($1,$2,$3,$4,$5,$6,$7)`
	err := tx.QueryRowContext(ctx, query, in.Tenant, in.AccountID, in.ExpectedRevision,
		in.Login, in.Actor, in.Reason, in.Key).
		Scan(&out.Revision, &out.Generation, &out.Status)
	if err != nil {
		return mapAccountError(err)
	}
	out.AccountID, out.AuditRecorded = in.AccountID, true
	return nil
}

// changeAccountInTx 调用既有变更函数并处理重置/解锁/停用的附加事实。
func changeAccountInTx(ctx context.Context, tx *sql.Tx,
	in identity.AccountMutation, out *identity.AccountMutationOutcome) error {
	// 三类状态变更共用 SQL 函数，动作名按既有登记值显式映射。
	// 密码重置须带新校验材料，其余动作只带代次条件与审计字段。
	material, err := accountChangeMaterial(ctx, tx, in)
	if err != nil {
		return err
	}
	// 既有 SQL 函数用 unlocked／disabled 表达状态变更动作，此处显式映射。
	action := in.Kind
	switch in.Kind {
	case identity.AccountUnlock:
		action = "unlocked"
	case identity.AccountDisable:
		action = "disabled"
	}
	const query = `SELECT identity_auth.change_internal_account($1,$2,$3,$4,$5,$6,$7)`
	err = tx.QueryRowContext(ctx, query, in.Tenant, in.AccountID, in.Generation,
		action, material, in.Actor, in.Reason).Scan(&out.Generation)
	if err != nil {
		return mapAccountError(err)
	}
	// 变更函数返回单调递增的密码代次，审计事实由同一函数写入。
	out.AccountID, out.AuditRecorded = in.AccountID, true
	// 各原语的附加事实都在同一事务中完成，不跨连接拼接。
	switch in.Kind {
	case identity.AccountPasswordReset:
		// 代次递增使旧密码、旧会话与旧凭据的网关兑换无法复活。
		out.Status = identity.AccountActive
		out.OldPasswordInvalid, out.GatewayExchangeDenied = true, true
		return revokeAccountSourceSessions(ctx, tx, in, out)
	case identity.AccountUnlock:
		// 解锁不复活禁用终态，事务状态由领域层按 PreviousStatus 复核。
		out.Status = identity.AccountActive
		return nil
	case identity.AccountDisable:
		out.Status = identity.AccountDisabled
		return commitAccountSourceRevocation(ctx, tx, in, out)
	}
	return errAccountLifecycleScope
}

// accountChangeMaterial 为重置生成新的不可逆校验材料，并拒绝旧密码复用。
// 校验材料按既有固定成本 Argon2id 口径生成，不接受存储自报参数。
func accountChangeMaterial(ctx context.Context, tx *sql.Tx,
	in identity.AccountMutation) (any, error) {
	// 非重置动作不带任何密码材料，避免改义为密码轮换。
	if in.Kind != identity.AccountPasswordReset {
		return nil, nil
	}
	// 既有函数先按当前代次读出权威校验材料，再比较新密码是否相同。
	const current = `SELECT identity_auth.current_internal_password_material($1,$2,$3)`
	var existing sql.NullString
	if err := tx.QueryRowContext(ctx, current, in.Tenant, in.AccountID,
		in.Generation).Scan(&existing); err != nil {
		return nil, mapAccountError(err)
	}
	if !existing.Valid {
		return nil, errAccountLifecycleState
	}
	same, err := identity.VerifyPassword(in.Password, existing.String)
	if err != nil || same {
		return nil, specconst.Wrap(specconst.CodeInvalidParameter, err)
	}
	material, err := identity.HashPassword(in.Password)
	if err != nil {
		return nil, specconst.Wrap(specconst.CodeInvalidParameter, err)
	}
	return material, nil
}

// revokeAccountSourceSessions 撤销依赖该账号来源的本地会话与恢复材料。
// 只影响依赖该账号的登录事实，不改员工主体或任务归属。
// 退出、清理与续期路径仍由既有会话生命周期独立核验。
func revokeAccountSourceSessions(ctx context.Context, tx *sql.Tx,
	in identity.AccountMutation, out *identity.AccountMutationOutcome) error {
	// 撤销结论以事务执行成功为准，不用影响行数推定权威性。
	// 只按账号来源与账号标识撤销，不触及员工归因的其他有效授权。
	_, err := tx.ExecContext(ctx, revokeAccountSessions, in.Environment, in.Tenant, in.AccountID)
	if err != nil {
		return specconst.Wrap(specconst.CodeAuthorizationDown, err)
	}
	out.SessionsRevoked = true
	return nil
}

// commitAccountSourceRevocation 提交 binding 来源撤权事实并登记四类拒绝结论。
// 员工全局停用是另一目标类型，本函数不写 employee 目标或扩大撤销范围。
// 撤权事实、审计与发件箱由既有 SQL 函数在同一事务提交。
// 同键重放先核对授权证据，再由函数返回原持久回执。
func commitAccountSourceRevocation(ctx context.Context, tx *sql.Tx,
	in identity.AccountMutation, out *identity.AccountMutationOutcome) error {
	// 撤权回执按环境、租户、可信调用方、审计主体与幂等键唯一派生。
	id := accountReceiptPrefix + deterministicID(in.Environment, in.Tenant,
		accountCaller, in.Actor, in.Key)
	err := tx.QueryRowContext(ctx, submitAccountRevocation, id, in.Environment, in.Tenant,
		accountCaller, identity.AccountSourceRevocationKind, in.AccountID,
		identity.AccountSourceRevocationReason, in.EvidenceRef, in.Actor, in.Key).
		Scan(&out.RevocationID)
	if err != nil {
		return mapRevocationError(err)
	}
	out.RevocationKind = identity.AccountSourceRevocationKind
	if err = revokeAccountSourceSessions(ctx, tx, in, out); err != nil {
		return err
	}
	// 员工全局撤权标记恒为假，避免局部停用被误读成员工停用。
	// 四类消费点按同一事务的权威事实在线复核，不缓存正向许可。
	// 逐次在线核验仍由登录、续期、委托兑换与网关核验入口承担。
	out.LoginDenied, out.RenewalDenied = true, true
	out.DelegationExchangeDenied, out.GatewayVerificationDenied = true, true
	out.EmployeeGlobalRevoked = false
	return nil
}
