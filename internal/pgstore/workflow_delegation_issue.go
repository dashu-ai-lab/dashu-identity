package pgstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkflowDelegationIssues 只管理 WORKFLOW 签发事实，不负责认证、兑换或网关准入。
// 不删除过期行：其原命令与调用约束仍用于拒绝换键；清理须先设计等价墓碑。
type WorkflowDelegationIssues struct {
	db  *sql.DB
	ttl time.Duration
}

func NewWorkflowDelegationIssues(db *sql.DB, ttl time.Duration) (*WorkflowDelegationIssues, error) {
	if db == nil || ttl < time.Second || ttl > 30*time.Second || ttl%time.Millisecond != 0 {
		return nil, identity.ErrWorkflowNodeInput
	}
	return &WorkflowDelegationIssues{db: db, ttl: ttl}, nil
}

// PersistWorkflowDelegation 用主库时间判定短委托及证据时效。同键竞争由唯一约束排序。
// 只有提交成功才返回引用；提交结果未知不代表未签发，后续查询必须保留原键。
func (s *WorkflowDelegationIssues) PersistWorkflowDelegation(ctx context.Context, tenant, key string,
	e identity.WorkflowNodeEvidence) (identity.WorkflowDelegation, error) {
	if s == nil || s.db == nil || ctx.Err() != nil || tenant == "" || key == "" ||
		e.Phase != identity.WorkflowNodeIssue || e.CheckedAt.IsZero() {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	body, err := json.Marshal(e.WorkflowNodeBinding)
	if err != nil {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	defer tx.Rollback()
	if err := scopeWorkflowIssue(ctx, tx, tenant, e.Environment, e.Holder); err != nil {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	if err := s.insert(ctx, tx, tenant, key, e, body); err != nil {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	out, err := s.read(ctx, tx, tenant, key, e)
	if err != nil {
		return identity.WorkflowDelegation{}, err
	}
	if tx.Commit() != nil {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	return out, nil
}

// SET LOCAL 的等价操作限于当前事务，不向连接池的下一个请求泄露对象范围。
func scopeWorkflowIssue(ctx context.Context, tx *sql.Tx, tenant, environment, holder string) error {
	const q = `SELECT set_config('identity.workflow_tenant',$1,true),
		set_config('identity.workflow_environment',$2,true),set_config('identity.workflow_holder',$3,true)
		WHERE NOT pg_is_in_recovery()`
	var gotTenant, gotEnvironment, gotHolder string
	return tx.QueryRowContext(ctx, q, tenant, environment, holder).Scan(&gotTenant, &gotEnvironment, &gotHolder)
}

// 冲突不更新任何列。不同命令键撞同一调用意图时，后续回读找不到该键并拒绝。
// 首次期限以数据库时间和原证据时刻较早者为基准，不把未来漂移兑换成额外时长。
func (s *WorkflowDelegationIssues) insert(ctx context.Context, tx *sql.Tx, tenant, key string,
	e identity.WorkflowNodeEvidence, body []byte) error {
	const q = `WITH stamp AS (SELECT clock_timestamp() AS at)
		INSERT INTO public.identity_workflow_delegation_issues
		(tenant,environment,holder,command_key,delegation_ref,run_id,node_execution_id,execution_epoch,
		 invocation_id,employee_id,audience,policy_revision,binding,expires_at)
		SELECT $1,$2,$3,$4,$5,$6::uuid,$7::uuid,$8::text::bigint,$9,$10,$11,$12,$13::jsonb,
		       LEAST(at,$14::timestamptz)+($15::bigint*interval '1 millisecond')
		FROM stamp WHERE $14 BETWEEN at-interval '5 seconds' AND at+interval '5 seconds'
		AND LEAST(at,$14)+($15::bigint*interval '1 millisecond') > at
		ON CONFLICT DO NOTHING`
	_, err := tx.ExecContext(ctx, q, tenant, e.Environment, e.Holder, key, "wfd-"+rand.Text(),
		e.Run, e.Node, e.Epoch, e.Invocation, e.Employee, e.Audience, e.Policy, body,
		e.CheckedAt, s.ttl.Milliseconds())
	return err
}

// Read Committed 下此语句在竞争插入结束后获取新快照，并用新数据库时刻复核过期。
// 归因或绑定变更属于异参，策略修订变化属于原委托不再当前；两者均不返回引用。
func (s *WorkflowDelegationIssues) read(ctx context.Context, tx *sql.Tx, tenant, key string,
	e identity.WorkflowNodeEvidence) (identity.WorkflowDelegation, error) {
	const q = `WITH stamp AS (SELECT clock_timestamp() AS at)
		SELECT d.delegation_ref,d.employee_id,d.audience,d.policy_revision,d.binding,d.expires_at,stamp.at
		FROM stamp LEFT JOIN public.identity_workflow_delegation_issues d
		ON (d.tenant,d.environment,d.holder,d.command_key)=($1,$2,$3,$4)`
	var ref, employee, audience, policy sql.NullString
	var raw []byte
	var expires sql.NullTime
	var now time.Time
	err := tx.QueryRowContext(ctx, q, tenant, e.Environment, e.Holder, key).
		Scan(&ref, &employee, &audience, &policy, &raw, &expires, &now)
	if err != nil || e.CheckedAt.Before(now.Add(-5*time.Second)) || e.CheckedAt.After(now.Add(5*time.Second)) {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	if !ref.Valid {
		if !e.CheckedAt.Add(s.ttl).After(now) {
			return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
		}
		return identity.WorkflowDelegation{}, identity.ErrWorkflowDelegationConflict
	}
	var binding identity.WorkflowNodeBinding
	if err := json.Unmarshal(raw, &binding); err != nil || !expires.Valid {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	if binding != e.WorkflowNodeBinding || employee.String != e.Employee || audience.String != e.Audience {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowDelegationConflict
	}
	if policy.String != e.Policy || !expires.Time.After(now) {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowDelegationExpired
	}
	return identity.WorkflowDelegation{Ref: ref.String, Tenant: tenant, Environment: e.Environment,
		Holder: e.Holder, Employee: employee.String, Audience: audience.String, Policy: policy.String,
		Binding: binding, ExpiresAt: expires.Time}, nil
}

var _ identity.WorkflowDelegationStore = (*WorkflowDelegationIssues)(nil)
