package pgstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkflowDelegationReads 只读已签发的原事实，连接身份不需看到命令键或写入委托。
type WorkflowDelegationReads struct{ db *sql.DB }

func NewWorkflowDelegationReads(db *sql.DB) (*WorkflowDelegationReads, error) {
	if db == nil {
		return nil, identity.ErrWorkflowNodeInput
	}
	return &WorkflowDelegationReads{db: db}, nil
}

// ReadWorkflowDelegation 使用持有者及租户环境限定主库点查；错范围等同于找不到。
// 数据库时钟判断到期。只读事务在返回前结束，调用方不持事务等待 Governance。
func (s *WorkflowDelegationReads) ReadWorkflowDelegation(ctx context.Context, scope identity.WorkflowNodeScope,
	ref string) (identity.WorkflowDelegation, error) {
	var none identity.WorkflowDelegation
	if s == nil || s.db == nil || ctx.Err() != nil {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelReadCommitted})
	if err != nil {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	defer tx.Rollback()
	if err := scopeWorkflowIssue(ctx, tx, scope.Tenant, scope.Environment, scope.Holder); err != nil {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	out, err := selectWorkflowDelegation(ctx, tx, scope, ref)
	if err != nil {
		return none, err
	}
	if tx.Commit() != nil {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	return out, nil
}

func selectWorkflowDelegation(ctx context.Context, tx *sql.Tx, scope identity.WorkflowNodeScope,
	ref string) (identity.WorkflowDelegation, error) {
	const q = `SELECT delegation_ref,tenant,environment,holder,audience,employee_id,policy_revision,
		binding,expires_at,clock_timestamp() FROM public.identity_workflow_delegation_issues
		WHERE (tenant,environment,holder,delegation_ref)=($1,$2,$3,$4)`
	var d identity.WorkflowDelegation
	var raw []byte
	var now time.Time
	err := tx.QueryRowContext(ctx, q, scope.Tenant, scope.Environment, scope.Holder, ref).
		Scan(&d.Ref, &d.Tenant, &d.Environment, &d.Holder, &d.Audience, &d.Employee, &d.Policy,
			&raw, &d.ExpiresAt, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeDenied
	}
	if err != nil || json.Unmarshal(raw, &d.Binding) != nil {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeUnavailable
	}
	if d.Audience != scope.Audience || (scope.Employee != "" && d.Employee != scope.Employee) {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowNodeDenied
	}
	if !d.ExpiresAt.After(now) {
		return identity.WorkflowDelegation{}, identity.ErrWorkflowDelegationExpired
	}
	return d, nil
}

var _ identity.WorkflowDelegationReader = (*WorkflowDelegationReads)(nil)
