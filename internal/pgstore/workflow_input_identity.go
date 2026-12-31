package pgstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkflowInputIdentity 只持有限权读取连接。可信部署方独立登记证书和短期凭据，
// 不允许 Engine 自登记，也不从 Worker 表或员工会话衍生服务身份。
type WorkflowInputIdentity struct{ DB *sql.DB }

// VerifyWorkflowInput 将摘要、证书和当前持有者放在同一个主库查询内。
// 数据库时钟同时约束两份有效期；撤销任意一份即拒绝，不读副本、不缓存。
// 错证明与未知凭据统一拒绝，避免泄露其他持有者的状态。
func (s WorkflowInputIdentity) VerifyWorkflowInput(ctx context.Context, token, proof string) (
	identity.WorkflowInputFact, error) {
	var fact identity.WorkflowInputFact
	digest, ok := identity.WorkflowInputDigest(token)
	if !ok || !identity.ValidWorkflowInputProof(proof) {
		return fact, identity.ErrWorkflowNodeDenied
	}
	if s.DB == nil || ctx.Err() != nil {
		return fact, identity.ErrWorkflowNodeUnavailable
	}
	const query = `SELECT h.tenant_id,h.environment_ref,h.engine_ref,h.certificate_thumbprint,
 LEAST(h.expires_at,b.expires_at), NOT pg_is_in_recovery(),
 h.revoked_at IS NULL AND b.revoked_at IS NULL
 AND GREATEST(h.not_before,b.not_before)<=statement_timestamp()
 AND LEAST(h.expires_at,b.expires_at)>statement_timestamp()
 AND b.not_before>=h.not_before AND b.expires_at<=h.expires_at
 FROM identity_auth.workflow_input_bearer b
 JOIN identity_auth.workflow_input_holder h USING (certificate_thumbprint)
 WHERE b.token_digest=$1 AND h.certificate_thumbprint=$2`
	var primary, active bool
	err := s.DB.QueryRowContext(ctx, query, digest[:], proof).Scan(
		&fact.Tenant, &fact.Environment, &fact.Holder, &fact.Proof, &fact.Expires, &primary, &active)
	// 不向上游暴露 SQL、原始凭据或内部主体信息；错误时返回零值而非部分事实。
	if errors.Is(err, sql.ErrNoRows) {
		return identity.WorkflowInputFact{}, identity.ErrWorkflowNodeDenied
	}
	if err != nil || !primary || ctx.Err() != nil {
		return identity.WorkflowInputFact{}, identity.ErrWorkflowNodeUnavailable
	}
	if !active {
		return identity.WorkflowInputFact{}, identity.ErrWorkflowNodeDenied
	}
	fact.Audience = identity.WorkflowInputAudience
	return fact, nil
}

var _ identity.WorkflowInputIdentity = WorkflowInputIdentity{}
