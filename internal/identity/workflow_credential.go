package identity

import (
	"context"
	"time"
)

// WorkflowCredentialFact 是凭据读回的最小事实，不包含秘密或可重放的响应正文。
type WorkflowCredentialFact struct {
	ID, Delegation string
	ExpiresAt      time.Time
}

// WorkflowCredentialReceipt 只在兑换成功时返回，禁止记录到日志或提示词。
type WorkflowCredentialReceipt struct {
	WorkflowCredentialFact
	Token string
}

// WorkflowCredentialWriter 仅在事务中以仍有效的原委托为前提登记凭据。
// 同键同参可恢复原短期秘密；新的键不能替代同一委托已经受理的兑换。
type WorkflowCredentialWriter interface {
	RedeemWorkflowCredential(context.Context, WorkflowDelegation, WorkflowNodeEvidence, string) (
		WorkflowCredentialReceipt, error)
}

// WorkflowCredentialReader 校验令牌持有事实，不签发凭据；只读身份不得改写回执。
type WorkflowCredentialReader interface {
	ReadWorkflowCredential(context.Context, WorkflowDelegation, string, string) (WorkflowCredentialFact, error)
}

// WorkflowCredentialExchange 先实时核验再交付事务，持久化不替代 Governance 判定。
type WorkflowCredentialExchange struct {
	admission *WorkflowExchangeAdmission
	writer    WorkflowCredentialWriter
}

func NewWorkflowCredentialExchange(a *WorkflowExchangeAdmission, w WorkflowCredentialWriter) (
	*WorkflowCredentialExchange, error) {
	if a == nil || w == nil {
		return nil, ErrWorkflowNodeInput
	}
	return &WorkflowCredentialExchange{admission: a, writer: w}, nil
}

// Exchange 不接受续签；受理结果未知时调用方必须保持原幂等键。
func (s *WorkflowCredentialExchange) Exchange(ctx context.Context, scope WorkflowNodeScope, ref, key string,
	coordinates WorkflowNodeBinding) (WorkflowCredentialReceipt, error) {
	var none WorkflowCredentialReceipt
	if !idemKey.MatchString(key) {
		return none, ErrWorkflowNodeInput
	}
	if s == nil || ctx.Err() != nil {
		return none, ErrWorkflowNodeUnavailable
	}
	d, proof, err := s.admission.CheckExchange(ctx, scope, ref, coordinates)
	if err != nil {
		return none, err
	}
	// 同时限制外部证据、原委托以及写等待，超时后不交付可能已提交的秘密。
	deadline := minWorkflowTime(d.ExpiresAt, proof.CheckedAt.Add(workflowNodeEvidenceWindow))
	writeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	out, err := s.writer.RedeemWorkflowCredential(writeCtx, d, proof, key)
	if err != nil {
		return none, err
	}
	if writeCtx.Err() != nil || out.Delegation != d.Ref || !runtimeIDs(out.ID) ||
		!runtimeBearer.MatchString(out.Token) || len(out.Token) > 512 ||
		!out.ExpiresAt.After(time.Now()) || out.ExpiresAt.After(d.ExpiresAt) {
		return none, ErrWorkflowNodeUnavailable
	}
	return out, nil
}

func minWorkflowTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// WorkflowCredentialVerification 由已认证网关及可信执行持有者证明驱动。
// 不把验证结果作为跨请求缓存或物理发送准入；网关还须独立完成计量。
type WorkflowCredentialVerification struct {
	delegations WorkflowDelegationReader
	credentials WorkflowCredentialReader
	authority   WorkflowNodeAuthority
}

func NewWorkflowCredentialVerification(d WorkflowDelegationReader, c WorkflowCredentialReader,
	a WorkflowNodeAuthority) (*WorkflowCredentialVerification, error) {
	if d == nil || c == nil || a == nil {
		return nil, ErrWorkflowNodeInput
	}
	return &WorkflowCredentialVerification{delegations: d, credentials: c, authority: a}, nil
}

// Verify 只接受由可信边界解析的原委托引用及持有者作用域，不能从请求正文授予作用域。
// 先证明当前令牌持有并匹配本地记录，再在线核验，返回前复读两个事实。
func (s *WorkflowCredentialVerification) Verify(ctx context.Context, scope WorkflowNodeScope,
	ref, credentialID, token string, coordinates WorkflowNodeBinding) (WorkflowNodeEvidence, error) {
	var none WorkflowNodeEvidence
	if s == nil || ctx.Err() != nil {
		return none, ErrWorkflowNodeUnavailable
	}
	if !runtimeIDs(ref, credentialID) || len(token) > 512 || !runtimeBearer.MatchString(token) ||
		coordinates.Phase != "" || coordinates.Authorization != "" {
		return none, ErrWorkflowNodeInput
	}
	d, err := s.delegations.ReadWorkflowDelegation(ctx, scope, ref)
	if err != nil {
		return none, err
	}
	in, ok := exchangeRequest(scope, d, ref, coordinates)
	if !ok || !d.ExpiresAt.After(time.Now()) {
		return none, ErrWorkflowNodeDenied
	}
	c, err := s.credentials.ReadWorkflowCredential(ctx, d, credentialID, token)
	if err != nil {
		return none, err
	}
	if !matchesWorkflowCredential(c, d, credentialID) {
		return none, ErrWorkflowNodeDenied
	}
	in.Phase, in.Credential, scope.Employee = WorkflowNodeVerify, credentialID, d.Employee
	proof, err := s.authority.AuthorizeWorkflowNode(ctx, scope, in)
	if err != nil {
		return none, err
	}
	if proof.Policy != d.Policy || !proof.matches(scope, in.WorkflowNodeBinding, time.Now()) {
		return none, ErrWorkflowNodeDenied
	}
	if err := s.checkStillCurrent(ctx, scope, d, c, token); err != nil {
		return none, err
	}
	if !proof.matches(scope, in.WorkflowNodeBinding, time.Now()) || ctx.Err() != nil {
		return none, ErrWorkflowNodeUnavailable
	}
	return proof, nil
}

func (s *WorkflowCredentialVerification) checkStillCurrent(ctx context.Context, scope WorkflowNodeScope,
	d WorkflowDelegation, c WorkflowCredentialFact, token string) error {
	after, err := s.delegations.ReadWorkflowDelegation(ctx, scope, d.Ref)
	if err != nil {
		return err
	}
	if after != d {
		return ErrWorkflowNodeDenied
	}
	latest, err := s.credentials.ReadWorkflowCredential(ctx, after, c.ID, token)
	if err != nil {
		return err
	}
	if latest != c || !matchesWorkflowCredential(latest, after, c.ID) {
		return ErrWorkflowNodeDenied
	}
	return nil
}

func matchesWorkflowCredential(c WorkflowCredentialFact, d WorkflowDelegation, id string) bool {
	return c.ID == id && c.Delegation == d.Ref && c.ExpiresAt.After(time.Now()) && !c.ExpiresAt.After(d.ExpiresAt)
}
