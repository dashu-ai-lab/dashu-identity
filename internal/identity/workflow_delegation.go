package identity

import (
	"context"
	"errors"
	"time"
)

var (
	ErrWorkflowDelegationConflict = errors.New("workflow delegation command conflict")
	ErrWorkflowDelegationExpired  = errors.New("workflow delegation no longer current")
)

// WorkflowDelegation 固化原调用与归因。引用不是网关凭据，不能单独兑换或发送。
// 后续兑换和核验应以这些坐标为准，不从客户端接受替换值。
type WorkflowDelegation struct {
	Ref, Tenant, Environment, Holder, Audience, Employee, Policy string
	Binding                                                      WorkflowNodeBinding
	ExpiresAt                                                    time.Time
}

// WorkflowDelegationStore 原子登记或回读同一命令。返回原期限，不得覆盖原记录。
// 上层提供已核对的阶段证据；存储须另用主库时钟判断证据及原记录是否仍有效。
type WorkflowDelegationStore interface {
	PersistWorkflowDelegation(context.Context, string, string, WorkflowNodeEvidence) (WorkflowDelegation, error)
}

// WorkflowDelegationReader 从当前主库按作用域读原委托。未命中不得泄露其他执行主体的记录。
// 用于兑换前后复查，不是签发能力，也不能接受调用者自报的员工归因。
type WorkflowDelegationReader interface {
	ReadWorkflowDelegation(context.Context, WorkflowNodeScope, string) (WorkflowDelegation, error)
}

// WorkflowExchangeAdmission 只提供兑换前检查，不生成令牌或记录兑换回执。
// 后续写入端仍须以原委托和本次线上证据为条件，在事务中限制过期及重复兑换。
type WorkflowExchangeAdmission struct {
	reader    WorkflowDelegationReader
	authority WorkflowNodeAuthority
	now       func() time.Time
}

func NewWorkflowExchangeAdmission(r WorkflowDelegationReader, a WorkflowNodeAuthority) (
	*WorkflowExchangeAdmission, error) {
	if r == nil || a == nil {
		return nil, ErrWorkflowNodeInput
	}
	return &WorkflowExchangeAdmission{reader: r, authority: a, now: time.Now}, nil
}

// CheckExchange 拒绝替换原授权。请求只提供节点及目标；授权引用和员工从原委托取回。
// 在线核验后再次读主库，不把在检查期间过期或改变的记录交给后续签发端。
func (s *WorkflowExchangeAdmission) CheckExchange(ctx context.Context, scope WorkflowNodeScope,
	ref string, coordinates WorkflowNodeBinding) (WorkflowDelegation, WorkflowNodeEvidence, error) {
	var none WorkflowDelegation
	var noEvidence WorkflowNodeEvidence
	if coordinates.Authorization != "" || coordinates.Phase != "" || !runtimeIDs(ref) {
		return none, noEvidence, ErrWorkflowNodeInput
	}
	if s == nil || ctx.Err() != nil {
		return none, noEvidence, ErrWorkflowNodeUnavailable
	}
	before, err := s.reader.ReadWorkflowDelegation(ctx, scope, ref)
	if err != nil {
		return none, noEvidence, err
	}
	request, ok := exchangeRequest(scope, before, ref, coordinates)
	if !ok {
		return none, noEvidence, ErrWorkflowNodeDenied
	}
	if !before.ExpiresAt.After(s.now()) {
		return none, noEvidence, ErrWorkflowDelegationExpired
	}
	scope.Employee = before.Employee
	e, err := s.authority.AuthorizeWorkflowNode(ctx, scope, request)
	if err != nil {
		return none, noEvidence, err
	}
	if !e.matches(scope, request.WorkflowNodeBinding, s.now()) {
		return none, noEvidence, ErrWorkflowNodeUnavailable
	}
	after, err := s.reader.ReadWorkflowDelegation(ctx, scope, ref)
	if err != nil {
		return none, noEvidence, err
	}
	if after != before || e.Policy != before.Policy || !before.ExpiresAt.After(s.now()) {
		return none, noEvidence, ErrWorkflowDelegationExpired
	}
	if ctx.Err() != nil || !e.matches(scope, request.WorkflowNodeBinding, s.now()) {
		return none, noEvidence, ErrWorkflowNodeUnavailable
	}
	return before, e, nil
}

// 精确比较包含工具、动作和纪元；只在比较后改成治理 EXCHANGE 阶段的请求。
func exchangeRequest(s WorkflowNodeScope, d WorkflowDelegation, ref string,
	coordinates WorkflowNodeBinding) (WorkflowNodeRequest, bool) {
	if d.Ref != ref || d.Tenant != s.Tenant || d.Environment != s.Environment ||
		d.Holder != s.Holder || d.Audience != s.Audience || (s.Employee != "" && s.Employee != d.Employee) {
		return WorkflowNodeRequest{}, false
	}
	coordinates.Phase, coordinates.Authorization = WorkflowNodeIssue, d.Binding.Authorization
	if coordinates != d.Binding {
		return WorkflowNodeRequest{}, false
	}
	coordinates.Phase, s.Employee = WorkflowNodeExchange, d.Employee
	in := WorkflowNodeRequest{WorkflowNodeBinding: coordinates, Delegation: ref}
	return in, in.valid(s)
}

// WorkflowDelegationIssuer 先在线核对 ISSUE，再交给本域存储；出站调用不纳入写事务。
// 该用例只供已认证 Engine 接入，不处理 HTTP 认证，也不签发实际网关令牌。
type WorkflowDelegationIssuer struct {
	authority WorkflowNodeAuthority
	store     WorkflowDelegationStore
	now       func() time.Time
}

func NewWorkflowDelegationIssuer(a WorkflowNodeAuthority, store WorkflowDelegationStore) (
	*WorkflowDelegationIssuer, error) {
	if a == nil || store == nil {
		return nil, ErrWorkflowNodeInput
	}
	return &WorkflowDelegationIssuer{authority: a, store: store, now: time.Now}, nil
}

// Issue 包括同键重放在内均重做在线验权。超时不更换命令键，也不返回未确认的引用。
// 策略修订漂移时拒绝旧委托，避免用当前放行覆盖原凭据约束。
func (s *WorkflowDelegationIssuer) Issue(ctx context.Context, scope WorkflowNodeScope,
	in WorkflowNodeRequest, key string) (WorkflowDelegation, error) {
	if in.Phase != WorkflowNodeIssue || !in.valid(scope) || !idemKey.MatchString(key) {
		return WorkflowDelegation{}, ErrWorkflowNodeInput
	}
	if s == nil || ctx.Err() != nil {
		return WorkflowDelegation{}, ErrWorkflowNodeUnavailable
	}
	evidence, err := s.authority.AuthorizeWorkflowNode(ctx, scope, in)
	if err != nil {
		return WorkflowDelegation{}, err
	}
	if !evidence.matches(scope, in.WorkflowNodeBinding, s.now()) || ctx.Err() != nil {
		return WorkflowDelegation{}, ErrWorkflowNodeUnavailable
	}
	// 唯一键等待也计入证据时窗；被占用的连接不能把旧判定延长到新事务。
	writeCtx, cancel := context.WithDeadline(ctx, evidence.CheckedAt.Add(workflowNodeEvidenceWindow))
	defer cancel()
	out, err := s.store.PersistWorkflowDelegation(writeCtx, scope.Tenant, key, evidence)
	if err != nil {
		return WorkflowDelegation{}, err
	}
	if !out.matches(scope.Tenant, evidence) || writeCtx.Err() != nil {
		return WorkflowDelegation{}, ErrWorkflowNodeUnavailable
	}
	if !out.ExpiresAt.After(s.now()) {
		return WorkflowDelegation{}, ErrWorkflowDelegationExpired
	}
	return out, nil
}

// matches 校验原记录归因及策略修订；不得只凭同一运行编号回读委托。
func (d WorkflowDelegation) matches(tenant string, e WorkflowNodeEvidence) bool {
	return runtimeIDs(d.Ref) && d.Tenant == tenant && d.Environment == e.Environment &&
		d.Holder == e.Holder && d.Audience == e.Audience && d.Employee == e.Employee &&
		d.Policy == e.Policy && d.Binding == e.WorkflowNodeBinding
}
