package pgstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkerDelegationIssuer 只写 Identity 本域的单模型委托事实。
// 调用方必须先在线核验任务和 Governance 目标权限；此实现不替代该决定。
// 独立网关仍须在线核验，委托回执不是调用许可。
type WorkerDelegationIssuer struct {
	db       *sql.DB
	audience string
	ttl      time.Duration
}

func NewWorkerDelegationIssuer(db *sql.DB, modelAudience string, ttl time.Duration) (*WorkerDelegationIssuer, error) {
	if db == nil || !workerBearerAudience.MatchString(modelAudience) || ttl < time.Second || ttl > 5*time.Minute {
		return nil, identity.WorkerRuntimeFault(500002)
	}
	return &WorkerDelegationIssuer{db, modelAudience, ttl}, nil
}

// IssueWorkerDelegation 每次恢复原键也重验来源、持有者和本域撤权。
// 数据库保留首次分配的引用和截止，不以当前 TTL 或重复授权延长旧委托。
func (s *WorkerDelegationIssuer) IssueWorkerDelegation(
	ctx context.Context, h identity.WorkerHolder, t identity.CurrentWorkerTask, target identity.WorkerTarget,
	d identity.WorkerPolicyDecision, key string,
) (identity.WorkerDelegationReceipt, error) {
	if s == nil || s.db == nil {
		return identity.WorkerDelegationReceipt{}, identity.WorkerRuntimeFault(503002)
	}
	if !validWorkerDelegationInput(h, t, target, d, key) {
		return identity.WorkerDelegationReceipt{}, identity.WorkerRuntimeFault(403001)
	}
	ctx, cancel := context.WithDeadline(ctx, t.Expires)
	defer cancel()
	command, err := newWorkerIssueCommand(h, t, target, d, key, s.audience)
	if err != nil {
		return identity.WorkerDelegationReceipt{}, identity.WorkerRuntimeFault(503002)
	}
	ref, expires, err := s.persist(ctx, h, command)
	if err != nil {
		return identity.WorkerDelegationReceipt{}, workerIssueFault(err)
	}
	if ctx.Err() != nil || !expires.After(time.Now()) {
		return identity.WorkerDelegationReceipt{}, identity.WorkerRuntimeFault(409001)
	}
	return identity.WorkerDelegationReceipt{
		Ref: ref, Subject: "WORKER", Audience: s.audience, Environment: h.Environment,
		Context: identity.WorkerContext{Kind: "TASK", WorkerClaim: t.Fence.WorkerClaim}, Target: target,
		Models: []identity.WorkerRef{t.Model}, Expires: expires, Policy: d.Revision,
	}, nil
}

func validWorkerDelegationInput(
	h identity.WorkerHolder, t identity.CurrentWorkerTask, target identity.WorkerTarget,
	d identity.WorkerPolicyDecision, key string,
) bool {
	if t.Mode != "BACKGROUND" || t.Tenant != h.Tenant || t.Environment != h.Environment ||
		t.Lane != h.Lane || t.Instance != h.Instance || target.Config != t.Fence.Config ||
		target.Kind != "MODEL_GATEWAY" || target.Resources != nil || len(t.MCPResources) != 0 ||
		!t.Expires.After(time.Now()) || !runtimeCommandKey.MatchString(key) ||
		t.Fence.Epoch < 1 || t.Fence.Epoch > 9007199254740991 {
		return false
	}
	for _, value := range []string{h.Tenant, h.Environment, h.Lane, h.Instance, h.Proof, t.Employee, t.Bootstrap,
		t.Fence.Task, t.Fence.Attempt, t.Fence.Claim, d.AuthorizationRef, d.Revision,
		t.Fence.Config.ID, t.Fence.Config.Version, t.Model.ID, t.Model.Version} {
		if !workerBearerAudience.MatchString(value) {
			return false
		}
	}
	return validIssueDigest(t.Fence.Config.Digest) && validIssueDigest(t.Model.Digest) &&
		(t.Project == nil || workerBearerAudience.MatchString(*t.Project))
}

func validIssueDigest(value string) bool {
	if len(value) != 71 || value[:7] != "sha256:" {
		return false
	}
	for _, c := range value[7:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// 命令摘要仅包含稳定输入；续租导致的有效期变化不被误判成换参。
// 决定引用和版本则独立比对，不允许旧命令随策略版本迁移。
type workerIssueCommand struct {
	fact          RuntimeDelegationFact
	key, input    [32]byte
	authorization string
}

func newWorkerIssueCommand(
	h identity.WorkerHolder, t identity.CurrentWorkerTask, target identity.WorkerTarget,
	d identity.WorkerPolicyDecision, key, audience string,
) (workerIssueCommand, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return workerIssueCommand{}, err
	}
	binding := identity.WorkerContext{Kind: "TASK", WorkerClaim: t.Fence.WorkerClaim}
	contextJSON, err := json.Marshal(binding)
	if err != nil {
		return workerIssueCommand{}, err
	}
	configJSON, err := json.Marshal(target.Config)
	if err != nil {
		return workerIssueCommand{}, err
	}
	scopeJSON, err := json.Marshal(map[string]identity.WorkerRef{"model_ref": t.Model})
	if err != nil {
		return workerIssueCommand{}, err
	}
	payload, err := json.Marshal(struct {
		Holder                  identity.WorkerHolder
		Project                 *string
		Employee, Bootstrap     string
		Audience                string
		Context, Config, Target json.RawMessage
	}{h, t.Project, t.Employee, t.Bootstrap, audience, contextJSON, configJSON, scopeJSON})
	if err != nil {
		return workerIssueCommand{}, err
	}
	return workerIssueCommand{
		fact: RuntimeDelegationFact{
			RuntimeBinding: RuntimeBinding{
				Tenant: h.Tenant, Environment: h.Environment, Holder: h.Proof, Audience: audience,
				TargetKind: target.Kind, PolicyRevision: d.Revision,
				Context: contextJSON, Config: configJSON, Target: scopeJSON,
			},
			Ref: "wd-" + hex.EncodeToString(random[:]), Subject: h.Instance, ContextKind: binding.Kind,
			Employee: &t.Employee, ExpiresAt: t.Expires,
		},
		key: sha256.Sum256([]byte("worker-delegation-issue-key:v1:" + key)), input: sha256.Sum256(payload),
		authorization: d.AuthorizationRef,
	}, nil
}

// 共享租户策略锁由来源检验获取，与停用来源使用的独占锁配对。
// 这只排序 Identity 主库事务，不能与 Governance 撤权或网关出站形成原子性。
func (s *WorkerDelegationIssuer) persist(
	ctx context.Context, h identity.WorkerHolder, cmd workerIssueCommand,
) (string, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	if err = checkDelegationLoginOrigin(ctx, tx, cmd.fact); err != nil {
		return "", time.Time{}, err
	}
	limit, err := workerIssueDeadline(ctx, tx, h)
	if err != nil {
		return "", time.Time{}, err
	}
	if limit.Before(cmd.fact.ExpiresAt) {
		cmd.fact.ExpiresAt = limit
	}
	// 按数据库精度向下取整，不因时间编码越过上游截止。
	cmd.fact.ExpiresAt = cmd.fact.ExpiresAt.Truncate(time.Microsecond)
	if err = insertWorkerIssue(ctx, tx, cmd, s.ttl); err != nil {
		return "", time.Time{}, err
	}
	ref, expires, err := readWorkerIssue(ctx, tx, cmd)
	if err != nil {
		return "", time.Time{}, err
	}
	return ref, expires, tx.Commit()
}

// 本签发切片要求已受管租户，拒绝通用存储允许的旧租户路径。
// 持有者状态取主库时点；截止时间同时受证书绑定登记、领取和本地 TTL 限制。
func workerIssueDeadline(ctx context.Context, tx *sql.Tx, h identity.WorkerHolder) (time.Time, error) {
	const query = `SELECT w.expires_at FROM identity_auth.worker_holder w
		JOIN identity_auth.identity_auth_policy p ON p.tenant_id=w.tenant_id
		WHERE (w.tenant_id,w.environment_ref,w.lane_key,w.worker_ref,w.certificate_thumbprint)=($1,$2,$3,$4,$5)
		AND w.revoked_at IS NULL AND w.not_before<=statement_timestamp() AND w.expires_at>statement_timestamp()
		AND NOT pg_is_in_recovery()`
	var limit time.Time
	err := tx.QueryRowContext(ctx, query, h.Tenant, h.Environment, h.Lane, h.Instance, h.Proof).Scan(&limit)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, errRuntimeFactDenied
	}
	return limit, err
}

// 部分唯一索引负责串行化同键并发；不会覆盖先提交的引用、授权证据或有效期。
func insertWorkerIssue(ctx context.Context, tx *sql.Tx, cmd workerIssueCommand, ttl time.Duration) error {
	f := cmd.fact
	const query = `WITH deadline AS (
		SELECT LEAST($14::timestamptz,statement_timestamp()+make_interval(secs=>$15)) AS expires_at
	) INSERT INTO identity_auth.runtime_delegation
		(tenant_id,environment_ref,delegation_ref,execution_subject_ref,holder_ref,employee_id,
		context_kind,execution_context,effective_runtime_config_ref,audience,target_kind,target_scope,
		policy_revision,expires_at,issue_key_digest,issue_input_digest,issue_authorization_ref)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12::jsonb,$13,
			expires_at,$16,$17,$18 FROM deadline WHERE expires_at>clock_timestamp()
		ON CONFLICT (tenant_id,environment_ref,execution_subject_ref,issue_key_digest)
		WHERE issue_key_digest IS NOT NULL DO NOTHING`
	_, err := tx.ExecContext(ctx, query, f.Tenant, f.Environment, f.Ref, f.Subject, f.Holder, f.Employee,
		f.ContextKind, string(f.Context), string(f.Config), f.Audience, f.TargetKind, string(f.Target),
		f.PolicyRevision, f.ExpiresAt, ttl.Seconds(), cmd.key[:], cmd.input[:], cmd.authorization)
	return err
}

// 读取分为不同结果，但不同持有者、原授权不能复核或已撤权时一律不披露引用。
func readWorkerIssue(ctx context.Context, tx *sql.Tx, cmd workerIssueCommand) (string, time.Time, error) {
	f := cmd.fact
	const query = `SELECT d.delegation_ref,d.expires_at,d.holder_ref=$5,d.issue_input_digest=$6,
		(d.policy_revision,d.issue_authorization_ref)=($7,$8),
		NOT EXISTS (SELECT 1 FROM identity_auth.runtime_revocation r
			WHERE (r.tenant_id,r.environment_ref,r.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref)
			AND r.credential_id IS NULL),d.expires_at>statement_timestamp() AND d.expires_at<=$9
		FROM identity_auth.runtime_delegation d
		WHERE (d.tenant_id,d.environment_ref,d.execution_subject_ref,d.issue_key_digest)=($1,$2,$3,$4)`
	var ref string
	var expires time.Time
	var holder, exact, evidence, active, within bool
	err := tx.QueryRowContext(ctx, query, f.Tenant, f.Environment, f.Subject, cmd.key[:], f.Holder,
		cmd.input[:], f.PolicyRevision, cmd.authorization, f.ExpiresAt).Scan(
		&ref, &expires, &holder, &exact, &evidence, &active, &within)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", time.Time{}, identity.WorkerRuntimeFault(409001)
	case err != nil:
		return "", time.Time{}, err
	case !holder || !active:
		return "", time.Time{}, errRuntimeFactDenied
	case !exact:
		return "", time.Time{}, identity.WorkerRuntimeFault(409002)
	case !evidence:
		return "", time.Time{}, errRuntimeFactDenied
	case !within:
		return "", time.Time{}, identity.WorkerRuntimeFault(409001)
	default:
		return ref, expires, nil
	}
}

func workerIssueFault(err error) error {
	var fault identity.WorkerRuntimeFault
	switch {
	case errors.As(err, &fault):
		return fault
	case errors.Is(err, errRuntimeFactDenied):
		return identity.WorkerRuntimeFault(403001)
	case errors.Is(err, context.DeadlineExceeded):
		return identity.WorkerRuntimeFault(504001)
	default:
		return identity.WorkerRuntimeFault(503002)
	}
}

var _ identity.WorkerDelegationIssuer = (*WorkerDelegationIssuer)(nil)
