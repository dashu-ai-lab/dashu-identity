package pgstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkflowCredentials 使用专用恢复密钥。生产必须分别传入签发与只读数据库角色。
// 密钥只能留在 Identity；所有在线副本共享相同版本的密钥，不传给 Engine 或网关。
type WorkflowCredentials struct {
	db  *sql.DB
	box cipher.AEAD
	ttl time.Duration
}

func NewWorkflowCredentials(db *sql.DB, recoveryKey []byte, ttl time.Duration) (*WorkflowCredentials, error) {
	if db == nil || len(recoveryKey) != 32 || ttl < time.Second || ttl > 30*time.Second {
		return nil, identity.ErrWorkflowNodeInput
	}
	block, err := aes.NewCipher(recoveryKey)
	if err != nil {
		return nil, identity.ErrWorkflowNodeInput
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, identity.ErrWorkflowNodeInput
	}
	return &WorkflowCredentials{db: db, box: box, ttl: ttl}, nil
}

// RedeemWorkflowCredential 在已核对证据的时窗内登记。事务不出站，提交前不释放秘密。
// 同一个委托或作用域命令键只能登记一个结果；密钥变化只会关闭恢复，不会重发。
func (s *WorkflowCredentials) RedeemWorkflowCredential(ctx context.Context, d identity.WorkflowDelegation,
	e identity.WorkflowNodeEvidence, key string) (identity.WorkflowCredentialReceipt, error) {
	var none identity.WorkflowCredentialReceipt
	if s == nil || ctx.Err() != nil || !workflowExchangeEvidence(d, e) || !runtimeCommandKey.MatchString(key) {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	tx, err := s.begin(ctx, d, false)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	now, err := confirmedWorkflowDelegation(ctx, tx, d)
	if err != nil {
		return none, err
	}
	if !currentWorkflowExchangeProof(e, now) {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	if !d.ExpiresAt.After(now) {
		return none, identity.ErrWorkflowDelegationExpired
	}
	keyDigest := sha256.Sum256([]byte("workflow-exchange/v1:" + key))
	if err := s.insertWorkflowCredential(ctx, tx, d, now, keyDigest); err != nil {
		return none, err
	}
	row, err := loadWorkflowCredential(ctx, tx, d, "", keyDigest[:])
	if err != nil {
		return none, err
	}
	if row.fact.Delegation != d.Ref {
		return none, identity.ErrWorkflowDelegationConflict
	}
	now, err = confirmedWorkflowDelegation(ctx, tx, d)
	if err != nil {
		return none, err
	}
	if !currentWorkflowExchangeProof(e, now) || !row.fact.ExpiresAt.After(now) ||
		row.fact.ExpiresAt.After(d.ExpiresAt) {
		return none, identity.ErrWorkflowDelegationExpired
	}
	plain, err := s.open(d, row)
	if err != nil {
		return none, err
	}
	defer clear(plain)
	if tx.Commit() != nil || ctx.Err() != nil || !row.fact.ExpiresAt.After(time.Now()) {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	return identity.WorkflowCredentialReceipt{WorkflowCredentialFact: row.fact, Token: string(plain)}, nil
}

// 比较原节点全部坐标、原归因与策略。PostgreSQL 适配层不接受某个节点的证据替代另一节点。
func workflowExchangeEvidence(d identity.WorkflowDelegation, e identity.WorkflowNodeEvidence) bool {
	b := d.Binding
	b.Phase = identity.WorkflowNodeExchange
	return d.Binding.Phase == identity.WorkflowNodeIssue && e.WorkflowNodeBinding == b &&
		e.Holder == d.Holder && e.Employee == d.Employee && e.Environment == d.Environment &&
		e.Audience == d.Audience && e.Policy == d.Policy
}

func currentWorkflowExchangeProof(e identity.WorkflowNodeEvidence, now time.Time) bool {
	return !e.CheckedAt.IsZero() && !e.CheckedAt.Before(now.Add(-5*time.Second)) &&
		!e.CheckedAt.After(now.Add(5*time.Second))
}

func (s *WorkflowCredentials) begin(ctx context.Context, d identity.WorkflowDelegation,
	readOnly bool) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly, Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, identity.ErrWorkflowNodeUnavailable
	}
	if err := scopeWorkflowIssue(ctx, tx, d.Tenant, d.Environment, d.Holder); err != nil {
		_ = tx.Rollback()
		return nil, identity.ErrWorkflowNodeUnavailable
	}
	return tx, nil
}

// 主库先取当前原委托，再取数据库时间；不可移植的 DB 时间语义不交给请求正文决定。
func confirmedWorkflowDelegation(ctx context.Context, tx *sql.Tx, d identity.WorkflowDelegation) (time.Time, error) {
	scope := identity.WorkflowNodeScope{Tenant: d.Tenant, Environment: d.Environment, Holder: d.Holder,
		Audience: d.Audience, Employee: d.Employee}
	current, err := selectWorkflowDelegation(ctx, tx, scope, d.Ref)
	if err != nil {
		return time.Time{}, err
	}
	if current != d {
		return time.Time{}, identity.ErrWorkflowNodeDenied
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, identity.ErrWorkflowNodeUnavailable
	}
	return now, nil
}

// 仅计划一个短生命凭据，期限向下取到 PostgreSQL 微秒精度，不扩大委托期限。
func (s *WorkflowCredentials) insertWorkflowCredential(ctx context.Context, tx *sql.Tx, d identity.WorkflowDelegation,
	now time.Time, key [32]byte) error {
	expiry := now.Add(s.ttl)
	if d.ExpiresAt.Before(expiry) {
		expiry = d.ExpiresAt
	}
	fact := identity.WorkflowCredentialFact{ID: "wfcred_" + rand.Text(), Delegation: d.Ref,
		ExpiresAt: expiry.UTC().Truncate(time.Microsecond)}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return identity.ErrWorkflowNodeUnavailable
	}
	token := base64.RawURLEncoding.AppendEncode([]byte("wft1."+fact.ID+"."), secret[:])
	clear(secret[:])
	defer clear(token)
	sealed := s.box.Seal(nil, nil, token, workflowCredentialAAD(d, fact))
	const q = `INSERT INTO public.identity_workflow_credential_exchanges
		(tenant,environment,holder,delegation_ref,credential_id,command_digest,recovery_ciphertext,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`
	if _, err := tx.ExecContext(ctx, q, d.Tenant, d.Environment, d.Holder, d.Ref,
		fact.ID, key[:], sealed, fact.ExpiresAt); err != nil {
		return identity.ErrWorkflowNodeUnavailable
	}
	return nil
}

type workflowCredentialRow struct {
	fact   identity.WorkflowCredentialFact
	sealed []byte
}

// 两个静态查询分别服务命令恢复与只读核验；核验身份不需要命令摘要列权限。
func loadWorkflowCredential(ctx context.Context, tx *sql.Tx, d identity.WorkflowDelegation,
	id string, key []byte) (workflowCredentialRow, error) {
	const prefix = `SELECT credential_id,delegation_ref,expires_at,recovery_ciphertext
		FROM public.identity_workflow_credential_exchanges WHERE (tenant,environment,holder)=($1,$2,$3)`
	var row workflowCredentialRow
	var query *sql.Row
	if id == "" {
		query = tx.QueryRowContext(ctx, prefix+` AND command_digest=$4`, d.Tenant, d.Environment, d.Holder, key)
	} else {
		query = tx.QueryRowContext(ctx, prefix+` AND credential_id=$4 AND delegation_ref=$5`,
			d.Tenant, d.Environment, d.Holder, id, d.Ref)
	}
	err := query.Scan(&row.fact.ID, &row.fact.Delegation, &row.fact.ExpiresAt, &row.sealed)
	if errors.Is(err, sql.ErrNoRows) {
		if id == "" {
			return workflowCredentialRow{}, identity.ErrWorkflowDelegationConflict
		}
		return workflowCredentialRow{}, identity.ErrWorkflowNodeDenied
	}
	if err != nil {
		return workflowCredentialRow{}, identity.ErrWorkflowNodeUnavailable
	}
	return row, nil
}

// 认证附加数据绑定用途及原记录，迁移或轮换密钥时不能串用另一工作负载的恢复材料。
func workflowCredentialAAD(d identity.WorkflowDelegation, f identity.WorkflowCredentialFact) []byte {
	parts := []string{"workflow-credential-recovery/v1", d.Tenant, d.Environment, d.Holder, d.Audience,
		d.Ref, d.Policy, f.ID, f.ExpiresAt.UTC().Format(time.RFC3339Nano)}
	data, _ := json.Marshal(parts)
	return data
}

func (s *WorkflowCredentials) open(d identity.WorkflowDelegation, row workflowCredentialRow) ([]byte, error) {
	plain, err := s.box.Open(nil, nil, row.sealed, workflowCredentialAAD(d, row.fact))
	if err != nil {
		return nil, identity.ErrWorkflowNodeUnavailable
	}
	return plain, nil
}

// ReadWorkflowCredential 读取限权事实并在 Identity 内核对不透明秘密；ID 本身不是持有证明。
func (s *WorkflowCredentials) ReadWorkflowCredential(ctx context.Context, d identity.WorkflowDelegation,
	id, token string) (identity.WorkflowCredentialFact, error) {
	var none identity.WorkflowCredentialFact
	if s == nil || ctx.Err() != nil || id == "" || len(token) > 512 {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	tx, err := s.begin(ctx, d, true)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	row, err := loadWorkflowCredential(ctx, tx, d, id, nil)
	if err != nil {
		return none, err
	}
	now, err := confirmedWorkflowDelegation(ctx, tx, d)
	if err != nil {
		return none, err
	}
	if !row.fact.ExpiresAt.After(now) || row.fact.ExpiresAt.After(d.ExpiresAt) {
		return none, identity.ErrWorkflowDelegationExpired
	}
	plain, err := s.open(d, row)
	if err != nil {
		return none, err
	}
	defer clear(plain)
	if subtle.ConstantTimeCompare(plain, []byte(token)) != 1 {
		return none, identity.ErrWorkflowNodeDenied
	}
	if tx.Commit() != nil || ctx.Err() != nil || !row.fact.ExpiresAt.After(time.Now()) {
		return none, identity.ErrWorkflowNodeUnavailable
	}
	return row.fact, nil
}

var _ identity.WorkflowCredentialWriter = (*WorkflowCredentials)(nil)
var _ identity.WorkflowCredentialReader = (*WorkflowCredentials)(nil)
