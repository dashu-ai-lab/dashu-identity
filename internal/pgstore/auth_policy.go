package pgstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// AuthPolicyTransition owns the tenant and connection authority and the live
// enforcement transition. It must verify that the tenant exists and that the
// chosen methods and directory are deployable within that tenant. Before
// returning success it must invalidate affected sessions and delegations (or
// advance a generation checked by every consumer) in this same transaction.
// It must not commit the transaction or perform irreversible external effects.
// previous is zero-valued for the initial revision.
type AuthPolicyTransition func(ctx context.Context, tx *sql.Tx, previous, next identity.AuthPolicy) error

type AuthPolicies struct {
	db         *sql.DB
	transition AuthPolicyTransition
}

func NewAuthPolicies(db *sql.DB, transition AuthPolicyTransition) (*AuthPolicies, error) {
	if db == nil || transition == nil {
		return nil, identity.ErrPolicyUnavailable
	}
	return &AuthPolicies{db: db, transition: transition}, nil
}

var _ identity.AuthPolicyBackend = (*AuthPolicies)(nil)
var policyIdentity = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
var policyKey = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

type policyQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readAuthPolicy(ctx context.Context, q policyQueryer, tenant string) (identity.AuthPolicy, error) {
	var p identity.AuthPolicy
	var methods []byte
	err := q.QueryRowContext(ctx, `SELECT p.tenant_id, p.revision, p.allow_multi_source, p.directory_source, p.enrollment_mode,
		COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('method', m.method, 'connection_id', m.connection_id)) ORDER BY m.method)
			FROM identity_auth.identity_auth_policy_method m WHERE m.tenant_id=p.tenant_id AND m.enabled), '[]'::jsonb)
		FROM identity_auth.identity_auth_policy p WHERE p.tenant_id=$1`, tenant).
		Scan(&p.Tenant, &p.Revision, &p.AllowMultiSource, &p.DirectorySource, &p.EnrollmentMode, &methods)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.AuthPolicy{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.AuthPolicy{}, err
	}
	if err = json.Unmarshal(methods, &p.Methods); err != nil {
		return identity.AuthPolicy{}, err
	}
	return p, nil
}

func (s *AuthPolicies) GetAuthPolicy(ctx context.Context, tenant string) (identity.AuthPolicy, error) {
	if !policyIdentity.MatchString(tenant) {
		return identity.AuthPolicy{}, identity.ErrInvalidLogin
	}
	return readAuthPolicy(ctx, s.db, tenant)
}

func (s *AuthPolicies) PutAuthPolicy(ctx context.Context, tenant, actor, key string, c identity.AuthPolicyChange) (identity.AuthPolicy, error) {
	if !policyIdentity.MatchString(tenant) || !policyIdentity.MatchString(actor) || !policyKey.MatchString(key) || !c.Normalize() {
		return identity.AuthPolicy{}, identity.ErrInvalidLogin
	}
	request, err := json.Marshal(c)
	if err != nil {
		return identity.AuthPolicy{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return identity.AuthPolicy{}, err
	}
	defer tx.Rollback()
	// The first revision has no row to lock. Serialize policy writers (including
	// idempotency replay) by tenant before reading, even for initial creation.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('identity-auth-policy:' || $1::text, 0))`, tenant); err != nil {
		return identity.AuthPolicy{}, err
	}
	// 先核对原命令，不把后续版本变化误判为原命令未提交。
	prior, found, err := readAuthPolicyReceipt(ctx, tx, tenant, actor, key, string(request))
	if err != nil {
		return identity.AuthPolicy{}, err
	}
	if found {
		return identity.AuthPolicy{Tenant: tenant, Revision: prior, AuthPolicySettings: c.AuthPolicySettings}, nil
	}
	current, err := readAuthPolicy(ctx, tx, tenant)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		return identity.AuthPolicy{}, err
	}
	if current.Revision != *c.ExpectedRevision {
		return identity.AuthPolicy{}, identity.ErrPolicyPrecondition
	}
	next := identity.AuthPolicy{Tenant: tenant, Revision: current.Revision + 1, AuthPolicySettings: c.AuthPolicySettings}
	password := false
	for _, m := range next.Methods {
		if m.Method == "localaccount" {
			password = true
		}
	}
	external := len(next.Methods) > 1 || !password
	result, err := tx.ExecContext(ctx, `INSERT INTO identity_auth.identity_auth_policy
		(tenant_id, revision, password_enabled, external_login_enabled, allow_multi_source, directory_source, enrollment_mode, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (tenant_id) DO UPDATE SET revision=EXCLUDED.revision,password_enabled=EXCLUDED.password_enabled,
		external_login_enabled=EXCLUDED.external_login_enabled,allow_multi_source=EXCLUDED.allow_multi_source,
		directory_source=EXCLUDED.directory_source,enrollment_mode=EXCLUDED.enrollment_mode,updated_by=EXCLUDED.updated_by,updated_at=statement_timestamp()
		WHERE identity_auth_policy.revision=$9`, tenant, next.Revision, password, external, next.AllowMultiSource, next.DirectorySource, next.EnrollmentMode, actor, current.Revision)
	if err != nil {
		return identity.AuthPolicy{}, err
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return identity.AuthPolicy{}, identity.ErrPolicyPrecondition
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM identity_auth.identity_auth_policy_method WHERE tenant_id=$1`, tenant); err != nil {
		return identity.AuthPolicy{}, err
	}
	for _, m := range next.Methods {
		if _, err = tx.ExecContext(ctx, `INSERT INTO identity_auth.identity_auth_policy_method(tenant_id,method,enabled,connection_id) VALUES ($1,$2,true,NULLIF($3,''))`, tenant, m.Method, m.ConnectionID); err != nil {
			return identity.AuthPolicy{}, err
		}
	}
	if err = s.transition(ctx, tx, current, next); err != nil {
		return identity.AuthPolicy{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO identity_auth.identity_auth_policy_audit(tenant_id,revision,actor_ref,idem_key,change_request) VALUES ($1,$2,$3,$4,$5::jsonb)`, tenant, next.Revision, actor, key, string(request)); err != nil {
		return identity.AuthPolicy{}, err
	}
	if err = tx.Commit(); err != nil {
		return identity.AuthPolicy{}, err
	}
	return next, nil
}

// readAuthPolicyReceipt 只读取原命令的提交事实，不回读当前生效策略。
func readAuthPolicyReceipt(
	ctx context.Context, tx *sql.Tx, tenant, actor, key, request string,
) (int64, bool, error) {
	const query = `SELECT revision, change_request=$4::jsonb
		FROM identity_auth.identity_auth_policy_audit WHERE tenant_id=$1 AND actor_ref=$2 AND idem_key=$3`
	var revision int64
	var same bool
	err := tx.QueryRowContext(ctx, query, tenant, actor, key, request).Scan(&revision, &same)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if !same {
		return 0, false, identity.ErrRequestMismatch
	}
	return revision, true, nil
}
