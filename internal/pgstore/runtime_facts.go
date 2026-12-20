package pgstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"identity-api/internal/identity"
)

// RuntimeFacts stores only identity-owned facts. Callers must still verify the
// actual holder and read live task/session/node and policy authorities. No HTTP
// route is wired to this store by default.
type RuntimeFacts struct{ DB *sql.DB }

type RuntimeBinding struct {
	Tenant, Environment, Holder, Audience, TargetKind, PolicyRevision string
	Context, Config, Target                                           json.RawMessage
}

type RuntimeDelegationFact struct {
	RuntimeBinding
	Ref, Subject, ContextKind string
	Employee                  *string
	ExpiresAt                 time.Time
}

var errRuntimeFactDenied = errors.New("runtime identity fact unavailable or mismatched")

// RuntimeDelegationLookup is scoped by an already verified holder and live
// execution binding, never by worker-supplied scope values alone.
type RuntimeDelegationLookup struct {
	Tenant, Environment, Ref, Holder, ContextKind string
	Context, Config                               json.RawMessage
}

// ResolveActiveDelegation reads the stored target before policy evaluation. Its
// result is an identity fact, not permission. RecordCredential must recheck the
// returned snapshot after locking the row; revocation may commit in between.
func (s RuntimeFacts) ResolveActiveDelegation(ctx context.Context, in RuntimeDelegationLookup) (RuntimeDelegationFact, error) {
	if s.DB == nil || in.Tenant == "" || in.Environment == "" || in.Ref == "" || in.Holder == "" || in.ContextKind == "" || !json.Valid(in.Context) || !json.Valid(in.Config) {
		return RuntimeDelegationFact{}, errRuntimeFactDenied
	}
	var f RuntimeDelegationFact
	err := s.DB.QueryRowContext(ctx, `SELECT d.tenant_id,d.environment_ref,d.delegation_ref,d.holder_ref,
 d.execution_subject_ref,d.employee_id,d.context_kind,d.execution_context,d.effective_runtime_config_ref,
 d.audience,d.target_kind,d.target_scope,d.policy_revision,d.expires_at
 FROM identity_auth.runtime_delegation d
 WHERE (d.tenant_id,d.environment_ref,d.delegation_ref)=($1,$2,$3)
 AND d.holder_ref=$4 AND d.context_kind=$5 AND d.execution_context=$6::jsonb
 AND d.effective_runtime_config_ref=$7::jsonb AND d.expires_at>statement_timestamp()
 AND NOT EXISTS (SELECT 1 FROM identity_auth.runtime_revocation r
  WHERE (r.tenant_id,r.environment_ref,r.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref)
  AND r.credential_id IS NULL)`, in.Tenant, in.Environment, in.Ref, in.Holder, in.ContextKind, string(in.Context), string(in.Config)).Scan(
		&f.Tenant, &f.Environment, &f.Ref, &f.Holder, &f.Subject, &f.Employee, &f.ContextKind, &f.Context, &f.Config,
		&f.Audience, &f.TargetKind, &f.Target, &f.PolicyRevision, &f.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RuntimeDelegationFact{}, errRuntimeFactDenied
	}
	if err != nil {
		return RuntimeDelegationFact{}, err
	}
	return f, nil
}

// WorkerRuntimeResolver bridges only the candidate Worker/TASK read path.
// Here holder_ref is the verified channel proof reference, and the execution
// subject is the worker instance. Candidate target_scope holds model_ref for
// model calls or resource_ids for MCP, not a second copy of the runtime config.
// This does not configure a route, authorize a target, or issue a credential.
type WorkerRuntimeResolver struct {
	Facts                      RuntimeFacts
	ModelAudience, MCPAudience string
}

func (r WorkerRuntimeResolver) ResolveWorkerDelegation(ctx context.Context, h identity.WorkerHolder, t identity.CurrentWorkerTask, in identity.WorkerExchangeInput) (identity.WorkerDelegationReceipt, error) {
	return r.resolve(ctx, h, t, in, nil)
}

func (r WorkerRuntimeResolver) resolve(ctx context.Context, h identity.WorkerHolder, t identity.CurrentWorkerTask, in identity.WorkerExchangeInput, out *RuntimeDelegationFact) (identity.WorkerDelegationReceipt, error) {
	fail := func(code int) (identity.WorkerDelegationReceipt, error) {
		return identity.WorkerDelegationReceipt{}, identity.WorkerRuntimeFault(code)
	}
	if r.Facts.DB == nil || r.ModelAudience == "" || r.MCPAudience == "" || r.ModelAudience == r.MCPAudience {
		return fail(503002)
	}
	if h.Instance == "" || h.Lane == "" || t.Employee == "" || t.Tenant != h.Tenant || t.Environment != h.Environment || t.Lane != h.Lane || t.Instance != h.Instance ||
		t.Mode != "BACKGROUND" || t.Fence != in.Fence || in.Delegation == t.Bootstrap || !t.Expires.After(time.Now()) {
		return fail(409001)
	}
	binding := identity.WorkerContext{Kind: "TASK", WorkerClaim: t.Fence.WorkerClaim}
	contextJSON, err := json.Marshal(binding)
	if err != nil {
		return fail(503002)
	}
	configJSON, err := json.Marshal(t.Fence.Config)
	if err != nil {
		return fail(503002)
	}
	f, err := r.Facts.ResolveActiveDelegation(ctx, RuntimeDelegationLookup{Tenant: h.Tenant, Environment: h.Environment, Ref: in.Delegation, Holder: h.Proof,
		ContextKind: binding.Kind, Context: contextJSON, Config: configJSON})
	if errors.Is(err, errRuntimeFactDenied) {
		return fail(409001)
	}
	if err != nil {
		return fail(503002)
	}
	if f.Subject != h.Instance || f.Employee == nil || *f.Employee != t.Employee || f.ExpiresAt.After(t.Expires) {
		return fail(409001)
	}
	target := identity.WorkerTarget{Kind: f.TargetKind, Config: t.Fence.Config}
	models := []identity.WorkerRef{}
	var scope map[string]json.RawMessage
	if err := json.Unmarshal(f.Target, &scope); err != nil || len(scope) != 1 {
		return fail(409001)
	}
	switch f.TargetKind {
	case "MODEL_GATEWAY":
		var model identity.WorkerRef
		var fields map[string]json.RawMessage
		raw := scope["model_ref"]
		if f.Audience != r.ModelAudience || json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields["id"] == nil || fields["version_id"] == nil || fields["digest"] == nil ||
			json.Unmarshal(raw, &model) != nil || model != t.Model {
			return fail(409001)
		}
		models = append(models, model)
	case "MCP_GATEWAY":
		if f.Audience != r.MCPAudience || json.Unmarshal(scope["resource_ids"], &target.Resources) != nil || len(target.Resources) == 0 {
			return fail(409001)
		}
	default:
		return fail(409001)
	}
	if out != nil {
		*out = f
	}
	return identity.WorkerDelegationReceipt{Ref: f.Ref, Subject: "WORKER", Audience: f.Audience, Environment: f.Environment, Context: binding,
		Target: target, Models: models, Expires: f.ExpiresAt, Policy: f.PolicyRevision}, nil
}

var _ identity.WorkerDelegationResolver = WorkerRuntimeResolver{}

func (s RuntimeFacts) RecordDelegation(ctx context.Context, f RuntimeDelegationFact) error {
	if s.DB == nil || !validFactBinding(f.RuntimeBinding) || f.Ref == "" || f.Subject == "" || f.ContextKind == "" || f.ExpiresAt.IsZero() || (f.Employee != nil && *f.Employee == "") {
		return errRuntimeFactDenied
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO identity_auth.runtime_delegation
(tenant_id,environment_ref,delegation_ref,execution_subject_ref,holder_ref,employee_id,context_kind,execution_context,effective_runtime_config_ref,audience,target_kind,target_scope,policy_revision,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12::jsonb,$13,$14)
ON CONFLICT (tenant_id,environment_ref,delegation_ref) DO NOTHING`,
		f.Tenant, f.Environment, f.Ref, f.Subject, f.Holder, f.Employee, f.ContextKind,
		string(f.Context), string(f.Config), f.Audience, f.TargetKind, string(f.Target), f.PolicyRevision, f.ExpiresAt)
	if err != nil {
		return err
	}
	var same bool
	err = tx.QueryRowContext(ctx, `SELECT execution_subject_ref=$4 AND holder_ref=$5 AND employee_id IS NOT DISTINCT FROM $6
 AND context_kind=$7 AND execution_context=$8::jsonb AND effective_runtime_config_ref=$9::jsonb
 AND audience=$10 AND target_kind=$11 AND target_scope=$12::jsonb AND policy_revision=$13 AND expires_at=$14
FROM identity_auth.runtime_delegation WHERE tenant_id=$1 AND environment_ref=$2 AND delegation_ref=$3`,
		f.Tenant, f.Environment, f.Ref, f.Subject, f.Holder, f.Employee, f.ContextKind,
		string(f.Context), string(f.Config), f.Audience, f.TargetKind, string(f.Target), f.PolicyRevision, f.ExpiresAt).Scan(&same)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errRuntimeFactDenied
		}
		return err
	}
	if !same {
		return errRuntimeFactDenied
	}
	return tx.Commit()
}

func validFactBinding(b RuntimeBinding) bool {
	return b.Tenant != "" && b.Environment != "" && b.Holder != "" && b.Audience != "" && b.TargetKind != "" && b.PolicyRevision != "" && len(b.Context) > 0 && len(b.Config) > 0 && len(b.Target) > 0
}

// A shared delegation row orders local issuance against revocation. This is
// not an atomic lock with the upstream task/policy service or outbound send.
func (s RuntimeFacts) lockDelegation(ctx context.Context, tx *sql.Tx, tenant, env, ref string) error {
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM identity_auth.runtime_delegation
WHERE tenant_id=$1 AND environment_ref=$2 AND delegation_ref=$3 FOR UPDATE`, tenant, env, ref).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return errRuntimeFactDenied
	}
	return err
}

// checkAuthorizedDelegation must run after acquiring the delegation row lock.
func (s RuntimeFacts) checkAuthorizedDelegation(ctx context.Context, tx *sql.Tx, f RuntimeDelegationFact) error {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM identity_auth.runtime_delegation d
 WHERE (d.tenant_id,d.environment_ref,d.delegation_ref)=($1,$2,$3)
 AND d.execution_subject_ref=$4 AND d.employee_id IS NOT DISTINCT FROM $5
 AND d.context_kind=$6 AND d.expires_at=$7 AND d.expires_at>clock_timestamp()
 AND d.holder_ref=$8 AND d.audience=$9 AND d.target_kind=$10 AND d.policy_revision=$11
 AND d.execution_context=$12::jsonb AND d.effective_runtime_config_ref=$13::jsonb AND d.target_scope=$14::jsonb)`,
		f.Tenant, f.Environment, f.Ref, f.Subject, f.Employee, f.ContextKind, f.ExpiresAt,
		f.Holder, f.Audience, f.TargetKind, f.PolicyRevision, string(f.Context), string(f.Config), string(f.Target)).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errRuntimeFactDenied
	}
	return nil
}

// RecordCredential records a fact without binding it to a Worker command. It
// cannot acknowledge a credential originally created by a keyed command.
func (s RuntimeFacts) RecordCredential(ctx context.Context, expected RuntimeDelegationFact, credential string, prior *string, expires time.Time) error {
	_, err := s.recordCredential(ctx, expected, credential, prior, expires, nil, nil)
	return err
}

type RuntimeCredentialFact struct {
	ID                 string
	ExpiresAt          time.Time
	recoveryCiphertext []byte
}

var (
	errRuntimeCommandConflict = errors.New("runtime credential key reused with different command")
	runtimeCommandKey         = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

// RecordWorkerCredential preserves the result of the original authorized
// exchange or renewal. New ID/expiry proposals are server outputs, not command
// inputs; the delegation and nullable prior bind the command. The caller must
// recheck live task/policy even on replay. This returns facts, never a token.
func (s RuntimeFacts) RecordWorkerCredential(ctx context.Context, expected RuntimeDelegationFact, credential string, prior *string, expires time.Time, key string) (RuntimeCredentialFact, error) {
	return s.recordWorkerCredential(ctx, expected, credential, prior, expires, key, nil)
}

func (s RuntimeFacts) recordWorkerCredential(ctx context.Context, expected RuntimeDelegationFact, credential string, prior *string, expires time.Time, key string, ciphertext []byte) (RuntimeCredentialFact, error) {
	if expected.ContextKind != "TASK" || !runtimeCommandKey.MatchString(key) {
		return RuntimeCredentialFact{}, errRuntimeFactDenied
	}
	// The unique index supplies tenant/environment isolation. Include the
	// stable Worker instance so different Workers may use the same client key.
	d := sha256.Sum256([]byte("worker-credential-v1\x00" + expected.Subject + "\x00" + key))
	return s.recordCredential(ctx, expected, credential, prior, expires, d[:], ciphertext)
}

func (s RuntimeFacts) recordCredential(ctx context.Context, expected RuntimeDelegationFact, credential string, prior *string, expires time.Time, keyDigest, ciphertext []byte) (RuntimeCredentialFact, error) {
	b, delegation := expected.RuntimeBinding, expected.Ref
	if s.DB == nil || !validFactBinding(b) || delegation == "" || expected.Subject == "" || expected.ContextKind == "" || expected.ExpiresAt.IsZero() || credential == "" || (prior != nil && (*prior == "" || *prior == credential)) || expires.IsZero() {
		return RuntimeCredentialFact{}, errRuntimeFactDenied
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return RuntimeCredentialFact{}, err
	}
	defer tx.Rollback()
	if err := s.lockDelegation(ctx, tx, b.Tenant, b.Environment, delegation); err != nil {
		return RuntimeCredentialFact{}, err
	}
	if err := s.checkAuthorizedDelegation(ctx, tx, expected); err != nil {
		return RuntimeCredentialFact{}, err
	}
	var out RuntimeCredentialFact
	err = tx.QueryRowContext(ctx, `INSERT INTO identity_auth.runtime_credential(tenant_id,environment_ref,delegation_ref,credential_id,prior_credential_id,expires_at,command_key_digest,recovery_ciphertext)
SELECT d.tenant_id,d.environment_ref,d.delegation_ref,$4,$5,$6,$7,$8
FROM identity_auth.runtime_delegation d WHERE d.tenant_id=$1 AND d.environment_ref=$2 AND d.delegation_ref=$3
AND $6<=d.expires_at AND $6>clock_timestamp()
AND NOT EXISTS (SELECT 1 FROM identity_auth.runtime_revocation r WHERE (r.tenant_id,r.environment_ref,r.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref) AND (r.credential_id IS NULL OR r.credential_id=$5))
AND ($5::text IS NULL OR EXISTS (SELECT 1 FROM identity_auth.runtime_credential p WHERE (p.tenant_id,p.environment_ref,p.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref) AND p.credential_id=$5 AND p.expires_at>clock_timestamp()))
ON CONFLICT DO NOTHING RETURNING credential_id,expires_at,recovery_ciphertext`,
		b.Tenant, b.Environment, delegation, credential, prior, expires, keyDigest, ciphertext).Scan(&out.ID, &out.ExpiresAt, &out.recoveryCiphertext)
	if errors.Is(err, sql.ErrNoRows) {
		var same, active bool
		// The exact current delegation was checked under lock. An old-key
		// lookup may find a different delegation, but cannot return its facts.
		err = tx.QueryRowContext(ctx, `SELECT c.credential_id,c.expires_at,c.recovery_ciphertext,
 c.delegation_ref=$3 AND c.prior_credential_id IS NOT DISTINCT FROM $5::text,
 LEAST(c.expires_at,d.expires_at)>clock_timestamp() AND NOT EXISTS (
 SELECT 1 FROM identity_auth.runtime_revocation r WHERE (r.tenant_id,r.environment_ref,r.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref) AND (r.credential_id IS NULL OR r.credential_id=c.credential_id))
 FROM identity_auth.runtime_credential c JOIN identity_auth.runtime_delegation d USING (tenant_id,environment_ref,delegation_ref)
 WHERE c.tenant_id=$1 AND c.environment_ref=$2 AND (
 ($7::bytea IS NOT NULL AND c.command_key_digest=$7) OR
 ($7::bytea IS NULL AND c.command_key_digest IS NULL AND c.credential_id=$4 AND c.expires_at=$6))`,
			b.Tenant, b.Environment, delegation, credential, prior, expires, keyDigest).Scan(&out.ID, &out.ExpiresAt, &out.recoveryCiphertext, &same, &active)
		if errors.Is(err, sql.ErrNoRows) {
			return RuntimeCredentialFact{}, errRuntimeFactDenied
		}
		if err != nil {
			return RuntimeCredentialFact{}, err
		}
		if !same && keyDigest != nil {
			return RuntimeCredentialFact{}, errRuntimeCommandConflict
		}
		if !same || !active {
			return RuntimeCredentialFact{}, errRuntimeFactDenied
		}
	} else if err != nil {
		return RuntimeCredentialFact{}, err
	}
	if err := tx.Commit(); err != nil {
		return RuntimeCredentialFact{}, err
	}
	return out, nil
}

// ActiveCredential verifies identity-owned facts only. A positive result is not
// permission to execute or send a request, and must not be cached as such.
func (s RuntimeFacts) ActiveCredential(ctx context.Context, b RuntimeBinding, id string) (bool, error) {
	var ok bool
	err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM identity_auth.runtime_credential c JOIN identity_auth.runtime_delegation d USING (tenant_id,environment_ref,delegation_ref)
 WHERE c.tenant_id=$1 AND c.environment_ref=$2 AND c.credential_id=$3
 AND d.holder_ref=$4 AND d.audience=$5 AND d.target_kind=$6 AND d.policy_revision=$7
 AND d.execution_context=$8::jsonb AND d.effective_runtime_config_ref=$9::jsonb AND d.target_scope=$10::jsonb
 AND LEAST(d.expires_at,c.expires_at)>statement_timestamp()
 AND NOT EXISTS (SELECT 1 FROM identity_auth.runtime_revocation r WHERE (r.tenant_id,r.environment_ref,r.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref) AND (r.credential_id IS NULL OR r.credential_id=c.credential_id)))`,
		b.Tenant, b.Environment, id, b.Holder, b.Audience, b.TargetKind, b.PolicyRevision, string(b.Context), string(b.Config), string(b.Target)).Scan(&ok)
	return ok, err
}

// readWorkerToken checks the binding, both expirations and both types of
// revocation in one primary-database snapshot. Empty policy is used only by
// gateway verification to retrieve the issued revision for live policy checking.
// A revoked fact must never be accepted; the caller checks full token possession
// before returning a distinct revocation error.
func (s RuntimeFacts) readWorkerToken(ctx context.Context, b RuntimeBinding, id string) (
	RuntimeDelegationFact, RuntimeCredentialFact, bool, error) {
	return s.readWorkerTokenSnapshot(ctx, b, id, "")
}

// Gateway checks additionally include the currently registered holder in the
// SAME local snapshot as the credential/delegation withdrawal facts. The old
// facts-only reader deliberately does not require candidate 009 and must not
// be mounted as a gateway verifier. The runtime role needs SELECT on holder,
// not on the separate service bearer digests.
func (s RuntimeFacts) readWorkerTokenSnapshot(ctx context.Context, b RuntimeBinding, id, lane string) (
	RuntimeDelegationFact, RuntimeCredentialFact, bool, error) {
	f := RuntimeDelegationFact{RuntimeBinding: b, ContextKind: "TASK"}
	c := RuntimeCredentialFact{ID: id}
	var revoked, primary bool
	query := `SELECT d.delegation_ref,d.execution_subject_ref,d.employee_id,d.policy_revision,d.expires_at,c.expires_at,c.recovery_ciphertext,
 (EXISTS (SELECT 1 FROM identity_auth.runtime_revocation r
  WHERE (r.tenant_id,r.environment_ref,r.delegation_ref)=(d.tenant_id,d.environment_ref,d.delegation_ref)
  AND (r.credential_id IS NULL OR r.credential_id=c.credential_id))`
	args := []any{b.Tenant, b.Environment, id, b.Holder, b.Audience, b.TargetKind, b.PolicyRevision, string(b.Context), string(b.Config), string(b.Target)}
	if lane != "" {
		query += ` OR NOT EXISTS (SELECT 1 FROM identity_auth.worker_holder h
 WHERE h.certificate_thumbprint=d.holder_ref AND h.tenant_id=d.tenant_id AND h.environment_ref=d.environment_ref
 AND h.worker_ref=d.execution_subject_ref AND h.lane_key=$11 AND h.revoked_at IS NULL
 AND h.not_before<=statement_timestamp() AND h.expires_at>statement_timestamp())`
		args = append(args, lane)
	}
	query += `), NOT pg_is_in_recovery()
 FROM identity_auth.runtime_credential c JOIN identity_auth.runtime_delegation d
 USING (tenant_id,environment_ref,delegation_ref)
 WHERE (c.tenant_id,c.environment_ref,c.credential_id)=($1,$2,$3)
 AND d.context_kind='TASK' AND d.holder_ref=$4 AND d.audience=$5 AND d.target_kind=$6 AND ($7='' OR d.policy_revision=$7)
 AND d.execution_context=$8::jsonb AND d.effective_runtime_config_ref=$9::jsonb AND d.target_scope=$10::jsonb
 AND c.recovery_ciphertext IS NOT NULL AND LEAST(d.expires_at,c.expires_at)>statement_timestamp()`
	err := s.DB.QueryRowContext(ctx, query, args...).Scan(&f.Ref, &f.Subject, &f.Employee, &f.PolicyRevision, &f.ExpiresAt, &c.ExpiresAt, &c.recoveryCiphertext, &revoked, &primary)
	if err == nil && !primary {
		err = errors.New("runtime facts primary required")
	}
	return f, c, revoked, err
}

func (s RuntimeFacts) RecordRevocation(ctx context.Context, tenant, env, delegation, event, source string, credential *string) error {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.lockDelegation(ctx, tx, tenant, env, delegation); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO identity_auth.runtime_revocation(tenant_id,environment_ref,delegation_ref,event_ref,source_ref,credential_id)
VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (tenant_id,environment_ref,event_ref) DO NOTHING`, tenant, env, delegation, event, source, credential); err != nil {
		return err
	}
	var matches bool
	if err := tx.QueryRowContext(ctx, `SELECT delegation_ref=$3 AND source_ref=$5 AND credential_id IS NOT DISTINCT FROM $6
FROM identity_auth.runtime_revocation WHERE tenant_id=$1 AND environment_ref=$2 AND event_ref=$4`, tenant, env, delegation, event, source, credential).Scan(&matches); err != nil {
		return err
	}
	if !matches {
		return errRuntimeFactDenied
	}
	return tx.Commit()
}
