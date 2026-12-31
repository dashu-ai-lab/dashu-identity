package pgstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func TestPostgresWorkerDelegationIssue(t *testing.T) {
	migrations := append(append([]string(nil), pilotSchemaMigrations...), "008_internal_accounts.sql",
		"candidate/008_runtime_facts.sql", "candidate/009_worker_bearer.sql", "candidate/011_task_login_origin.sql",
		"candidate/019_worker_delegation_issue.sql")
	ctx, db, _ := openTestPostgres(t, migrations...)
	set := originPolicyWriter(t, ctx, db)
	method := identity.AuthMethod{Method: "wecom", ConnectionID: "corp"}
	backup := identity.AuthMethod{Method: "feishu", ConnectionID: "backup"}
	mustOrigin(t, set("tenant", 0, method, backup))
	h, task, target := seedIssueTask(t, ctx, db)
	issuer, err := NewWorkerDelegationIssuer(db, "models", time.Minute)
	mustOrigin(t, err)
	decision := identity.WorkerPolicyDecision{AuthorizationRef: "auth-current", Revision: "rev-current"}
	const key = "issue-command-0001"
	_, err = issuer.IssueWorkerDelegation(ctx, h, task, target, decision, key)
	expectIssueFault(t, err, 403001)

	// 来源经实际 Identity 会话登记，而非由 Worker 自报。
	login, session := newOriginSession(t, ctx, db, h.Tenant, method.ConnectionID, "corp1")
	mustOrigin(t, login.RecordTaskLoginOrigin(ctx, task.Fence.Task, task.Employee, session))
	issue := func(cur identity.CurrentWorkerTask, d identity.WorkerPolicyDecision, k string) (
		identity.WorkerDelegationReceipt, error,
	) {
		return issuer.IssueWorkerDelegation(ctx, h, cur, target, d, k)
	}
	receipt := parallelIssue(t, func() (identity.WorkerDelegationReceipt, error) {
		return issue(task, decision, key)
	})
	if receipt.Ref == "" || receipt.Ref == task.Bootstrap || !receipt.Expires.Equal(task.Expires) {
		t.Fatal("unexpected reference or expiry; the lease must cap issuance")
	}
	verifyIssuedDelegation(t, ctx, db, receipt, h, task, decision)
	for _, tc := range []struct {
		name string
		edit func(*identity.CurrentWorkerTask, *identity.WorkerPolicyDecision)
		code identity.WorkerRuntimeFault
	}{
		{"epoch changed", func(task *identity.CurrentWorkerTask, _ *identity.WorkerPolicyDecision) {
			task.Fence.Epoch++
		}, 409002},
		{"decision changed", func(_ *identity.CurrentWorkerTask, d *identity.WorkerPolicyDecision) {
			d.AuthorizationRef = "new-decision"
		}, 403001},
		{"revision changed", func(_ *identity.CurrentWorkerTask, d *identity.WorkerPolicyDecision) {
			d.Revision = "new-revision"
		}, 403001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur, updated := task, decision
			tc.edit(&cur, &updated)
			_, err := issue(cur, updated, key)
			expectIssueFault(t, err, tc.code)
		})
	}
	mustOrigin(t, set(h.Tenant, 1, backup))
	mustOrigin(t, set(h.Tenant, 2, method, backup))
	for _, k := range []string{key, "issue-command-0002"} {
		_, err := issue(task, decision, k)
		expectIssueFault(t, err, 403001)
	}
	assertWorkerIssueWithdrawn(t, ctx, db, receipt.Ref)
}

func seedIssueTask(t *testing.T, ctx context.Context, db *sql.DB) (
	identity.WorkerHolder, identity.CurrentWorkerTask, identity.WorkerTarget,
) {
	t.Helper()
	h := identity.WorkerHolder{Tenant: "tenant", Environment: "test", Lane: "main", Instance: "worker",
		Proof: base64.RawURLEncoding.EncodeToString(digest("issue-worker-holder"))}
	const q = `INSERT INTO identity_auth.worker_holder
		(certificate_thumbprint,tenant_id,environment_ref,lane_key,worker_ref,not_before,expires_at)
		VALUES ($1,$2,$3,$4,$5,
			statement_timestamp()-interval '1 minute',statement_timestamp()+interval '2 minutes')`
	_, err := db.ExecContext(ctx, q, h.Proof, h.Tenant, h.Environment, h.Lane, h.Instance)
	mustOrigin(t, err)
	ref := identity.WorkerRef{ID: "config", Version: "v1", Digest: "sha256:" + strings.Repeat("a", 64)}
	task := identity.CurrentWorkerTask{Tenant: h.Tenant, Environment: h.Environment, Lane: h.Lane, Instance: h.Instance,
		Mode: "BACKGROUND", Bootstrap: "claim-bootstrap", Employee: "employee",
		Fence: identity.WorkerFence{WorkerClaim: identity.WorkerClaim{Task: "task", Attempt: "a", Claim: "c", Epoch: 1},
			Config: ref},
		Model:   identity.WorkerRef{ID: "model", Version: "v1", Digest: "sha256:" + strings.Repeat("b", 64)},
		Expires: time.Now().UTC().Truncate(time.Microsecond).Add(30 * time.Second)}
	return h, task, identity.WorkerTarget{Kind: "MODEL_GATEWAY", Config: ref}
}

func parallelIssue(
	t *testing.T, issue func() (identity.WorkerDelegationReceipt, error),
) identity.WorkerDelegationReceipt {
	t.Helper()
	type result struct {
		receipt identity.WorkerDelegationReceipt
		err     error
	}
	const n = 8
	start, results := make(chan struct{}), make(chan result, n)
	for i := 0; i < n; i++ {
		go func() {
			<-start
			r, err := issue()
			results <- result{r, err}
		}()
	}
	close(start)
	first := <-results
	mustOrigin(t, first.err)
	for i := 1; i < n; i++ {
		got := <-results
		if got.err != nil || !identity.SameWorkerDelegation(first.receipt, got.receipt) {
			t.Fatalf("concurrent replay did not return the original delegation: %v", got.err)
		}
	}
	return first.receipt
}

func verifyIssuedDelegation(t *testing.T, ctx context.Context, db *sql.DB, receipt identity.WorkerDelegationReceipt,
	h identity.WorkerHolder, task identity.CurrentWorkerTask, decision identity.WorkerPolicyDecision,
) {
	t.Helper()
	resolver := WorkerRuntimeResolver{Facts: RuntimeFacts{DB: db}, ModelAudience: "models", MCPAudience: "mcp-unused"}
	in := identity.WorkerExchangeInput{Fence: task.Fence, Delegation: receipt.Ref, Mode: "EXCHANGE"}
	resolved, err := resolver.ResolveWorkerDelegation(ctx, h, task, in)
	if err != nil || !identity.SameWorkerDelegation(receipt, resolved) {
		t.Fatalf("existing exchange resolver cannot read the issued fact: %v", err)
	}
	// 验证落库委托能被原有兑换组件直接消费；在线策略仍由外层装配提供。
	issuer, err := NewWorkerCredentialIssuer(resolver, digest("exercise-worker-issue-exchange"), 10*time.Second)
	mustOrigin(t, err)
	cred, readback, err := issuer.RedeemWorkerDelegation(ctx, h, task, in, resolved, "exchange-command-0001")
	if err != nil || cred.ID == "" || cred.Token == "" || cred.Expires.After(receipt.Expires) ||
		!identity.SameWorkerDelegation(receipt, readback) {
		t.Fatalf("issued delegation incompatible with credential store: %v", err)
	}
	var matches, count int
	const countSQL = `SELECT count(*),count(*) FILTER (WHERE delegation_ref=$1 AND issue_authorization_ref=$2
		AND policy_revision=$3 AND octet_length(issue_key_digest)=32)
		FROM identity_auth.runtime_delegation WHERE tenant_id=$4`
	mustOrigin(t, db.QueryRowContext(ctx, countSQL, receipt.Ref, decision.AuthorizationRef,
		decision.Revision, h.Tenant).Scan(&count, &matches))
	if count != 1 || matches != 1 {
		t.Fatalf("wrong issuance facts: matches=%d count=%d", matches, count)
	}
}

func assertWorkerIssueWithdrawn(t *testing.T, ctx context.Context, db *sql.DB, ref string) {
	t.Helper()
	var count int
	const query = `SELECT count(*) FROM identity_auth.runtime_revocation
		WHERE delegation_ref=$1 AND credential_id IS NULL`
	mustOrigin(t, db.QueryRowContext(ctx, query, ref).Scan(&count))
	if count != 1 {
		t.Fatalf("withdrawal produced %d delegation revocation rows; want 1", count)
	}
}

func expectIssueFault(t *testing.T, err error, code identity.WorkerRuntimeFault) {
	t.Helper()
	if !errors.Is(err, code) {
		t.Fatalf("expected runtime error %d, got %v", code, err)
	}
}
