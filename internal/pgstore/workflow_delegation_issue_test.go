package pgstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type workflowIssueAuthority struct {
	calls      atomic.Int32
	deny       bool
	policy     string
	onExchange func(identity.WorkflowNodeScope, identity.WorkflowNodeRequest)
}

func (a *workflowIssueAuthority) AuthorizeWorkflowNode(_ context.Context, s identity.WorkflowNodeScope,
	in identity.WorkflowNodeRequest) (identity.WorkflowNodeEvidence, error) {
	a.calls.Add(1)
	if in.Phase == identity.WorkflowNodeExchange && a.onExchange != nil {
		a.onExchange(s, in)
	}
	if a.deny {
		return identity.WorkflowNodeEvidence{}, identity.ErrWorkflowNodeDenied
	}
	return identity.WorkflowNodeEvidence{WorkflowNodeBinding: in.WorkflowNodeBinding,
		Environment: s.Environment, Holder: s.Holder, Audience: s.Audience, Employee: "employee",
		Policy: a.policy, CheckedAt: time.Now().UTC()}, nil
}

func workflowIssueTestDB(t *testing.T, env string) *sql.DB {
	t.Helper()
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skip("isolated workflow delegation database not configured")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var name string
	err = db.QueryRow(`SELECT current_database()`).Scan(&name)
	if err != nil || name != "dashu_workflow_issue_test" {
		t.Fatalf("not the disposable workflow delegation database: %v", err)
	}
	return db
}

func TestWorkflowIssuePostgres(t *testing.T) {
	admin := workflowIssueTestDB(t, "IDENTITY_WORKFLOW_ISSUE_TEST_ADMIN_DSN")
	db := workflowIssueTestDB(t, "IDENTITY_WORKFLOW_ISSUE_TEST_RUNTIME_DSN")
	ctx := context.Background()
	store, err := NewWorkflowDelegationIssues(db, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := &workflowIssueAuthority{policy: "policy-1"}
	svc, err := identity.NewWorkflowDelegationIssuer(a, store)
	if err != nil {
		t.Fatal(err)
	}
	const key = "original-workflow-issue-command-01"
	scope := identity.WorkflowNodeScope{Tenant: "tenant-" + rand.Text(), Environment: "test",
		Holder: "engine-holder", Audience: "mcp-gateway"}
	in := identity.WorkflowNodeRequest{WorkflowNodeBinding: identity.WorkflowNodeBinding{
		Phase: identity.WorkflowNodeIssue, Authorization: "node-auth", Task: "task", Attempt: "attempt",
		Run: "10000000-0000-4000-8000-000000000001", Node: "10000000-0000-4000-8000-000000000002",
		Version: "10000000-0000-4000-8000-000000000003", Epoch: "9007199254740993", Invocation: "invoke",
		Resource: "resource-version", Action: "tools.call", Tool: "read",
	}}
	out := issueConcurrentWorkflow(t, svc, scope, in, key)
	if a.calls.Load() != 8 || out.Employee != "employee" || out.Binding != in.WorkflowNodeBinding {
		t.Fatal("同键重放未逐次核验，或丢失原始归因及节点坐标")
	}
	checkWorkflowIssueDenials(t, svc, a, scope, in, key)
	checkWorkflowIssuePrivileges(t, ctx, db)
	checkWorkflowIssueNoRenewal(t, db, a, scope, in, key, out)
	if os.Getenv("IDENTITY_WORKFLOW_EXCHANGE_TEST_DSN") != "" {
		t.Run("credential", func(t *testing.T) { checkWorkflowCredential(t, a, scope, out) })
	}
	if os.Getenv("IDENTITY_WORKFLOW_ISSUE_TEST_READ_DSN") != "" {
		t.Run("exchange", func(t *testing.T) { checkWorkflowExchange(t, admin, a, scope, out) })
	}
	_, err = admin.Exec(`UPDATE public.identity_workflow_delegation_issues SET expires_at=clock_timestamp()
		WHERE delegation_ref=$1`, out.Ref)
	if err != nil {
		t.Fatal(err)
	}
	d, err := svc.Issue(ctx, scope, in, key)
	if !errors.Is(err, identity.ErrWorkflowDelegationExpired) || d != (identity.WorkflowDelegation{}) {
		t.Fatalf("expired delegation replay returned %v", err)
	}
}

func issueConcurrentWorkflow(t *testing.T, svc *identity.WorkflowDelegationIssuer,
	scope identity.WorkflowNodeScope, in identity.WorkflowNodeRequest, key string) identity.WorkflowDelegation {
	t.Helper()
	var items [8]identity.WorkflowDelegation
	var errs [8]error
	var wg sync.WaitGroup
	for i := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			items[i], errs[i] = svc.Issue(context.Background(), scope, in, key)
		}()
	}
	wg.Wait()
	for i, item := range items {
		if errs[i] != nil || item.Ref == "" || item != items[0] {
			t.Fatalf("parallel replay did not return the original record: %v", errs[i])
		}
	}
	return items[0]
}

func checkWorkflowIssueDenials(t *testing.T, svc *identity.WorkflowDelegationIssuer, a *workflowIssueAuthority,
	scope identity.WorkflowNodeScope, in identity.WorkflowNodeRequest, key string) {
	t.Helper()
	for _, tc := range []struct {
		name string
		want error
	}{
		{"new-key", identity.ErrWorkflowDelegationConflict},
		{"new-holder", identity.ErrWorkflowDelegationConflict},
		{"new-tool", identity.ErrWorkflowDelegationConflict},
		{"revision", identity.ErrWorkflowDelegationExpired},
		{"revoked", identity.ErrWorkflowNodeDenied}, {"wrong-phase", identity.ErrWorkflowNodeInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, q, k := scope, in, key
			switch tc.name {
			case "new-key":
				k += "-other"
			case "new-holder":
				s.Holder = "other-holder"
			case "new-tool":
				q.Tool = "other-tool"
			case "revision":
				a.policy = "policy-2"
			case "revoked":
				a.deny = true
			case "wrong-phase":
				q.Phase = identity.WorkflowNodeVerify
			}
			defer func() { a.policy, a.deny = "policy-1", false }()
			out, err := svc.Issue(context.Background(), s, q, k)
			if !errors.Is(err, tc.want) || out != (identity.WorkflowDelegation{}) {
				t.Fatalf("err=%v want=%v; expected no evidence", err, tc.want)
			}
		})
	}
}

func checkWorkflowIssueNoRenewal(t *testing.T, db *sql.DB, a *workflowIssueAuthority,
	scope identity.WorkflowNodeScope, in identity.WorkflowNodeRequest, key string,
	want identity.WorkflowDelegation) {
	t.Helper()
	other, err := NewWorkflowDelegationIssues(db, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := identity.NewWorkflowDelegationIssuer(a, other)
	if err != nil {
		t.Fatal(err)
	}
	got, err := issuer.Issue(context.Background(), scope, in, key)
	if err != nil || got != want {
		t.Fatalf("replay changed original reference or expiry under different TTL: %v", err)
	}
}

func checkWorkflowExchange(t *testing.T, admin *sql.DB, a *workflowIssueAuthority,
	scope identity.WorkflowNodeScope, original identity.WorkflowDelegation) {
	t.Helper()
	db := workflowIssueTestDB(t, "IDENTITY_WORKFLOW_ISSUE_TEST_READ_DSN")
	r, err := NewWorkflowDelegationReads(db)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := identity.NewWorkflowExchangeAdmission(r, a)
	if err != nil {
		t.Fatal(err)
	}
	binding := original.Binding
	binding.Authorization, binding.Phase = "", ""
	a.onExchange = func(s identity.WorkflowNodeScope, in identity.WorkflowNodeRequest) {
		if s.Employee != original.Employee || in.Authorization != original.Binding.Authorization ||
			in.Delegation != original.Ref || in.Credential != "" {
			t.Fatal("未使用原委托、授权与员工归因")
		}
	}
	defer func() { a.onExchange = nil; a.deny = false; a.policy = original.Policy }()
	ctx := context.Background()
	got, proof, err := svc.CheckExchange(ctx, scope, original.Ref, binding)
	if err != nil || got != original || proof.Phase != identity.WorkflowNodeExchange {
		t.Fatalf("expected original delegation and online proof: %v", err)
	}
	for _, tc := range []string{"holder", "tool", "epoch", "authorization", "revoked", "revision"} {
		t.Run(tc, func(t *testing.T) {
			requestScope, requestBinding, want := scope, binding, identity.ErrWorkflowNodeDenied
			switch tc {
			case "holder":
				requestScope.Holder = "different-holder"
			case "tool":
				requestBinding.Tool = "different-tool"
			case "epoch":
				requestBinding.Epoch = "1"
			case "authorization":
				requestBinding.Authorization, want = "other-auth", identity.ErrWorkflowNodeInput
			case "revoked":
				a.deny = true
			case "revision":
				a.policy, want = "other-revision", identity.ErrWorkflowDelegationExpired
			}
			defer func() { a.deny, a.policy = false, original.Policy }()
			d, e, err := svc.CheckExchange(ctx, requestScope, original.Ref, requestBinding)
			if !errors.Is(err, want) || d != (identity.WorkflowDelegation{}) ||
				e != (identity.WorkflowNodeEvidence{}) {
				t.Fatalf("unexpected exchange evidence or error: %v", err)
			}
		})
	}
	checkWorkflowExchangeExpiry(t, admin, svc, a, scope, binding, original.Ref)
	const q = `SELECT has_column_privilege('public.identity_workflow_delegation_issues','command_key','SELECT'),
		has_table_privilege('public.identity_workflow_delegation_issues','INSERT')`
	var command, insert bool
	if err := db.QueryRow(q).Scan(&command, &insert); err != nil || command || insert {
		t.Fatalf("read role exceeded its column or write scope: %v", err)
	}
}

func checkWorkflowExchangeExpiry(t *testing.T, admin *sql.DB, svc *identity.WorkflowExchangeAdmission,
	a *workflowIssueAuthority, scope identity.WorkflowNodeScope, binding identity.WorkflowNodeBinding, ref string) {
	t.Helper()
	a.onExchange = func(identity.WorkflowNodeScope, identity.WorkflowNodeRequest) {
		const q = `UPDATE public.identity_workflow_delegation_issues SET expires_at=clock_timestamp()
			WHERE delegation_ref=$1`
		if _, err := admin.Exec(q, ref); err != nil {
			t.Fatal(err)
		}
	}
	d, e, err := svc.CheckExchange(context.Background(), scope, ref, binding)
	if !errors.Is(err, identity.ErrWorkflowDelegationExpired) || d != (identity.WorkflowDelegation{}) ||
		e != (identity.WorkflowNodeEvidence{}) {
		t.Fatalf("exchange returned evidence after original record expired: %v", err)
	}
}

func checkWorkflowIssuePrivileges(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	var visible int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM public.identity_workflow_delegation_issues`).Scan(&visible)
	if err != nil || visible != 0 {
		t.Fatalf("unscoped RLS read visible=%d err=%v", visible, err)
	}
	for _, privilege := range []string{"UPDATE", "DELETE", "TRUNCATE"} {
		var has bool
		const query = `SELECT has_table_privilege('public.identity_workflow_delegation_issues',$1)`
		if err := db.QueryRowContext(ctx, query, privilege).Scan(&has); err != nil || has {
			t.Fatalf("unexpected %s access: %v", privilege, err)
		}
	}
}
