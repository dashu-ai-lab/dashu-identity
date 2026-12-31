package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5/pgconn"
)

// These tests execute the candidate SQL functions through the HTTP backend
// adapters on a disposable PostgreSQL instance (IDENTITY_TEST_POSTGRES_DSN).
// They prove persistence, generation fencing, audit and outbox behavior; they
// do not stand in for a live tenant authority or cross-service integration.

func coreManagementFixture(t *testing.T) (context.Context, *sql.DB) {
	t.Helper()
	migrations := append(append([]string{}, pilotSchemaMigrations...),
		"008_internal_accounts.sql",
		"candidate/012_platform_session_source.sql",
		"candidate/013_password_login_receipt_scope.sql",
		"candidate/014_password_login_rate.sql",
		"candidate/015_internal_employee_directory.sql",
		"candidate/016_internal_account_provisioning.sql",
		"candidate/017_internal_account_lifecycle.sql",
		"candidate/026_internal_account_update.sql",
		"candidate/027_binding_management.sql",
		"candidate/028_identity_revocation.sql",
	)
	ctx, db, _ := openTestPostgres(t, migrations...)
	const setup = `
INSERT INTO identity_auth_policy(tenant_id,password_enabled,directory_source,enrollment_mode,updated_by)
    VALUES ('tenant',true,'internal','admin','fixture-admin');
INSERT INTO identity_auth_policy_method(tenant_id,method,enabled) VALUES ('tenant','localaccount',true);
SELECT identity_auth.put_internal_employee('tenant','employee',0,true,'admin','test');
SELECT identity_auth.put_internal_employee('tenant','employee2',0,true,'admin','test');`
	if _, err := db.ExecContext(ctx, setup); err != nil {
		t.Fatal(err)
	}
	return ctx, db
}

func TestPostgresAccountManagementAdapter(t *testing.T) {
	ctx, db := coreManagementFixture(t)
	var nilStore *AccountManagement
	empty := AccountManagement{}
	const password = "initial-password-long-enough"
	const replacement = "replacement-password-long-enough"
	create := identity.CreateAccountInput{
		TenantID: "tenant", EmployeeID: "employee", AccountID: "acct", Login: "alice",
		Actor: "admin", Reason: "onboard", Key: "account-key-00001", Password: []byte(password),
	}
	if _, err := nilStore.CreateAccount(ctx, create); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil CreateAccount = %v", err)
	}
	if _, err := empty.UpdateAccount(ctx, identity.UpdateAccountInput{}); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil DB UpdateAccount = %v", err)
	}
	if _, err := empty.ResetPassword(ctx, identity.ResetPasswordInput{}); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil DB ResetPassword = %v", err)
	}
	if _, err := empty.UnlockAccount(ctx, identity.AccountActionInput{}); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil DB UnlockAccount = %v", err)
	}
	if _, err := empty.DisableAccount(ctx, identity.AccountActionInput{}); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil DB DisableAccount = %v", err)
	}
	store := &AccountManagement{DB: db}
	got, err := store.CreateAccount(ctx, create)
	if err != nil || got.AccountID != "acct" || got.Generation != 1 || got.Status != "active" {
		t.Fatalf("create = %+v %v", got, err)
	}
	if _, err := store.CreateAccount(ctx, create); !errors.Is(err, identity.ErrState) {
		t.Fatalf("duplicate create = %v, want ErrState", err)
	}
	if _, err := store.UpdateAccount(ctx, identity.UpdateAccountInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "rename",
		ExpectedRevision: 2, Login: "alice2", Key: "account-key-00002",
	}); !errors.Is(err, identity.ErrState) {
		t.Fatalf("stale generation update = %v, want ErrState", err)
	}
	if got, err := store.UpdateAccount(ctx, identity.UpdateAccountInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "rename",
		ExpectedRevision: 1, Login: "alice2", Key: "account-key-00002",
	}); err != nil || got.Generation != 1 || got.Revision != 2 || got.Status != "active" {
		t.Fatalf("update = %+v %v", got, err)
	}
	var login string
	if err := db.QueryRowContext(ctx, `SELECT account_normalized FROM identity_account WHERE tenant_id='tenant' AND account_id='acct'`).Scan(&login); err != nil || login != "alice2" {
		t.Fatalf("login after update = %q %v", login, err)
	}
	verifyAccountLifecycleAfterRename(t, ctx, store, password, replacement)
}

// verifyAccountLifecycleAfterRename 验证资料修订不影响密码代次和停用条件。
func verifyAccountLifecycleAfterRename(
	t *testing.T, ctx context.Context, store *AccountManagement, password, replacement string,
) {
	t.Helper()
	db := store.DB
	if _, err := store.ResetPassword(ctx, identity.ResetPasswordInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "reuse",
		Generation: 1, Password: []byte(password), Key: "account-key-00003",
	}); !errors.Is(err, identity.ErrInvalidLogin) {
		t.Fatalf("password reuse = %v, want ErrInvalidLogin", err)
	}
	if got, err := store.ResetPassword(ctx, identity.ResetPasswordInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "reset",
		Generation: 1, Password: []byte(replacement), Key: "account-key-00003",
	}); err != nil || got.Generation != 2 {
		t.Fatalf("reset = %+v %v", got, err)
	}
	if _, err := store.UnlockAccount(ctx, identity.AccountActionInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "unlock",
		Generation: 2, Key: "account-key-00004",
	}); !errors.Is(err, identity.ErrState) {
		t.Fatalf("unlock active account = %v, want ErrState", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE identity_account SET status='locked',locked_until=now()+interval '1 minute' WHERE account_id='acct'`); err != nil {
		t.Fatal(err)
	}
	if got, err := store.UnlockAccount(ctx, identity.AccountActionInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "unlock",
		Generation: 2, Key: "account-key-00004",
	}); err != nil || got.Generation != 2 || got.Status != "active" {
		t.Fatalf("unlock = %+v %v", got, err)
	}
	if got, err := store.DisableAccount(ctx, identity.AccountActionInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "offboard",
		Generation: 2, Key: "account-key-00005",
	}); err != nil || got.Status != "disabled" {
		t.Fatalf("disable = %+v %v", got, err)
	}
	if _, err := store.UpdateAccount(ctx, identity.UpdateAccountInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "stale",
		ExpectedRevision: 2, Login: "alice3", Key: "account-key-00006",
	}); !errors.Is(err, identity.ErrState) {
		t.Fatalf("update disabled account = %v, want ErrState", err)
	}
	var auditCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity_account_audit WHERE account_id='acct' AND actor_ref='admin'`).Scan(&auditCount); err != nil || auditCount != 5 {
		t.Fatalf("audit count = %d %v", auditCount, err)
	}
}

func TestPostgresAccountRenameRevisionReplay(t *testing.T) {
	ctx, db := coreManagementFixture(t)
	store := &AccountManagement{DB: db}
	_, err := store.CreateAccount(ctx, identity.CreateAccountInput{
		TenantID: "tenant", AccountID: "acct", EmployeeID: "employee", Login: "alice",
		Actor: "admin", Reason: "onboard", Password: []byte("fixture-password-for-account"),
	})
	if err != nil {
		t.Fatal(err)
	}
	first := identity.UpdateAccountInput{
		TenantID: "tenant", AccountID: "acct", Actor: "admin", Reason: "rename",
		ExpectedRevision: 1, Key: "rename-account-0001", Login: "alice2",
	}
	original, err := store.UpdateAccount(ctx, first)
	if err != nil || original.Revision != 2 || original.Generation != 1 {
		t.Fatalf("首次改名 = %+v %v", original, err)
	}
	type outcome struct {
		out identity.AccountResult
		err error
	}
	start, results := make(chan struct{}), make(chan outcome, 2)
	for i, login := range []string{"alice3", "alice4"} {
		in := first
		in.ExpectedRevision, in.Login, in.Key = 2, login, []string{"rename-account-0002", "rename-account-0003"}[i]
		go func() {
			<-start
			out, err := store.UpdateAccount(ctx, in)
			results <- outcome{out, err}
		}()
	}
	close(start)
	var success, conflict int
	for range 2 {
		result := <-results
		switch {
		case result.err == nil && result.out.Revision == 3 && result.out.Generation == 1:
			success++
		case errors.Is(result.err, identity.ErrState):
			conflict++
		default:
			t.Fatalf("非预期并发结果 = %+v", result)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("成功数=%d 冲突数=%d", success, conflict)
	}
	if again, err := store.UpdateAccount(ctx, first); err != nil || again != original {
		t.Fatalf("历史回执 = %+v %v，期望 %+v", again, err, original)
	}
	first.Login = "different-login"
	if _, err := store.UpdateAccount(ctx, first); !errors.Is(err, identity.ErrRequestMismatch) {
		t.Fatalf("同键异参结果 = %v", err)
	}
	var auditCount int
	const auditQuery = `SELECT count(*) FROM identity_account_audit WHERE account_id='acct' AND action='updated'`
	if err := db.QueryRowContext(ctx, auditQuery).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("改名审计数=%d 错误=%v", auditCount, err)
	}
}

func TestPostgresBindingManagementAdapter(t *testing.T) {
	ctx, db := coreManagementFixture(t)
	var nilStore *BindingManagement
	empty := BindingManagement{}
	in := identity.CreateBindingInput{
		TenantID: "tenant", EmployeeID: "employee", EnvironmentRef: "env-a", ConnectionID: "conn-a",
		Provider: "wecom", ProviderTenantID: "corp-a", ProviderAppID: "app-a",
		ProviderSubjectID: "sub-a", EvidenceRef: "roster-1", Actor: "admin",
		Reason: "onboard", Key: "binding-key-00001",
	}
	if _, err := nilStore.CreateBinding(ctx, in); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil CreateBinding = %v", err)
	}
	if _, err := empty.DeleteBinding(ctx, identity.DeleteBindingInput{}); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil DB DeleteBinding = %v", err)
	}
	store := &BindingManagement{DB: db}
	wantID := managedBindingID(in.TenantID, in.EnvironmentRef, in.Actor, in.Key)
	if !strings.HasPrefix(wantID, "bnd_") || len(wantID) != len("bnd_")+32 {
		t.Fatalf("unexpected binding id %q", wantID)
	}
	if deterministicID("ab", "c") == deterministicID("a", "bc") {
		t.Fatal("deterministicID must separate parts")
	}
	if _, err := store.CreateBinding(ctx, in); !errors.Is(err, identity.ErrPolicyForbidden) {
		t.Fatalf("缺权威映射时登记 = %v", err)
	}
	sync := &BindingSync{DB: db, Environment: "env-a", Tenant: "tenant", Connection: "conn-a", Corp: "corp-a", App: "app-a"}
	deadline := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond)
	for i, subject := range []string{"sub-a", "sub-b"} {
		employee := []string{"employee", "employee2"}[i]
		fact := identity.BindingSnapshot{SubjectID: subject, EmployeeID: employee, Active: true, Revision: 1, VerifiedUntil: deadline}
		if _, err := sync.SyncBinding(ctx, fact); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.CreateBinding(ctx, in)
	if err != nil || got.BindingID != wantID || got.Status != "registered" {
		t.Fatalf("create binding = %+v %v", got, err)
	}
	// 目录事实失效后，管理命令重放不可激活绑定或延长有效期。
	if _, err := db.ExecContext(ctx, `UPDATE identity_employee_binding SET active=false WHERE provider_subject_id='sub-a'`); err != nil {
		t.Fatal(err)
	}
	if got, err := store.CreateBinding(ctx, in); err != nil || got.BindingID != wantID || got.Status != "registered" {
		t.Fatalf("replay binding = %+v %v", got, err)
	}
	var active bool
	var storedDeadline time.Time
	const readBinding = `SELECT active,verified_until FROM identity_employee_binding WHERE provider_subject_id='sub-a'`
	if err := db.QueryRowContext(ctx, readBinding).Scan(&active, &storedDeadline); err != nil ||
		active || !storedDeadline.Equal(deadline) {
		t.Fatalf("重放改变目录事实: active=%v deadline=%v err=%v", active, storedDeadline, err)
	}
	verifyManagedUnlink(t, ctx, store, sync, in, wantID, deadline)
	verifyDistinctManagedBinding(t, ctx, store, in)
}

// verifyManagedUnlink 验证管理禁用优先于目录更新，原键只返回登记回执。
func verifyManagedUnlink(
	t *testing.T, ctx context.Context, store *BindingManagement, sync *BindingSync,
	in identity.CreateBindingInput, wantID string, deadline time.Time,
) {
	t.Helper()
	db := store.DB
	var active bool
	var status string
	if _, err := store.DeleteBinding(ctx, identity.DeleteBindingInput{
		BindingID: wantID, TenantID: "other", EnvironmentRef: "env-a", ConnectionID: "conn-a",
		Actor: "admin", Reason: "offboard", Key: "binding-key-00002",
	}); !errors.Is(err, identity.ErrPolicyForbidden) {
		t.Fatalf("cross-tenant unlink = %v, want ErrPolicyForbidden", err)
	}
	unlinked, err := store.DeleteBinding(ctx, identity.DeleteBindingInput{
		BindingID: wantID, TenantID: "tenant", EnvironmentRef: "env-a", ConnectionID: "conn-a", Actor: "admin", Reason: "offboard", Key: "binding-key-00002",
	})
	if err != nil || unlinked.Status != "unlinked" {
		t.Fatalf("unlink = %+v %v", unlinked, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT status FROM identity_binding_management WHERE binding_id=$1`, wantID).Scan(&status); err != nil || status != "unlinked" {
		t.Fatalf("management status = %q %v", status, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT active FROM identity_employee_binding WHERE provider_subject_id='sub-a'`).Scan(&active); err != nil || active {
		t.Fatalf("unlinked source active = %v %v", active, err)
	}
	activeFact := identity.BindingSnapshot{
		SubjectID: "sub-a", EmployeeID: "employee", Active: true, Revision: 2, VerifiedUntil: deadline,
	}
	if _, err := sync.SyncBinding(ctx, activeFact); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("目录快照覆盖了人工解绑: %v", err)
	}
	if replay, err := store.CreateBinding(ctx, in); err != nil || replay.Status != "registered" || replay.BindingID != wantID {
		t.Fatalf("解绑之后的登记重放 = %+v %v", replay, err)
	}
	// 解绑只影响当前来源，不删除内部员工。
	var employeeActive bool
	if err := db.QueryRowContext(ctx, `SELECT active FROM internal_employee WHERE tenant_id='tenant' AND employee_id='employee'`).Scan(&employeeActive); err != nil || !employeeActive {
		t.Fatalf("employee after unlink = %v %v", employeeActive, err)
	}
	if _, err := store.DeleteBinding(ctx, identity.DeleteBindingInput{
		BindingID: wantID, TenantID: "tenant", EnvironmentRef: "env-a", ConnectionID: "conn-a", Actor: "admin", Reason: "offboard", Key: "binding-key-00002",
	}); err != nil {
		t.Fatalf("unlink replay = %v", err)
	}
	changed := identity.DeleteBindingInput{
		BindingID: wantID, TenantID: "tenant", EnvironmentRef: "env-a", ConnectionID: "conn-a",
		Actor: "admin", Reason: "different-reason", Key: "binding-key-00002",
	}
	if _, err := store.DeleteBinding(ctx, changed); !errors.Is(err, identity.ErrRequestMismatch) {
		t.Fatalf("解绑同键异参 = %v", err)
	}
	var auditCount int
	const auditQuery = `SELECT count(*) FROM identity_binding_management_audit WHERE binding_id=$1`
	if err := db.QueryRowContext(ctx, auditQuery, wantID).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("binding audit count = %d %v", auditCount, err)
	}
}

// verifyDistinctManagedBinding 检查不同员工不共用绑定，解绑只影响指定来源。
func verifyDistinctManagedBinding(t *testing.T, ctx context.Context, store *BindingManagement, in identity.CreateBindingInput) {
	t.Helper()
	db := store.DB
	var secondActive, active bool
	second := in
	second.EmployeeID = "employee2"
	second.ProviderSubjectID = "sub-b"
	if _, err := store.CreateBinding(ctx, second); !errors.Is(err, identity.ErrRequestMismatch) {
		t.Fatalf("登记同键异目标 = %v", err)
	}
	second.Key = "binding-key-00003"
	secondID := managedBindingID(second.TenantID, second.EnvironmentRef, second.Actor, second.Key)
	if got, err := store.CreateBinding(ctx, second); err != nil || got.BindingID != secondID {
		t.Fatalf("second binding = %+v %v", got, err)
	}
	conflict := second
	conflict.ProviderSubjectID = "sub-a"
	conflict.Key = "binding-key-00004"
	if _, err := store.CreateBinding(ctx, conflict); !errors.Is(err, identity.ErrPolicyForbidden) {
		t.Fatalf("shared external subject = %v, want ErrPolicyForbidden", err)
	}
	if _, err := store.DeleteBinding(ctx, identity.DeleteBindingInput{
		BindingID: secondID, TenantID: "tenant", EnvironmentRef: "env-a", ConnectionID: "conn-a", Actor: "admin", Reason: "offboard", Key: "binding-key-00005",
	}); err != nil {
		t.Fatalf("unlink second = %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT active FROM identity_employee_binding WHERE provider_subject_id='sub-b'`).Scan(&secondActive); err != nil || secondActive {
		t.Fatalf("second binding active after unlink = %v %v", secondActive, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT active FROM identity_employee_binding WHERE provider_subject_id='sub-a'`).Scan(&active); err != nil || active {
		t.Fatalf("first binding unexpectedly changed = %v %v", active, err)
	}
}

func TestPostgresRevocationAdapter(t *testing.T) {
	ctx, db := coreManagementFixture(t)
	var nilStore *RevocationStore
	empty := RevocationStore{}
	in := identity.RevocationInput{
		TargetKind: "employee", TargetID: "employee", TenantID: "tenant",
		Reason: "employee_disabled", EvidenceRef: "evt-1", Key: "revoke-key-00001",
		RevocationPrincipal: identity.RevocationPrincipal{Environment: "test", Caller: "manager", Actor: "admin"},
	}
	if _, err := nilStore.SubmitRevocation(ctx, in); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil SubmitRevocation = %v", err)
	}
	if _, err := empty.SubmitRevocation(ctx, in); !errors.Is(err, identity.ErrPolicyUnavailable) {
		t.Fatalf("nil DB SubmitRevocation = %v", err)
	}
	store := &RevocationStore{DB: db}
	wantID := "rv_" + deterministicID(in.Environment, in.TenantID, in.Caller, in.Actor, in.Key)
	got, err := store.SubmitRevocation(ctx, in)
	if err != nil || got.RevocationID != wantID || got.TargetKind != in.TargetKind || got.TargetID != in.TargetID {
		t.Fatalf("submit = %+v %v", got, err)
	}
	if _, err := time.Parse(time.RFC3339, got.RevokedAt); err != nil {
		t.Fatalf("invalid revoked_at %q: %v", got.RevokedAt, err)
	}
	var outboxID, delivered string
	if err := db.QueryRowContext(ctx, `SELECT event_id, coalesce(delivered_at::text,'') FROM identity_revocation_outbox WHERE revocation_id=$1`, wantID).Scan(&outboxID, &delivered); err != nil || outboxID != wantID+":committed" || delivered != "" {
		t.Fatalf("outbox = %q %q %v", outboxID, delivered, err)
	}
	replay, err := store.SubmitRevocation(ctx, in)
	if err != nil || replay.RevokedAt != got.RevokedAt {
		t.Fatalf("idempotent replay = %+v %v", replay, err)
	}
	reused := in
	reused.Reason = "manual_security"
	if _, err := store.SubmitRevocation(ctx, reused); !errors.Is(err, identity.ErrRequestMismatch) {
		t.Fatalf("同键异参 = %v，期望 ErrRequestMismatch", err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity_revocation WHERE tenant_id='tenant'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("revocation count = %d %v", count, err)
	}
}

func TestPostgresRevocationConcurrentScope(t *testing.T) {
	ctx, db := coreManagementFixture(t)
	store := &RevocationStore{DB: db}
	in := identity.RevocationInput{
		TargetKind: "employee", TargetID: "employee", TenantID: "tenant",
		Reason: "employee_disabled", EvidenceRef: "evt-1", Key: "revoke-key-00002",
		RevocationPrincipal: identity.RevocationPrincipal{Environment: "test", Caller: "manager", Actor: "admin"},
	}
	t.Run("并发同键只有一个事实和发件箱记录", func(t *testing.T) {
		type result struct {
			out identity.RevocationResult
			err error
		}
		start, results := make(chan struct{}), make(chan result, 8)
		for range 8 {
			go func() {
				<-start
				out, err := store.SubmitRevocation(ctx, in)
				results <- result{out, err}
			}()
		}
		close(start)
		first := <-results
		if first.err != nil || first.out.RevocationID == "" {
			t.Fatalf("首个回执 = %+v", first)
		}
		for range 7 {
			if got := <-results; got.err != nil || got.out != first.out {
				t.Fatalf("并发回执不同: %+v / %+v", first, got)
			}
		}
		const counts = `SELECT (SELECT count(*) FROM identity_revocation),
			(SELECT count(*) FROM identity_revocation_outbox)`
		var facts, events int
		if err := db.QueryRowContext(ctx, counts).Scan(&facts, &events); err != nil || facts != 1 || events != 1 {
			t.Fatalf("事实=%d 发件箱=%d 错误=%v", facts, events, err)
		}
	})
	for _, tc := range []struct {
		name      string
		principal identity.RevocationPrincipal
	}{
		{"不同环境", identity.RevocationPrincipal{Environment: "other", Caller: "manager", Actor: "admin"}},
		{"不同服务", identity.RevocationPrincipal{Environment: "test", Caller: "other", Actor: "admin"}},
		{"不同主体", identity.RevocationPrincipal{Environment: "test", Caller: "manager", Actor: "other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, err := store.SubmitRevocation(ctx, in)
			if err != nil {
				t.Fatal(err)
			}
			other := in
			other.RevocationPrincipal, other.EvidenceRef = tc.principal, "evt-2"
			got, err := store.SubmitRevocation(ctx, other)
			if err != nil || got.RevocationID == old.RevocationID {
				t.Fatalf("未隔离回执: %+v / %+v 错误=%v", old, got, err)
			}
		})
	}
}

func TestMapAccountError(t *testing.T) {
	if err := mapAccountError(nil); err != nil {
		t.Fatalf("nil = %v", err)
	}
	for _, want := range []error{
		identity.ErrInvalidLogin, identity.ErrState, identity.ErrNotFound,
		identity.ErrPolicyForbidden, identity.ErrPolicyUnavailable,
	} {
		if got := mapAccountError(want); !errors.Is(got, want) {
			t.Fatalf("sentinel %v = %v", want, got)
		}
	}
	for _, tc := range []struct {
		code string
		want error
	}{
		{"22023", identity.ErrInvalidLogin},
		{"40001", identity.ErrState},
		{"23505", identity.ErrState},
		{"42501", identity.ErrPolicyForbidden},
		{"42P01", identity.ErrPolicyUnavailable},
	} {
		got := mapAccountError(&pgconn.PgError{Code: tc.code, Message: "sensitive sql detail"})
		if !errors.Is(got, tc.want) {
			t.Fatalf("SQLSTATE %s = %v, want %v", tc.code, got, tc.want)
		}
		if strings.Contains(got.Error(), "sensitive") {
			t.Fatalf("SQLSTATE %s leaked SQL detail", tc.code)
		}
	}
}
