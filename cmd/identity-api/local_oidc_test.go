package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/pgstore"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestParseLocalIdentityDSN(t *testing.T) {
	const scope = " user=identity_local_runtime dbname=identity_local_managed sslmode=disable"
	cases := []struct {
		name, raw string
		want      bool
	}{
		{"unix socket", "host=/private/tmp/identity-socket" + scope, true},
		{"explicit loopback", "host=127.0.0.1" + scope, true},
		{"inherited settings dropped", "host=127.0.0.1 role=other options='-c role=other'" + scope, true},
		{"hostname rejected", "host=localhost" + scope, false},
		{"multiple hosts rejected", "host=127.0.0.1,127.0.0.2" + scope, false},
		{"enterprise database rejected", "host=127.0.0.1" + scope + " dbname=identity_enterprise", false},
		{"shared role rejected", "host=127.0.0.1" + scope + " user=identity_runtime", false},
		{"empty source rejected", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseLocalIdentityDSN(tc.raw)
			if (err == nil) != tc.want {
				t.Fatalf("parse result: %v; want valid=%t", err, tc.want)
			}
			if tc.want && (len(cfg.RuntimeParams) != 1 || cfg.RuntimeParams["search_path"] == "") {
				t.Fatal("unexpected inherited PostgreSQL session parameters")
			}
		})
	}
}

func TestUsageReportPeerWiring(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	ca := filepath.Join(t.TempDir(), "report-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})
	if err := os.WriteFile(ca, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(fixture.Certificate().Raw))
	control := fmt.Sprintf("%x", sha256.Sum256([]byte("control-fixture")))
	for _, tc := range []struct {
		name, mode string
		deny       bool
	}{
		{"完整装配", "valid", false},
		{"默认关闭", "off", false},
		{"证书复用", "shared", true},
		{"缺少 CA", "missing-ca", true},
		{"单侧操作", "partial", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256", control)
			t.Setenv("IDENTITY_USAGE_REPORT_CLIENT_CERT_SHA256", pin)
			t.Setenv("IDENTITY_USAGE_REPORT_CLIENT_CA_FILE", ca)
			for _, name := range []string{"IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256",
				"IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", "IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256",
				"IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256"} {
				t.Setenv(name, "")
			}
			if tc.mode == "shared" {
				t.Setenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256", pin)
			}
			if tc.mode == "missing-ca" {
				t.Setenv("IDENTITY_USAGE_REPORT_CLIENT_CA_FILE", "")
			}
			opts := identity.Options{Operations: map[string]http.Handler{},
				Internal: func(*http.Request, string) bool { return true }}
			if tc.mode != "off" {
				opts.Operations[identity.UsageReportIssue] = http.NotFoundHandler()
				if tc.mode != "partial" {
					opts.Operations[identity.UsageReportVerify] = http.NotFoundHandler()
				}
			}
			peer, err := identity.PinnedServicePeer(pin, identity.UsageReportVerify)
			if err != nil {
				t.Fatal(err)
			}
			err = configureUsageReportPeers(&opts, x509.NewCertPool(), peer)
			if (err != nil) != tc.deny {
				t.Fatalf("unexpected report peer assembly: %v", err)
			}
			if tc.mode == "valid" {
				r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1", nil)
				r.TLS.VerifiedChains = [][]*x509.Certificate{{fixture.Certificate()}}
				r.TLS.PeerCertificates = []*x509.Certificate{fixture.Certificate()}
				if !opts.Internal(r, identity.UsageReportVerify) || opts.Internal(r, identity.UsageReportIssue) ||
					!opts.Internal(r, identity.PlatformVerificationOperation) {
					t.Fatal("report operation was not isolated from the existing peer predicate")
				}
			}
		})
	}
}

func TestTaskLoginOriginPeerWiring(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "peer.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "task.key")
	if err := os.WriteFile(key, []byte("0123456789abcdef0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	control, governance := &x509.Certificate{Raw: []byte("control")}, &x509.Certificate{Raw: []byte("governance")}
	t.Setenv("IDENTITY_CONTROL_CLIENT_CA_FILE", ca)
	t.Setenv("IDENTITY_GOVERNANCE_CLIENT_CA_FILE", ca)
	t.Setenv("IDENTITY_TASK_BFF_KEY_FILE", key)
	t.Setenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256", fmt.Sprintf("%x", sha256.Sum256(control.Raw)))
	t.Setenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256", fmt.Sprintf("%x", sha256.Sum256(governance.Raw)))

	for _, tc := range []struct {
		name     string
		enabled  bool
		peer     *x509.Certificate
		verified bool
		status   int
	}{
		{"disabled", false, governance, true, http.StatusForbidden},
		{"governance reaches handler", true, governance, true, http.StatusBadRequest},
		{"control cannot register", true, control, true, http.StatusForbidden},
		{"unverified governance cannot register", true, governance, false, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := identity.Options{Operations: map[string]http.Handler{}}
			if err := attachTaskBFF(opts, &pgstore.SessionExchange{}, tc.enabled); err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{}
			configureIdentityPeer(&opts, srv, false, true)
			if srv.TLSConfig.MinVersion != tls.VersionTLS13 || srv.TLSConfig.ClientAuth != tls.VerifyClientCertIfGiven {
				t.Fatal("unexpected TLS policy")
			}
			// Exercise the actual startup router with the post-handshake state.
			req := httptest.NewRequest(http.MethodPost, identity.Internal+"/task-login-origins", nil)
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.peer}}
			if tc.verified {
				req.TLS.VerifiedChains = [][]*x509.Certificate{{tc.peer}}
			}
			resp := httptest.NewRecorder()
			srv.Handler.ServeHTTP(resp, req)
			if resp.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", resp.Code, tc.status, resp.Body)
			}
		})
	}
}

func TestTaskOriginDatabaseRoleFence(t *testing.T) {
	dsn := os.Getenv("IDENTITY_TEST_TASK_ORIGIN_DSN")
	if dsn == "" {
		t.Skip("set IDENTITY_TEST_TASK_ORIGIN_DSN to a migrated disposable database")
	}
	for _, tc := range []struct {
		role, tenant string
		allowed      bool
	}{
		{"origin_writer", "origin-test", true},
		{"origin_writer", "missing-tenant", false},
		{"origin_reader", "origin-test", false},
		{"origin_editor", "origin-test", false},
	} {
		t.Run(tc.role+"/"+tc.tenant, func(t *testing.T) {
			cfg, err := pgx.ParseConfig(dsn)
			if err != nil {
				t.Fatal("invalid test DSN")
			}
			cfg.User = tc.role
			db := stdlib.OpenDB(*cfg)
			defer db.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := db.PingContext(ctx); err != nil {
				t.Fatalf("fixture role unavailable: %v", err)
			}
			if err := checkTaskOriginDatabase(ctx, db, tc.tenant); (err == nil) != tc.allowed {
				t.Fatalf("check = %v, want allowed = %t", err, tc.allowed)
			}
		})
	}
}

func TestLocalTaskOriginMode(t *testing.T) {
	dsn := os.Getenv("IDENTITY_TEST_LOCAL_ROLE_DSN")
	if dsn == "" || os.Getenv("IDENTITY_TEST_LOCAL_ORIGIN_ADMIN_DSN") == "" {
		t.Skip("requires a disposable local identity database with the origin migration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := openLocalIdentityDB(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, tc := range []struct {
		name, connection string
		enabled, allowed bool
	}{
		{"registered source", "test-connection", true, true},
		{"wrong connection", "other-connection", true, false},
		{"cannot downgrade", "test-connection", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkLocalTaskOriginMode(ctx, db, "fixture-platform", tc.connection, tc.enabled)
			if (err == nil) != tc.allowed {
				t.Fatalf("startup mode = %v, want allowed = %t", err, tc.allowed)
			}
		})
	}
}

func TestPasswordTaskAdmissionMode(t *testing.T) {
	dsn := os.Getenv("IDENTITY_TEST_PASSWORD_ADMISSION_DSN")
	if dsn == "" {
		t.Skip("requires disposable isolated password admission database")
	}
	cfg, err := parseLocalPasswordDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := checkPasswordTaskOriginMode(ctx, db, "fixture-platform", true); err != nil {
		t.Fatal(err)
	}
	if checkPasswordTaskOriginMode(ctx, db, "fixture-platform", false) == nil ||
		checkPasswordTaskOriginMode(ctx, db, "missing-tenant", true) == nil {
		t.Fatal("admission enabled without matching migration or source")
	}
	for i, name := range []string{"IDENTITY_SESSION_RECOVERY_KEY_FILE", "IDENTITY_PASSWORD_FINGERPRINT_KEY_FILE", "IDENTITY_TASK_BFF_KEY_FILE"} {
		path := filepath.Join(t.TempDir(), "key")
		key := sha256.Sum256([]byte(fmt.Sprintf("password-admission-test-key-%d", i)))
		if err := os.WriteFile(path, key[:], 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, path)
	}
	t.Setenv("IDENTITY_ENVIRONMENT_REF", "local-managed")
	t.Setenv("IDENTITY_TENANT_ID", "fixture-platform")
	t.Setenv("IDENTITY_PUBLIC_ORIGIN", "https://127.0.0.1:55445")
	t.Setenv("IDENTITY_LOCAL_PASSWORD_POSTGRES_DSN", dsn)
	t.Setenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256", fmt.Sprintf("%x", sha256.Sum256([]byte("fixture-governance"))))
	opts, runtimeDB, _, err := configureLocalPassword(ctx, "127.0.0.1:55445", true, true, false, false, false, false)
	if err != nil {
		t.Fatal("password task startup composition failed", err)
	}
	defer runtimeDB.Close()
	for _, op := range []string{identity.PasswordSessionOperation, identity.PlatformVerificationOperation,
		identity.TaskBFFIssue, identity.TaskBFFVerify, identity.TaskLoginOriginOperation} {
		if opts.Operations[op] == nil {
			t.Fatal("missing composed operation", op)
		}
	}
	for _, q := range []string{
		`UPDATE identity_auth.runtime_task_login_origin SET withdrawn_at=now()`,
		`DELETE FROM identity_auth.runtime_task_login_origin`,
		`UPDATE identity_auth.identity_auth_policy_method SET enabled=true`,
	} {
		if _, err := db.ExecContext(ctx, q); err == nil {
			t.Fatal("admission role can mutate authority facts")
		}
	}
	adminDSN := os.Getenv("IDENTITY_TEST_PASSWORD_ADMISSION_ADMIN_DSN")
	if adminDSN == "" {
		t.Fatal("missing isolated fixture administrator")
	}
	adminCfg, err := pgx.ParseConfig(adminDSN)
	if err != nil || adminCfg.Database != cfg.Database || adminCfg.Host != cfg.Host || adminCfg.Port != cfg.Port || adminCfg.User == cfg.User {
		t.Fatal("administrator must belong to same disposable database")
	}
	admin := stdlib.OpenDB(*adminCfg)
	defer admin.Close()
	for _, tc := range []struct{ id, disable, enable string }{
		{"method", `UPDATE identity_auth.identity_auth_policy_method SET enabled=false WHERE tenant_id='fixture-platform'`, `UPDATE identity_auth.identity_auth_policy_method SET enabled=true WHERE tenant_id='fixture-platform'`},
		{"policy", `UPDATE identity_auth.identity_auth_policy SET password_enabled=false WHERE tenant_id='fixture-platform'`, `UPDATE identity_auth.identity_auth_policy SET password_enabled=true WHERE tenant_id='fixture-platform'`},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO identity_auth.runtime_task_login_origin
		 (tenant_id,environment_ref,task_id,employee_id,session_id,method) VALUES ('fixture-platform','local-managed',$1,'employee','session','localaccount')`, tc.id); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.ExecContext(ctx, tc.disable); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.ExecContext(ctx, tc.enable); err != nil {
			t.Fatal(err)
		}
		var withdrawn bool
		if err := db.QueryRowContext(ctx, `SELECT withdrawn_at IS NOT NULL FROM identity_auth.runtime_task_login_origin WHERE task_id=$1`, tc.id).Scan(&withdrawn); err != nil || !withdrawn {
			t.Fatal("disabled source was resurrected", err)
		}
	}
}

// 使用一次性密码库，验证来源撤权保护的实际数据库结构而非模拟查询。
func TestPasswordOriginGuardFences(t *testing.T) {
	dsn := os.Getenv("IDENTITY_TEST_PASSWORD_ADMISSION_DSN")
	adminDSN := os.Getenv("IDENTITY_TEST_PASSWORD_ADMISSION_ADMIN_DSN")
	if dsn == "" || adminDSN == "" {
		t.Skip("requires disposable isolated password admission database")
	}
	cfg, err := parseLocalPasswordDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	adminCfg, err := pgx.ParseConfig(adminDSN)
	if err != nil || adminCfg.Database != cfg.Database || adminCfg.Host != cfg.Host ||
		adminCfg.Port != cfg.Port || adminCfg.User == cfg.User {
		t.Fatal("administrator must belong to same disposable database")
	}
	db, admin := stdlib.OpenDB(*cfg), stdlib.OpenDB(*adminCfg)
	defer db.Close()
	defer admin.Close()
	ctx := context.Background()
	const table = "identity_auth.identity_auth_policy"
	const source = "identity_auth.runtime_task_login_origin"
	const trigger = "CREATE OR REPLACE TRIGGER password_task_origin_policy_guard BEFORE "
	const target = " ON " + table + " FOR EACH ROW EXECUTE FUNCTION identity_auth.guard_password_task_origin_policy()"
	const restore = trigger + "INSERT OR UPDATE OR DELETE" + target
	for _, tc := range []struct{ name, change, reset string }{
		{"normal", "SELECT 1", "SELECT 1"},
		{"no update", trigger + "INSERT OR DELETE" + target, restore},
		{"conditional", trigger + "INSERT OR UPDATE OR DELETE ON " + table +
			" FOR EACH ROW WHEN (false) EXECUTE FUNCTION identity_auth.guard_password_task_origin_policy()", restore},
		{"schema create", "GRANT CREATE ON SCHEMA identity_auth TO identity_password_runtime",
			"REVOKE CREATE ON SCHEMA identity_auth FROM identity_password_runtime"},
		{"trigger grant", "GRANT TRIGGER ON " + table + " TO identity_password_runtime",
			"REVOKE TRIGGER ON " + table + " FROM identity_password_runtime"},
		{"unlogged origin", "ALTER TABLE " + source + " SET UNLOGGED", "ALTER TABLE " + source + " SET LOGGED"},
		{"guard owner", "ALTER FUNCTION identity_auth.guard_password_task_origin_policy()" +
			" OWNER TO identity_password_runtime",
			"ALTER FUNCTION identity_auth.guard_password_task_origin_policy() OWNER TO " +
				pgx.Identifier{adminCfg.User}.Sanitize()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := admin.ExecContext(ctx, tc.change); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := admin.ExecContext(ctx, tc.reset); err != nil {
					t.Fatal(err)
				}
			})
			err := checkPasswordTaskOriginMode(ctx, db, "fixture-platform", true)
			if (err == nil) != (tc.name == "normal") {
				t.Fatalf("invalid password source guard readiness: %v", err)
			}
		})
	}
}

// 验证密码运行角色不能直接重写凭据或会话所属主体。
func TestPasswordRuntimeRoleFences(t *testing.T) {
	dsn := os.Getenv("IDENTITY_TEST_PASSWORD_ADMISSION_DSN")
	adminDSN := os.Getenv("IDENTITY_TEST_PASSWORD_ADMISSION_ADMIN_DSN")
	if dsn == "" || adminDSN == "" {
		t.Skip("requires disposable isolated password admission database")
	}
	cfg, err := parseLocalPasswordDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	adminCfg, err := pgx.ParseConfig(adminDSN)
	if err != nil || adminCfg.Database != cfg.Database || adminCfg.Host != cfg.Host ||
		adminCfg.Port != cfg.Port || adminCfg.User == cfg.User {
		t.Fatal("administrator must belong to same disposable database")
	}
	db, admin := stdlib.OpenDB(*cfg), stdlib.OpenDB(*adminCfg)
	defer db.Close()
	defer admin.Close()
	ctx := context.Background()
	const to = " TO identity_password_runtime"
	const from = " FROM identity_password_runtime"
	const credentials = " ON identity_auth.identity_password_credential"
	const sessions = " ON identity_auth.identity_platform_session"
	const directory = " ON identity_auth.internal_employee"
	const rate = " ON identity_auth.identity_password_login_rate"
	const policy = " ON identity_auth.identity_auth_policy_method"
	const account = " ON identity_auth.identity_account"
	const receipt = " ON identity_auth.identity_password_login_receipt"
	for _, tc := range []struct{ name, change, reset string }{
		{"normal", "SELECT 1", "SELECT 1"},
		{"credential generation", "GRANT UPDATE (generation)" + credentials + to,
			"REVOKE UPDATE (generation)" + credentials + from},
		{"credential insert", "GRANT INSERT (account_id)" + credentials + to,
			"REVOKE INSERT (account_id)" + credentials + from},
		{"credential delete", "GRANT DELETE" + credentials + to, "REVOKE DELETE" + credentials + from},
		{"session tenant", "GRANT UPDATE (tenant_id)" + sessions + to,
			"REVOKE UPDATE (tenant_id)" + sessions + from},
		{"session account", "GRANT UPDATE (account_id)" + sessions + to,
			"REVOKE UPDATE (account_id)" + sessions + from},
		{"directory write", "GRANT UPDATE (active)" + directory + to,
			"REVOKE UPDATE (active)" + directory + from},
		{"missing rate update", "REVOKE UPDATE (attempts)" + rate + from,
			"GRANT UPDATE (attempts)" + rate + to},
		{"policy update", "GRANT UPDATE (enabled)" + policy + to, "REVOKE UPDATE (enabled)" + policy + from},
		{"account insert", "GRANT INSERT (account_id)" + account + to, "REVOKE INSERT (account_id)" + account + from},
		{"session delete", "GRANT DELETE" + sessions + to, "REVOKE DELETE" + sessions + from},
		{"receipt update", "GRANT UPDATE (session_id)" + receipt + to, "REVOKE UPDATE (session_id)" + receipt + from},
		{"missing credential read", "REVOKE SELECT (password_hash)" + credentials + from,
			"GRANT SELECT (password_hash)" + credentials + to},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := admin.ExecContext(ctx, tc.change); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := admin.ExecContext(ctx, tc.reset); err != nil {
					t.Fatal(err)
				}
			})
			var ready bool
			err := db.QueryRowContext(ctx, localPasswordFence, cfg.User, cfg.Database).Scan(&ready)
			if err != nil || ready != (tc.name == "normal") {
				t.Fatalf("invalid password runtime readiness: ready=%t err=%v", ready, err)
			}
		})
	}
}

func TestLocalIdentityRoleFence(t *testing.T) {
	dsn := os.Getenv("IDENTITY_TEST_LOCAL_ROLE_DSN")
	if dsn == "" {
		t.Skip("set IDENTITY_TEST_LOCAL_ROLE_DSN to a migrated, disposable local identity database")
	}
	for _, tc := range []struct {
		name string
		dsn  string
		want bool
	}{
		{"isolated runtime", dsn, true},
		{"other login role", dsn + " user=identity_runtime", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			db, err := openLocalIdentityDB(ctx, tc.dsn)
			if db != nil {
				defer db.Close()
			}
			if (err == nil) != tc.want {
				t.Fatalf("role fence: %v; want valid=%t", err, tc.want)
			}
		})
	}
}
