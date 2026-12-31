package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/pgstore"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/localoidc"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const localIdentityDB = "identity_local_managed"
const localIdentityRole = "identity_local_runtime"

func configureLocalOIDC(
	ctx context.Context, taskBFF, taskOrigins bool,
) (identity.Options, *sql.DB, func(context.Context) error, error) {
	var empty identity.Options
	cfg := localoidc.Config{
		Environment: os.Getenv("IDENTITY_ENVIRONMENT_REF"), Issuer: os.Getenv("IDENTITY_LOCAL_OIDC_ISSUER"),
		PublicOrigin: os.Getenv("IDENTITY_PUBLIC_ORIGIN"), Connection: os.Getenv("IDENTITY_LOCAL_OIDC_CONNECTION_ID"),
		UpstreamTenant: os.Getenv("IDENTITY_LOCAL_OIDC_TENANT_ID"), ClientID: os.Getenv("IDENTITY_LOCAL_OIDC_CLIENT_ID"),
	}
	tenant := os.Getenv("IDENTITY_TENANT_ID")
	if cfg.Environment != localoidc.Environment || !scopeID.MatchString(tenant) {
		return empty, nil, nil, errors.New("local OIDC requires local-managed environment and an explicit platform tenant")
	}
	secret, err := readLocalOIDCClientSecret()
	if err != nil {
		return empty, nil, nil, err
	}
	cfg.ClientSecret = secret
	ca, err := os.ReadFile(os.Getenv("IDENTITY_LOCAL_OIDC_CA_FILE"))
	if err != nil {
		return empty, nil, nil, errors.New("local OIDC requires a mounted upstream CA")
	}
	cfg.CA = ca
	provider, err := localoidc.New(ctx, cfg)
	if err != nil {
		return empty, nil, nil, err
	}
	// Never use the enterprise DSN or infer a runtime role from the upstream identity.
	db, err := openLocalIdentityDB(ctx, os.Getenv("IDENTITY_LOCAL_OIDC_POSTGRES_DSN"))
	if err != nil {
		return empty, nil, nil, err
	}
	if err := checkLocalTaskOriginMode(ctx, db, tenant, cfg.Connection, taskOrigins); err != nil {
		db.Close()
		return empty, nil, nil, err
	}
	opts, purge, err := attachLocalLogin(db, tenant, cfg, provider, taskBFF, taskOrigins)
	if err != nil {
		db.Close()
		return empty, nil, nil, err
	}
	return opts, db, purge, nil
}

func readLocalOIDCClientSecret() (string, error) {
	path, value := os.Getenv("IDENTITY_LOCAL_OIDC_CLIENT_SECRET_FILE"), os.Getenv("IDENTITY_LOCAL_OIDC_CLIENT_SECRET")
	if path == "" && len(value) >= 32 && len(value) <= 256 {
		return value, nil // Preserve the injected secret source for existing isolated test runners.
	}
	invalid := errors.New("local OIDC requires exactly one private client secret source")
	if path == "" || value != "" {
		return "", invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return "", invalid
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0o077 != 0 {
		return "", invalid
	}
	key, err := io.ReadAll(io.LimitReader(f, 258))
	defer clear(key)
	if err != nil || len(key) > 257 {
		return "", invalid
	}
	secret := strings.TrimSpace(string(key))
	if len(secret) < 32 || len(secret) > 256 || strings.ContainsAny(secret, "\r\n\t ") {
		return "", invalid
	}
	return secret, nil
}

// 数据库装上隔离来源策略后，不允许通过少传一个开关降级到旧登录逻辑。
func checkLocalTaskOriginMode(ctx context.Context, db *sql.DB, tenant, connection string, enabled bool) error {
	check, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var installed bool
	const marker = `SELECT to_regprocedure('identity_auth.guard_local_task_origin_policy()') IS NOT NULL`
	if err := db.QueryRowContext(check, marker).Scan(&installed); err != nil || installed != enabled {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("local OIDC task origin mode must match the isolated database migration"))
	}
	if !enabled {
		return nil
	}
	if err := checkTaskOriginDatabase(check, db, tenant); err != nil {
		return err
	}
	// 停用后允许重启服务，但每次登录、换码和任务验权仍会拒绝停用来源。
	const source = `SELECT EXISTS (SELECT 1 FROM identity_auth.identity_auth_policy_method
		WHERE tenant_id=$1 AND method='local-test' AND connection_id=$2)
		AND EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='identity_auth.identity_auth_policy_method'::regclass
		AND tgname='local_task_origin_policy_guard' AND tgenabled IN ('O','A')
		AND tgfoid='identity_auth.guard_local_task_origin_policy()'::regprocedure)`
	var registered bool
	if err := db.QueryRowContext(check, source, tenant, connection).Scan(&registered); err != nil || !registered {
		return specconst.Wrap(specconst.CodeRequiredDatabaseDown, errors.New("local OIDC task origins require a preconfigured local-test source"))
	}
	return nil
}

func attachLocalLogin(
	db *sql.DB, tenant string, cfg localoidc.Config, provider *localoidc.Provider, taskBFF, taskOrigins bool,
) (identity.Options, func(context.Context) error, error) {
	var empty identity.Options
	store, err := pgstore.NewLocalTestLogin(pgstore.Login{
		DB: db, Environment: cfg.Environment, Tenant: tenant, Connection: cfg.Connection,
		Corp: cfg.UpstreamTenant, App: cfg.ClientID, Origin: cfg.PublicOrigin, RequireAuthPolicy: taskOrigins,
	}, provider)
	if err != nil {
		return empty, nil, err
	}
	key, err := readMountedKey("IDENTITY_LOGIN_BROWSER_KEY_FILE")
	if err != nil {
		return empty, nil, err
	}
	err = store.ConfigureBrowserKey(key)
	clear(key)
	if err != nil {
		return empty, nil, err
	}
	// The managed desktop gets the connection from trusted configuration, not provider discovery.
	opts, err := provider.LoginOptions(store, store, store)
	if err != nil {
		return empty, nil, err
	}
	exchange, err := attachSessionExchange(&opts, store, cfg.PublicOrigin)
	if err != nil {
		return empty, nil, err
	}
	if taskBFF {
		if err := attachTaskBFF(opts, exchange, taskOrigins); err != nil {
			return empty, nil, err
		}
	}
	return opts, func(ctx context.Context) error {
		return errors.Join(store.PurgeAbandonedLogins(ctx), exchange.PurgeExchangeSecrets(ctx))
	}, nil
}

func parseLocalIdentityDSN(raw string) (*pgx.ConnConfig, error) {
	pg, err := pgx.ParseConfig(raw)
	invalid := errors.New("local OIDC requires a local identity_local_managed database and identity_local_runtime role")
	if raw == "" || err != nil || pg.Database != localIdentityDB || pg.User != localIdentityRole ||
		!localWorkerCoordinationDB(pg.Host) {
		return nil, invalid
	}
	for _, fallback := range pg.Fallbacks {
		if fallback == nil || fallback.Host != pg.Host || fallback.Port != pg.Port {
			return nil, invalid
		}
	}
	// Drop caller-supplied session settings, including role and startup options.
	pg.RuntimeParams = map[string]string{"search_path": "pg_catalog,identity_auth,pg_temp"}
	return pg, nil
}

func openLocalIdentityDB(ctx context.Context, raw string) (*sql.DB, error) {
	pg, err := parseLocalIdentityDSN(raw)
	if err != nil {
		return nil, err
	}
	db := stdlib.OpenDB(*pg)
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxIdleTime(2 * time.Minute)
	check, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var ready bool
	if err := db.QueryRowContext(check, localIdentityRoleCheck, pg.User, pg.Database).Scan(&ready); err != nil || !ready {
		db.Close()
		return nil, errors.New("local OIDC database isolation, migration or runtime grants check failed")
	}
	return db, nil
}

// Check effective privileges, including grants obtained through membership or ownership.
const localIdentityRoleCheck = `SELECT NOT pg_is_in_recovery()
 AND session_user=current_user AND current_user=$1 AND current_database()=$2
 AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user
   AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
 AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=current_user::regrole)
 AND NOT has_database_privilege(current_database(),'CREATE')
 AND has_schema_privilege('identity_auth','USAGE') AND NOT has_schema_privilege('identity_auth','CREATE')
 AND has_table_privilege('identity_auth.identity_employee_binding','SELECT')
 AND NOT has_table_privilege('identity_auth.identity_employee_binding','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege('identity_auth.identity_employee_binding','UPDATE,INSERT')
 AND NOT EXISTS (SELECT 1 FROM identity_auth.identity_employee_binding
   WHERE environment_ref <> 'local-managed' OR provider <> 'local-test')
 AND has_function_privilege(
   'identity_auth.lock_active_local_test_employee_binding(text,text,text,text,text,text,text,text)','EXECUTE')
 AND NOT has_function_privilege(
   'identity_auth.lock_active_employee_binding(text,text,text,text,text,text,text)','EXECUTE')
 AND EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='identity_auth.identity_platform_session'::regclass
   AND conname='ck_identity_session_logout_receipt' AND convalidated)
 AND has_column_privilege('identity_auth.identity_platform_session','refresh_generation','UPDATE')
 AND has_column_privilege('identity_auth.identity_platform_session','revoked_at','UPDATE')
 AND has_table_privilege('identity_auth.identity_refresh_consumption','INSERT')
 AND has_table_privilege('identity_auth.identity_session_proof_replay','INSERT')`
