package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/pgstore"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const localPasswordDB = "identity_password_managed"
const localPasswordRole = "identity_password_runtime"

func parseLocalPasswordDSN(raw string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(raw)
	invalid := errors.New("local password requires a dedicated local identity_password_managed database and role")
	if raw == "" || err != nil || cfg.Database != localPasswordDB || cfg.User != localPasswordRole ||
		!localWorkerCoordinationDB(cfg.Host) {
		return nil, invalid
	}
	for _, fallback := range cfg.Fallbacks {
		if fallback == nil || fallback.Host != cfg.Host || fallback.Port != cfg.Port {
			return nil, invalid
		}
	}
	cfg.RuntimeParams = map[string]string{"search_path": "pg_catalog,identity_auth,pg_temp"}
	return cfg, nil
}

func configureLocalPassword(ctx context.Context, addr string,
	taskBFF, taskOrigins, catalogCredentials, workflowCredentials, debugCredentials, usageCredentials bool) (
	identity.Options, *sql.DB, func(context.Context) error, error,
) {
	var empty identity.Options
	environment, tenant := os.Getenv("IDENTITY_ENVIRONMENT_REF"), os.Getenv("IDENTITY_TENANT_ID")
	origin := os.Getenv("IDENTITY_PUBLIC_ORIGIN")
	if environment != "local-managed" || !scopeID.MatchString(tenant) || origin != "https://"+addr {
		return empty, nil, nil, errors.New("local password requires local-managed and its exact loopback HTTPS origin")
	}
	cfg, err := parseLocalPasswordDSN(os.Getenv("IDENTITY_LOCAL_PASSWORD_POSTGRES_DSN"))
	if err != nil {
		return empty, nil, nil, err
	}
	recovery, err := readMountedKey("IDENTITY_SESSION_RECOVERY_KEY_FILE")
	if err != nil {
		return empty, nil, nil, err
	}
	defer clear(recovery)
	fingerprint, err := readMountedKey("IDENTITY_PASSWORD_FINGERPRINT_KEY_FILE")
	if err != nil {
		return empty, nil, nil, err
	}
	defer clear(fingerprint)
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	check, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var ready bool
	if err = db.QueryRowContext(check, localPasswordFence, cfg.User, cfg.Database).Scan(&ready); err != nil || !ready {
		db.Close()
		return empty, nil, nil, errors.New("local password database schema or limited runtime role is not ready")
	}
	if err = checkPasswordTaskOriginMode(check, db, tenant, taskOrigins); err != nil {
		db.Close()
		return empty, nil, nil, err
	}
	opts, cleanup, err := attachLocalPassword(db, environment, tenant, origin, recovery, fingerprint,
		taskBFF, taskOrigins, catalogCredentials, workflowCredentials, debugCredentials, usageCredentials)
	if err != nil {
		db.Close()
		return empty, nil, nil, err
	}
	return opts, db, cleanup, nil
}

// 任务来源需要隔离受理守卫和最小权限授权。
// 纯登录数据库保持兼容，但已安装的守卫不能降级。
func checkPasswordTaskOriginMode(ctx context.Context, db *sql.DB, tenant string, enabled bool) error {
	var installed bool
	const marker = `SELECT to_regprocedure('identity_auth.guard_password_task_origin_policy()') IS NOT NULL`
	if err := db.QueryRowContext(ctx, marker).Scan(&installed); err != nil || installed != enabled {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("password task origin mode must match the isolated admission migration"))
	}
	if !enabled {
		return nil
	}
	if err := checkTaskOriginDatabase(ctx, db, tenant); err != nil {
		return err
	}
	var ready bool
	if err := db.QueryRowContext(ctx, passwordTaskOriginGuardFence, tenant).Scan(&ready); err != nil || !ready {
		return specconst.Wrap(specconst.CodeRequiredDatabaseDown, errors.New("password task origin withdrawal guard or source is unavailable"))
	}
	return nil
}

// 检查触发器与 022 迁移的表、名称、事件及执行条件逐项对应。
// tgtype=31 表示 BEFORE ROW INSERT/UPDATE/DELETE；不能用仅有名称的触发器替代。
// 撤权依赖持久的权威事实，运行角色不能通过所有权、CREATE 或 TRIGGER 改写保护。
const passwordTaskOriginGuardFence = `SELECT EXISTS (
 SELECT 1 FROM identity_auth.identity_auth_policy_method
 WHERE tenant_id=$1 AND method='localaccount' AND connection_id IS NULL)
 AND (SELECT count(*)=2 FROM pg_trigger
 WHERE (tgname,tgrelid) IN (
 ('password_task_origin_policy_guard','identity_auth.identity_auth_policy'::regclass),
 ('password_task_origin_method_guard','identity_auth.identity_auth_policy_method'::regclass))
 AND tgenabled IN ('O','A') AND tgfoid='identity_auth.guard_password_task_origin_policy()'::regprocedure
 AND tgtype=31 AND tgqual IS NULL AND tgnargs=0 AND tgattr=''::int2vector AND NOT tgisinternal)
 AND EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='identity_auth'
 AND NOT pg_has_role(current_user,nspowner,'MEMBER')
 AND has_schema_privilege(current_user,oid,'USAGE') AND NOT has_schema_privilege(current_user,oid,'CREATE'))
 AND EXISTS (SELECT 1 FROM pg_proc WHERE oid='identity_auth.guard_password_task_origin_policy()'::regprocedure
 AND NOT pg_has_role(current_user,proowner,'MEMBER'))
 AND (SELECT count(*)=6 FROM pg_class WHERE oid IN (
 'identity_auth.identity_auth_policy'::regclass,'identity_auth.identity_auth_policy_method'::regclass,
 'identity_auth.runtime_task_login_origin'::regclass,'identity_auth.identity_platform_session'::regclass,
 'identity_auth.runtime_delegation'::regclass,'identity_auth.runtime_revocation'::regclass)
 AND relkind='r' AND relpersistence='p' AND NOT pg_has_role(current_user,relowner,'MEMBER')
 AND NOT has_table_privilege(current_user,oid,'TRIGGER'))`

func attachLocalPassword(db *sql.DB, env, tenant, origin string, recovery, fingerprint []byte,
	taskBFF, taskOrigins, catalogCredentials, workflowCredentials, debugCredentials, usageCredentials bool) (
	identity.Options, func(context.Context) error, error,
) {
	var empty identity.Options
	store, err := pgstore.NewPasswordSessions(db, env, tenant, recovery, fingerprint, pgstore.InternalEmployeeAuthority)
	if err != nil {
		return empty, nil, err
	}
	ops, err := identity.SessionOperations(store, origin)
	if err != nil {
		return empty, nil, err
	}
	proof := identity.DPoPVerifier{}
	ops[identity.PasswordSessionOperation], err = identity.NewPasswordSessionHandler(store, proof, origin)
	if err != nil {
		return empty, nil, err
	}
	ops[identity.SessionRenewalOperation], err = identity.NewSessionRenewalHandler(store, proof, origin)
	if err != nil {
		return empty, nil, err
	}
	ops[identity.PlatformVerificationOperation] = identity.PlatformVerificationHandler(store)
	opts := identity.Options{Operations: ops, LoginProviders: []identity.LoginProvider{{
		TenantID: tenant, ConnectionID: "platform-account", Provider: "localaccount", DisplayName: "平台账号", LoginEnabled: true,
	}}, LoginProviderAvailable: func(ctx context.Context, _ identity.LoginProvider) (bool, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		var enabled bool
		err := db.QueryRowContext(ctx, localPasswordAvailable, tenant).Scan(&enabled)
		return enabled, err
	}}
	if catalogCredentials {
		key, err := readMountedKey("IDENTITY_RESOURCE_CATALOG_KEY_FILE")
		if err != nil {
			return empty, nil, err
		}
		defer clear(key)
		credentials, err := identity.NewResourceCatalogCredentials(store, key)
		if err != nil {
			return empty, nil, err
		}
		ops[identity.ResourceCatalogIssue] = credentials.Handler(true)
		ops[identity.ResourceCatalogVerify] = credentials.Handler(false)
	}
	if workflowCredentials {
		key, err := readMountedKey("IDENTITY_WORKFLOW_DRAFT_KEY_FILE")
		if err != nil {
			return empty, nil, err
		}
		defer clear(key)
		credentials, err := identity.NewWorkflowDraftCredentials(store, key)
		if err != nil {
			return empty, nil, err
		}
		ops[identity.WorkflowDraftIssue] = credentials.Handler(true)
		ops[identity.WorkflowDraftVerify] = credentials.Handler(false)
	}
	if debugCredentials && !taskBFF {
		return empty, nil, errors.New("workflow debug requires task BFF credentials")
	}
	if taskBFF {
		if err := attachTaskBFFWithDebug(opts, store, taskOrigins, debugCredentials); err != nil {
			return empty, nil, err
		}
	}
	if usageCredentials {
		opts, err = attachUsageReportCredentials(opts, store)
		if err != nil {
			return empty, nil, err
		}
	}
	return opts, store.PurgePasswordSecrets, nil
}

// 报表使用独立密钥，复用当前已验证的密码会话权威，不复用任务委托。
func attachUsageReportCredentials(opts identity.Options, store identity.TaskSessionAuthority) (identity.Options, error) {
	key, err := readMountedKey("IDENTITY_USAGE_REPORT_KEY_FILE")
	if err != nil {
		return identity.Options{}, err
	}
	defer clear(key)
	return identity.WithUsageReportCredentials(opts, store, key,
		os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256"), os.Getenv("IDENTITY_USAGE_REPORT_CLIENT_CERT_SHA256"))
}

const localPasswordAvailable = `SELECT EXISTS (SELECT 1 FROM identity_auth.identity_auth_policy p
	JOIN identity_auth.identity_auth_policy_method m USING (tenant_id)
	WHERE p.tenant_id=$1 AND p.directory_source='internal' AND p.password_enabled AND NOT p.external_login_enabled
	AND m.method='localaccount' AND m.enabled AND m.connection_id IS NULL
	AND NOT EXISTS (SELECT 1 FROM identity_auth.identity_auth_policy_method other
		WHERE other.tenant_id=p.tenant_id AND other.method<>'localaccount' AND other.enabled))`

// 密码运行角色只能维护登录状态、限流计数和会话轮换字段。
// 与 grant_password_runtime.sql 的 UPDATE 列逐项比对，同时拒绝凭据和内部目录写权限。
// 不允许用合法的单列授权掩盖其他列上的越权或运行所需权限缺失。
const localPasswordFence = `SELECT current_user=$1 AND session_user=$1 AND current_database()=$2
	AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND NOT rolsuper AND NOT rolcreaterole
		AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls)
	AND has_function_privilege(current_user,'identity_auth.lock_active_internal_employee(text,text)','EXECUTE')
	AND NOT has_function_privilege(current_user,'identity_auth.put_internal_employee(text,text,bigint,boolean,text,text)','EXECUTE')
	AND NOT has_function_privilege(current_user,'identity_auth.provision_internal_account(text,text,text,text,text,text,text)','EXECUTE')
	AND NOT has_function_privilege(current_user,'identity_auth.change_internal_account(text,text,bigint,text,text,text,text)','EXECUTE')
	AND NOT has_table_privilege(current_user,'identity_auth.identity_login_transaction','INSERT')
	AND has_table_privilege(current_user,'identity_auth.identity_password_login_rate','INSERT')
	AND has_table_privilege(current_user,'identity_auth.identity_password_login_receipt','INSERT')
	AND has_column_privilege(current_user,'identity_auth.identity_platform_session','account_id','INSERT')
	AND NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.oid IN (
	 'identity_auth.identity_password_credential'::regclass,'identity_auth.internal_employee'::regclass,
	 'identity_auth.internal_employee_change'::regclass,'identity_auth.identity_auth_policy'::regclass,
	 'identity_auth.identity_auth_policy_method'::regclass)
	 AND (has_any_column_privilege(current_user,c.oid,'INSERT, UPDATE')
	 OR has_table_privilege(current_user,c.oid,'DELETE, TRUNCATE, TRIGGER')
	 OR pg_has_role(current_user,c.relowner,'MEMBER')))
	-- 登录凭据必须全部可读，缺少任一必要列都不能就绪。
	AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY[
	 'account_id','password_hash','hash_algorithm','hash_parameters','generation','active']) AS col
	 WHERE NOT has_column_privilege(current_user,'identity_auth.identity_password_credential',col,'SELECT'))
	-- 禁止绕过获批的开户、注销和回执写入过程。
	AND NOT has_any_column_privilege(current_user,'identity_auth.identity_account','INSERT')
	AND NOT has_any_column_privilege(current_user,'identity_auth.identity_password_login_receipt','UPDATE')
	AND NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.oid IN (
	 'identity_auth.identity_account'::regclass,'identity_auth.identity_platform_session'::regclass)
	 AND (has_table_privilege(current_user,c.oid,'DELETE, TRUNCATE, TRIGGER')
	 OR pg_has_role(current_user,c.relowner,'MEMBER')))
	AND NOT EXISTS (SELECT 1 FROM pg_attribute a
	 WHERE a.attrelid='identity_auth.identity_platform_session'::regclass AND a.attnum>0 AND NOT a.attisdropped
	 AND has_column_privilege(current_user,a.attrelid,a.attnum,'UPDATE') <> (a.attname IN (
	 'recovery_ciphertext','revoked_at','logout_key_digest','access_digest','refresh_digest',
	 'refresh_generation','access_expires_at','refresh_expires_at','recover_until')))
	AND NOT EXISTS (SELECT 1 FROM pg_attribute a
	 WHERE a.attrelid='identity_auth.identity_password_login_rate'::regclass AND a.attnum>0 AND NOT a.attisdropped
	 AND has_column_privilege(current_user,a.attrelid,a.attnum,'UPDATE') <> (a.attname IN ('attempts','window_start')))
	AND NOT EXISTS (SELECT 1 FROM pg_attribute a
	 WHERE a.attrelid='identity_auth.identity_account'::regclass AND a.attnum>0 AND NOT a.attisdropped
	 AND has_column_privilege(current_user,a.attrelid,a.attnum,'UPDATE') <> (a.attname IN (
	 'status','failed_attempts','locked_until','updated_at')))`
