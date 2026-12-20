package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"identity-api/internal/identity"
	"identity-api/internal/pgstore"
	"identity-api/internal/provider/wecom"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8083", "local development listen address")
	enableWeCom := flag.Bool("enable-wecom-login", false, "enable the enterprise login pilot")
	enableExchange := flag.Bool("enable-session-exchange", false, "enable device-bound session exchange for the login pilot")
	verifyPeer := flag.Bool("enable-platform-verification", false, "enable TLS client authenticated control-plane identity pilot")
	syncDirectory := flag.Bool("enable-directory-sync", false, "enable authoritative binding snapshot pilot with separate role and TLS peer")
	taskBFF := flag.Bool("enable-task-bff-credentials", false, "enable loopback task BFF credential pilot")
	workerPilot := flag.Bool("worker-coordination-pilot", false, "enable isolated TLS Worker verification")
	flag.Parse()
	if *workerPilot {
		if *enableWeCom || *enableExchange || *verifyPeer || *syncDirectory || *taskBFF || flag.NArg() != 0 {
			log.Fatal("worker coordination pilot cannot share a listener with other identity modes")
		}
		if err := runWorkerCoordinationPilot(*addr); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *taskBFF && !*verifyPeer {
		log.Fatal("task BFF credentials require TLS identity pilot")
	}
	if *syncDirectory && !*verifyPeer {
		log.Fatal("directory sync requires TLS identity pilot")
	}
	if *verifyPeer && !*enableExchange {
		log.Fatal("platform verification requires session exchange")
	}
	if *enableExchange && !*enableWeCom {
		log.Fatal("session exchange requires the enterprise login pilot")
	}
	host, _, err := net.SplitHostPort(*addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		log.Fatal("identity-api development server requires an explicit loopback address")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	opts := identity.Options{}
	if *enableWeCom {
		var db *sql.DB
		var cleanup func(context.Context) error
		opts, db, cleanup, err = configureWeCom(*enableExchange, *taskBFF)
		if err != nil {
			log.Fatal(err)
		}
		defer db.Close()
		done := make(chan struct{})
		go func() { defer close(done); runIdentityCleanup(ctx, cleanup) }()
		defer func() { stop(); <-done }()
	}
	server := &http.Server{Addr: *addr, Handler: identity.NewHandler(opts), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	if *verifyPeer {
		peer, err := identity.ServicePeer(os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256"))
		if err != nil {
			log.Fatal("invalid control-plane client certificate pin")
		}
		pem, err := os.ReadFile(os.Getenv("IDENTITY_CONTROL_CLIENT_CA_FILE"))
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			log.Fatal("invalid control-plane client CA")
		}
		opts.Internal = peer
		if *syncDirectory {
			directoryPin := os.Getenv("IDENTITY_DIRECTORY_CLIENT_CERT_SHA256")
			directoryPeer, err := identity.PinnedServicePeer(directoryPin, identity.BindingSyncOperation)
			if err != nil || strings.EqualFold(directoryPin, os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256")) {
				log.Fatal("directory sync requires a separate client certificate pin")
			}
			directoryCA, err := os.ReadFile(os.Getenv("IDENTITY_DIRECTORY_CLIENT_CA_FILE"))
			if err != nil || !pool.AppendCertsFromPEM(directoryCA) {
				log.Fatal("invalid directory client CA")
			}
			directory, err := configureDirectory()
			if err != nil {
				log.Fatal(err)
			}
			defer directory.DB.Close()
			opts.Internal = func(r *http.Request, op string) bool { return peer(r, op) || directoryPeer(r, op) }
			opts.Operations[identity.BindingSyncOperation] = identity.BindingSyncHandler(directory, directory.Connection)
		}
		if *taskBFF {
			controlPin := os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256")
			governancePin := os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256")
			issue, issueErr := identity.PinnedServicePeer(controlPin, identity.TaskBFFIssue)
			verify, verifyErr := identity.PinnedServicePeer(governancePin, identity.TaskBFFVerify)
			if issueErr != nil || verifyErr != nil || strings.EqualFold(governancePin, controlPin) || (*syncDirectory && strings.EqualFold(governancePin, os.Getenv("IDENTITY_DIRECTORY_CLIENT_CERT_SHA256"))) {
				log.Fatal("task BFF verification requires a distinct Governance client certificate")
			}
			pem, err := os.ReadFile(os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CA_FILE"))
			if err != nil || !pool.AppendCertsFromPEM(pem) {
				log.Fatal("invalid Governance client CA")
			}
			previous := opts.Internal
			opts.Internal = func(r *http.Request, op string) bool { return previous(r, op) || issue(r, op) || verify(r, op) }
		}
		server.Handler = identity.NewHandler(opts)
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			log.Print("graceful shutdown incomplete")
			_ = server.Close()
		}
	}()
	log.Printf("identity-api loopback: %s; enterprise login pilot=%t; session exchange=%t", *addr, *enableWeCom, *enableExchange)
	if *verifyPeer {
		err = server.ListenAndServeTLS(os.Getenv("IDENTITY_TLS_CERT_FILE"), os.Getenv("IDENTITY_TLS_KEY_FILE"))
	} else {
		err = server.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
}

// runWorkerCoordinationPilot owns a dedicated loopback listener. It intentionally
// does not call NewHandler: enterprise login and the other private routes are absent.
func runWorkerCoordinationPilot(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("worker coordination pilot requires a literal loopback listener")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	server, db, err := configureWorkerCoordinationPilot(ctx, addr, os.Getenv)
	if err != nil {
		return err
	}
	defer db.Close()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return errors.New("cannot bind worker coordination pilot listener")
	}
	defer listener.Close()
	done := make(chan error, 1)
	// TLS configuration has already been checked before the socket becomes visible.
	go func() { done <- server.ServeTLS(listener, "", "") }()
	log.Printf("worker coordination verification pilot listening on %s; other routes disabled", listener.Addr())
	select {
	case err = <-done:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return errors.New("worker coordination pilot listener failed")
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			log.Print("worker coordination pilot graceful shutdown incomplete")
		}
		<-done
	}
	return nil
}

func configureWorkerCoordinationPilot(
	ctx context.Context, addr string, env func(string) string,
) (*http.Server, *sql.DB, error) {
	certificate, err := tls.LoadX509KeyPair(env("IDENTITY_WORKER_PILOT_TLS_CERT_FILE"),
		env("IDENTITY_WORKER_PILOT_TLS_KEY_FILE"))
	if err != nil {
		return nil, nil, errors.New("invalid worker coordination pilot server certificate or key")
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(env("IDENTITY_WORKER_PILOT_CLIENT_CA_FILE"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, nil, errors.New("invalid worker coordination pilot Governance CA")
	}
	db, err := openWorkerCoordinationReader(ctx, env("IDENTITY_WORKER_PILOT_POSTGRES_DSN"))
	if err != nil {
		return nil, nil, err
	}
	h, err := identity.NewWorkerCoordinationVerification(env("IDENTITY_WORKER_PILOT_CLIENT_CERT_SHA256"),
		pgstore.WorkerBearerAuthority{DB: db})
	if err != nil {
		db.Close()
		return nil, nil, errors.New("invalid worker coordination pilot Governance certificate pin")
	}
	// Exact path comparison prevents redirecting a credential-bearing POST.
	// The handler itself validates the method and authenticates the caller before parsing.
	candidate := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != identity.WorkerCoordinationVerificationPath {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
	localTLS := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, Certificates: []tls.Certificate{certificate}}
	server := &http.Server{Addr: addr, Handler: candidate, TLSConfig: localTLS,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 8 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	return server, db, nil
}

func openWorkerCoordinationReader(ctx context.Context, dsn string) (*sql.DB, error) {
	pg, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || !localWorkerCoordinationDB(pg.Host) || pg.User == "" {
		return nil, errors.New("worker coordination pilot requires a local PostgreSQL verifier DSN")
	}
	// Validate fallback targets too: pgx can traverse extra hosts or TLS fallbacks.
	for _, fallback := range pg.Fallbacks {
		if fallback == nil || !localWorkerCoordinationDB(fallback.Host) {
			return nil, errors.New("worker coordination pilot PostgreSQL fallback is not local")
		}
	}
	// The verifier must log in with its own grants, never borrow a restricted role from a broader login.
	for name := range pg.RuntimeParams {
		if strings.EqualFold(name, "role") || strings.EqualFold(name, "session_authorization") {
			return nil, errors.New("worker coordination verifier requires its own PostgreSQL login role")
		}
	}
	pg.RuntimeParams["search_path"] = "pg_catalog,identity_auth,pg_temp"
	db := stdlib.OpenDB(*pg)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(time.Minute)
	check, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var ready bool
	if err := db.QueryRowContext(check, workerCoordinationRoleCheck, pg.User).Scan(&ready); err != nil || !ready {
		db.Close()
		return nil, errors.New("worker pilot requires primary PostgreSQL and a dedicated read-only role")
	}
	return db, nil
}

func localWorkerCoordinationDB(host string) bool {
	return filepath.IsAbs(host) || net.ParseIP(host).IsLoopback()
}

// Check effective grants including column writes, role membership and table ownership.
// This is a startup fence, not a replacement for granting only the documented reader role.
const workerCoordinationRoleCheck = `SELECT NOT pg_is_in_recovery() AND session_user=current_user AND current_user=$1
 AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user
   AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
 AND has_schema_privilege(current_user,'identity_auth','USAGE')
 AND NOT has_schema_privilege(current_user,'identity_auth','CREATE')
 AND NOT EXISTS (SELECT 1 FROM pg_class AS c
   WHERE c.oid IN ('identity_auth.worker_holder'::regclass,'identity_auth.worker_bearer'::regclass)
   AND (pg_has_role(c.relowner,'MEMBER') OR NOT has_table_privilege(c.oid,'SELECT')
     OR has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
     OR has_any_column_privilege(c.oid,'INSERT,UPDATE,REFERENCES')))`

var scopeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func configureWeCom(enableExchange, enableTaskBFF bool) (identity.Options, *sql.DB, func(context.Context) error, error) {
	var opts identity.Options
	tenant, env := os.Getenv("IDENTITY_TENANT_ID"), os.Getenv("IDENTITY_ENVIRONMENT_REF")
	dsn := os.Getenv("IDENTITY_POSTGRES_DSN")
	appID, err := strconv.ParseUint(os.Getenv("IDENTITY_WECOM_AGENT_ID"), 10, 64)
	if err != nil || dsn == "" || !scopeID.MatchString(tenant) || !scopeID.MatchString(env) {
		return opts, nil, nil, errors.New("identity login pilot requires PostgreSQL, tenant, environment and enterprise app configuration")
	}
	cfg := wecom.Config{
		CorpID: os.Getenv("IDENTITY_WECOM_CORP_ID"), AgentID: appID,
		ConnectionID: os.Getenv("IDENTITY_WECOM_CONNECTION_ID"),
		PublicOrigin: os.Getenv("IDENTITY_PUBLIC_ORIGIN"), AppSecret: os.Getenv("IDENTITY_WECOM_APP_SECRET"),
	}
	p, err := wecom.New(cfg)
	if err != nil {
		return opts, nil, nil, err
	}
	pg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return opts, nil, nil, errors.New("invalid identity PostgreSQL configuration")
	}
	// Never inherit a DSN search_path or resolve application tables in public.
	pg.RuntimeParams["search_path"] = "pg_catalog,identity_auth,pg_temp"
	db := stdlib.OpenDB(*pg)
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxIdleTime(2 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var ready bool
	err = db.QueryRowContext(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('identity_auth.identity_platform_session') AND conname='fk_identity_session_login_scope' AND convalidated)
 AND to_regclass('identity_auth.identity_session_proof_replay') IS NOT NULL
 AND has_schema_privilege(current_user, 'identity_auth', 'USAGE')
 AND NOT has_schema_privilege(current_user, 'identity_auth', 'CREATE')
 AND has_table_privilege(current_user, 'identity_auth.identity_employee_binding', 'SELECT')
 AND NOT has_any_column_privilege(current_user, 'identity_auth.identity_employee_binding', 'UPDATE, INSERT')
 AND NOT has_table_privilege(current_user, 'identity_auth.identity_employee_binding', 'INSERT, DELETE, TRUNCATE')
 AND has_function_privilege(current_user, 'identity_auth.lock_active_employee_binding(text,text,text,text,text,text,text)', 'EXECUTE')`).Scan(&ready)
	if err != nil || !ready {
		db.Close()
		return opts, nil, nil, errors.New("identity PostgreSQL schema migration or runtime role checks failed")
	}
	store := &pgstore.Login{DB: db, Environment: env, Tenant: tenant, Connection: cfg.ConnectionID, Corp: cfg.CorpID, App: strconv.FormatUint(appID, 10), Origin: cfg.PublicOrigin, Provider: p}
	key, err := readMountedKey("IDENTITY_LOGIN_BROWSER_KEY_FILE")
	if err == nil {
		err = store.ConfigureBrowserKey(key)
	}
	clear(key)
	if err != nil {
		db.Close()
		return opts, nil, nil, err
	}
	opts, err = p.LoginOptions(store, store, store)
	if err != nil {
		db.Close()
		return opts, nil, nil, err
	}
	opts.LoginProviders = []identity.LoginProvider{{TenantID: tenant, ConnectionID: cfg.ConnectionID, Provider: "wecom", DisplayName: "企业微信"}}
	if !enableExchange {
		return opts, db, store.PurgeAbandonedLogins, nil
	}
	err = db.QueryRowContext(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='identity_auth.identity_platform_session'::regclass AND conname='ck_identity_session_logout_receipt' AND convalidated)
 AND has_column_privilege(current_user,'identity_auth.identity_platform_session','revoked_at','UPDATE')
 AND has_column_privilege(current_user,'identity_auth.identity_platform_session','logout_key_digest','UPDATE')
 AND to_regclass('identity_auth.identity_refresh_consumption') IS NOT NULL
 AND has_table_privilege(current_user,'identity_auth.identity_refresh_consumption','SELECT')
 AND has_table_privilege(current_user,'identity_auth.identity_refresh_consumption','INSERT')
 AND has_table_privilege(current_user,'identity_auth.identity_refresh_consumption','DELETE')
 AND has_column_privilege(current_user,'identity_auth.identity_platform_session','refresh_generation','UPDATE')
 AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='identity_auth.identity_employee_binding'::regclass AND attname='invalid_before' AND NOT attisdropped)
 AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='identity_auth.identity_login_transaction'::regclass AND attname='created_at' AND NOT attisdropped)`).Scan(&ready)
	if err != nil || !ready {
		db.Close()
		return identity.Options{}, nil, nil, errors.New("identity session lifecycle migration or runtime grants missing")
	}
	exchange, err := attachSessionExchange(&opts, store, cfg.PublicOrigin)
	if err != nil {
		db.Close()
		return identity.Options{}, nil, nil, err
	}
	if enableTaskBFF {
		key, err := readMountedKey("IDENTITY_TASK_BFF_KEY_FILE")
		if err != nil {
			db.Close()
			return identity.Options{}, nil, nil, err
		}
		task, err := identity.NewTaskBFF(exchange, key)
		clear(key)
		if err != nil {
			db.Close()
			return identity.Options{}, nil, nil, err
		}
		opts.Operations[identity.TaskBFFIssue] = task.Handler(true)
		opts.Operations[identity.TaskBFFVerify] = task.Handler(false)
	}
	return opts, db, func(ctx context.Context) error {
		return errors.Join(store.PurgeAbandonedLogins(ctx), exchange.PurgeExchangeSecrets(ctx))
	}, nil
}

func configureDirectory() (*pgstore.BindingSync, error) {
	primary, err := pgx.ParseConfig(os.Getenv("IDENTITY_POSTGRES_DSN"))
	if err != nil {
		return nil, errors.New("invalid primary database configuration")
	}
	raw := os.Getenv("IDENTITY_DIRECTORY_POSTGRES_DSN")
	cfg, err := pgx.ParseConfig(raw)
	if raw == "" || err != nil || cfg.User == primary.User || cfg.Host != primary.Host || cfg.Port != primary.Port || cfg.Database != primary.Database {
		return nil, errors.New("directory role requires a distinct account on the same identity database")
	}
	cfg.RuntimeParams["search_path"] = "pg_catalog,identity_auth,pg_temp"
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(4)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var ready bool
	err = db.QueryRowContext(ctx, `SELECT current_user=session_user
 AND NOT has_schema_privilege(current_user,'identity_auth','CREATE')
 AND has_table_privilege(current_user,'identity_auth.identity_employee_binding','INSERT')
 AND has_column_privilege(current_user,'identity_auth.identity_employee_binding','source_revision','UPDATE')
 AND NOT has_column_privilege(current_user,'identity_auth.identity_employee_binding','employee_id','UPDATE')
 AND NOT has_column_privilege(current_user,'identity_auth.identity_platform_session','access_digest','SELECT')
 AND NOT has_column_privilege(current_user,'identity_auth.identity_platform_session','access_digest','UPDATE')
 AND has_column_privilege(current_user,'identity_auth.identity_platform_session','revoked_at','UPDATE')`).Scan(&ready)
	if err != nil || !ready {
		db.Close()
		return nil, errors.New("directory database role check failed")
	}
	app, _ := strconv.ParseUint(os.Getenv("IDENTITY_WECOM_AGENT_ID"), 10, 64)
	return &pgstore.BindingSync{DB: db, Environment: os.Getenv("IDENTITY_ENVIRONMENT_REF"), Tenant: os.Getenv("IDENTITY_TENANT_ID"), Connection: os.Getenv("IDENTITY_WECOM_CONNECTION_ID"), Corp: os.Getenv("IDENTITY_WECOM_CORP_ID"), App: strconv.FormatUint(app, 10)}, nil
}

func readMountedKey(env string) ([]byte, error) {
	f, err := os.Open(os.Getenv(env))
	if err != nil {
		return nil, errors.New(env + " requires a mounted key file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != 32 {
		return nil, errors.New(env + " must reference a file containing exactly 32 raw bytes")
	}
	key, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errors.New("invalid key file: " + env)
	}
	return key, nil
}

func attachSessionExchange(opts *identity.Options, store *pgstore.Login, origin string) (*pgstore.SessionExchange, error) {
	key, err := readMountedKey("IDENTITY_SESSION_RECOVERY_KEY_FILE")
	if err != nil {
		return nil, err
	}
	defer clear(key)
	exchange, err := pgstore.NewSessionExchange(store, key)
	if err != nil {
		return nil, err
	}
	handler, err := identity.NewSessionExchangeHandler(exchange, identity.DPoPVerifier{}, origin)
	if err != nil {
		return nil, err
	}
	ops, err := identity.DeviceBoundLoginOperations(store, origin)
	if err != nil {
		return nil, err
	}
	for name, op := range ops {
		opts.Operations[name] = op
	}
	sessions, err := identity.SessionOperations(exchange, origin)
	if err != nil {
		return nil, err
	}
	for name, op := range sessions {
		opts.Operations[name] = op
	}
	renewal, err := identity.NewSessionRenewalHandler(exchange, identity.DPoPVerifier{}, origin)
	if err != nil {
		return nil, err
	}
	opts.Operations[identity.SessionRenewalOperation] = renewal
	opts.Operations[identity.PlatformVerificationOperation] = identity.PlatformVerificationHandler(exchange)
	opts.Operations[identity.SessionExchangeOperation] = handler
	return exchange, nil
}

func runIdentityCleanup(ctx context.Context, purge func(context.Context) error) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		cleanup, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := purge(cleanup)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Print("identity session exchange cleanup failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
