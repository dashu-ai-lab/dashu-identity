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

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/pgstore"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/wecom"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8083", "local development listen address")
	mode := flag.String("mode", ModePilot, "assembly mode: pilot or production")
	checkConfig := flag.Bool("check-config", false, "validate assembly config and exit")
	checkAssembly := flag.Bool("check-assembly", false, "validate assembly wiring and exit")
	enableWeCom := flag.Bool("enable-wecom-login", false, "enable the enterprise login pilot")
	localOIDC := flag.Bool("enable-local-oidc-login", false, "enable isolated local-managed OIDC login")
	localPassword := flag.Bool("enable-local-password-login", false, "enable isolated internal password login")
	enableExchange := flag.Bool("enable-session-exchange", false,
		"enable device-bound session exchange for the login pilot")
	verifyPeer := flag.Bool("enable-platform-verification", false,
		"enable TLS client authenticated control-plane identity pilot")
	syncDirectory := flag.Bool("enable-directory-sync", false,
		"enable authoritative binding snapshot pilot with separate role and TLS peer")
	taskBFF := flag.Bool("enable-task-bff-credentials", false, "enable loopback task BFF credential pilot")
	catalogCredentials := flag.Bool("enable-resource-catalog-credentials", false,
		"enable loopback password-session catalog credential pilot")
	workflowCredentials := flag.Bool("enable-workflow-draft-credentials", false,
		"enable loopback workflow draft credential pilot")
	debugCredentials := flag.Bool("enable-workflow-debug-credentials", false, "enable loopback DEBUG credentials")
	usageCredentials := flag.Bool("enable-usage-report-credentials", false,
		"enable isolated usage report credentials")
	taskOrigins := flag.Bool("enable-task-login-origins", false, "enable policy-backed task admission")
	workerPilot := flag.Bool("worker-coordination-pilot", false, "enable isolated TLS Worker verification")
	inputIdentity := flag.Bool("workflow-input-identity", false, "enable dedicated INPUT_READ verification")
	flag.Parse()
	// 生产模式与可分面校验共用单一组合根，绝不回落到试点装配。
	if *checkConfig || *checkAssembly || *mode != ModePilot {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runProductionRoot(ctx, *addr, *mode, *checkConfig, *checkAssembly, os.Getenv); err != nil {
			code, message, _ := specconst.CodeOf(err)
			log.Fatalf("%d: %s", code, message)
		}
		return
	}
	if *inputIdentity {
		if err := runWorkflowInputMode(*addr); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := validateCredentialPilots(*localPassword, *verifyPeer, *taskBFF, *catalogCredentials,
		*workflowCredentials, *debugCredentials); err != nil {
		log.Fatal(err)
	}
	// 报表试点仅使用隔离内部账号，不扩大现有企业登录的开放范围。
	// 专用证书配置不能在未挂载验证路由时静默失效。
	if (!*taskBFF || !*verifyPeer) && (os.Getenv(taskVerifyPinEnv) != "" || os.Getenv(taskVerifyCAEnv) != "") {
		log.Fatal("dedicated task verification peer requires enabled task BFF verification")
	}
	if *usageCredentials && (!*localPassword || !*verifyPeer) {
		log.Fatal("usage report credentials require local password login and platform mTLS")
	}
	if *localPassword && (!*verifyPeer || *enableExchange || *enableWeCom || *localOIDC || *syncDirectory ||
		*workerPilot || flag.NArg() != 0) {
		log.Fatal("local password login requires platform mTLS verification and an exclusive login provider")
	}
	// Password login owns its session lifecycle; external providers use exchange.
	if *taskOrigins && (!*verifyPeer || !*taskBFF || *workerPilot ||
		(!*localPassword && (*enableWeCom == *localOIDC || !*enableExchange))) {
		log.Fatal("task origins require one login provider, session exchange, mTLS and task BFF credentials")
	}
	if *localOIDC && (*enableWeCom || *syncDirectory || *workerPilot || !*enableExchange) {
		log.Fatal("local OIDC requires session exchange and cannot coexist with " +
			"enterprise login, directory sync or worker pilot")
	}
	if *workerPilot {
		if *enableWeCom || *enableExchange || *verifyPeer || *syncDirectory || *taskBFF || flag.NArg() != 0 {
			log.Fatal("worker coordination pilot cannot share a listener with other identity modes")
		}
		if err := runWorkerCoordinationPilot(*addr); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *syncDirectory && !*verifyPeer {
		log.Fatal("directory sync requires TLS identity pilot")
	}
	if *verifyPeer && !*enableExchange && !*localPassword {
		log.Fatal("platform verification requires session exchange")
	}
	if *enableExchange && !*enableWeCom && !*localOIDC {
		log.Fatal("session exchange requires an explicit login provider")
	}
	host, _, err := net.SplitHostPort(*addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		log.Fatal("identity-api development server requires an explicit loopback address")
	}
	serveLoginMode(loginMode{
		addr: *addr, enterprise: *enableWeCom, oidc: *localOIDC, password: *localPassword,
		exchange: *enableExchange, verify: *verifyPeer, directory: *syncDirectory,
		bff: *taskBFF, origins: *taskOrigins, catalog: *catalogCredentials, draft: *workflowCredentials,
		debug: *debugCredentials, usage: *usageCredentials,
	})
}

// loginMode 只描述原登录宿主的已校验开关；私有身份核验不进入此宿主。
type loginMode struct {
	addr                         string
	enterprise, oidc, password   bool
	exchange, verify, directory  bool
	bff, origins, catalog, draft bool
	debug, usage                 bool
}

// serveLoginMode 保留登录连接和清理循环的生命周期：先停止清理，再关闭连接池。
func serveLoginMode(m loginMode) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	opts := identity.Options{}
	if m.enterprise || m.oidc || m.password {
		var db *sql.DB
		var cleanup func(context.Context) error
		var err error
		if m.password {
			opts, db, cleanup, err = configureLocalPassword(ctx, m.addr, m.bff, m.origins,
				m.catalog, m.draft, m.debug, m.usage)
		} else if m.oidc {
			opts, db, cleanup, err = configureLocalOIDC(ctx, m.bff, m.origins)
		} else {
			opts, db, cleanup, err = configureWeCom(m.exchange, m.bff, m.origins)
		}
		if err != nil {
			log.Fatal(err)
		}
		defer db.Close()
		done := make(chan struct{})
		go func() { defer close(done); runIdentityCleanup(ctx, cleanup) }()
		defer func() { stop(); <-done }()
	}
	log.Printf("identity-api loopback: %s; enterprise=%t; local OIDC=%t; exchange=%t",
		m.addr, m.enterprise, m.oidc, m.exchange)
	serveIdentity(ctx, m.addr, opts, m.oidc, m.verify, m.directory, m.bff)
}

// validateCredentialPilots 保持本地试点的登录来源及 TLS 边界，不自动开放新凭据。
func validateCredentialPilots(password, tlsPeer, taskBFF, catalog, draft, debug bool) error {
	if taskBFF && !tlsPeer {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("task BFF credentials require TLS identity pilot"))
	}
	if (catalog || draft || debug) && (!password || !tlsPeer) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("design-time credentials require the local password and TLS verification pilot"))
	}
	if debug && !taskBFF {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("workflow debug credentials require the task BFF credential pilot"))
	}
	return nil
}

func serveIdentity(ctx context.Context, addr string, opts identity.Options, localOIDC, verifyPeer, syncDirectory,
	taskBFF bool,
) {
	server := &http.Server{Addr: addr, Handler: identity.NewHandler(opts), ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10}
	var err error
	if verifyPeer {
		db := configureIdentityPeer(&opts, server, syncDirectory, taskBFF)
		if db != nil {
			defer db.Close()
		}
	} else if localOIDC {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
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
	if verifyPeer || localOIDC {
		err = server.ListenAndServeTLS(os.Getenv("IDENTITY_TLS_CERT_FILE"), os.Getenv("IDENTITY_TLS_KEY_FILE"))
	} else {
		err = server.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
}

func configureIdentityPeer(opts *identity.Options, server *http.Server, syncDirectory, taskBFF bool) *sql.DB {
	var directoryDB *sql.DB
	{
		peer, err := identity.ServicePeer(os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256"))
		if err != nil {
			log.Fatal("invalid control-plane client certificate pin")
		}
		pem, err := os.ReadFile(os.Getenv("IDENTITY_CONTROL_CLIENT_CA_FILE"))
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			log.Fatal("invalid control-plane client CA")
		}
		// 保留报表专用判权器，普通平台验证不能覆盖报表操作的证书限制。
		reportPeer := opts.Internal
		opts.Internal = peer
		if syncDirectory {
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
			directoryDB = directory.DB
			opts.Internal = func(r *http.Request, op string) bool { return peer(r, op) || directoryPeer(r, op) }
			opts.Operations[identity.BindingSyncOperation] = identity.BindingSyncHandler(directory, directory.Connection)
		}
		if taskBFF {
			controlPin := os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256")
			governancePin := os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256")
			issue, issueErr := identity.PinnedServicePeer(controlPin, identity.TaskBFFIssue)
			verify, verifyErr := identity.PinnedServicePeer(governancePin, identity.TaskBFFVerify)
			sharesDirectoryPin := syncDirectory &&
				strings.EqualFold(governancePin, os.Getenv("IDENTITY_DIRECTORY_CLIENT_CERT_SHA256"))
			if issueErr != nil || verifyErr != nil || strings.EqualFold(governancePin, controlPin) || sharesDirectoryPin {
				log.Fatal("task BFF verification requires a distinct Governance client certificate")
			}
			pem, err := os.ReadFile(os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CA_FILE"))
			if err != nil || !pool.AppendCertsFromPEM(pem) {
				log.Fatal("invalid Governance client CA")
			}
			previous := opts.Internal
			origin, err := identity.PinnedServicePeer(governancePin, identity.TaskLoginOriginOperation)
			if err != nil {
				log.Fatal("invalid task login origin peer")
			}
			originEnabled := opts.Operations[identity.TaskLoginOriginOperation] != nil
			opts.Internal = func(r *http.Request, op string) bool {
				if op == identity.TaskLoginOriginOperation {
					return originEnabled && origin(r, op)
				}
				return previous(r, op) || issue(r, op) || verify(r, op)
			}
		}
		if opts.Operations[identity.ResourceCatalogIssue] != nil || opts.Operations[identity.ResourceCatalogVerify] != nil {
			if err := configureCatalogPeers(opts, pool, taskBFF, syncDirectory); err != nil {
				log.Fatal(err)
			}
		}
		if opts.Operations[identity.WorkflowDraftIssue] != nil || opts.Operations[identity.WorkflowDraftVerify] != nil {
			if err := configureWorkflowDraftPeers(opts, pool); err != nil {
				log.Fatal(err)
			}
		}
		if err := configureWorkflowDebugPeers(opts, pool, taskBFF); err != nil {
			log.Fatal(err)
		}
		if err := configureUsageReportPeers(opts, pool, reportPeer); err != nil {
			log.Fatal(err)
		}
		if err := configureTaskVerificationPeer(opts, pool, os.Getenv); err != nil {
			log.Fatal(err)
		}
		server.Handler = identity.NewHandler(*opts)
		server.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool,
		}
	}
	return directoryDB
}

// 报表专用验证证书只能访问报表验证操作；已有服务证书不能借普通判权路径访问报表。
// 未启用时不读取报表配置，也不扩大 TLS 信任池。
func configureUsageReportPeers(opts *identity.Options, pool *x509.CertPool,
	reportPeer func(*http.Request, string) bool) error {
	issue := opts.Operations[identity.UsageReportIssue] != nil
	verify := opts.Operations[identity.UsageReportVerify] != nil
	if !issue && !verify {
		return nil
	}
	if !issue || !verify || reportPeer == nil || opts.Internal == nil || pool == nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("usage reports require both handlers and platform mTLS"))
	}
	pin := os.Getenv("IDENTITY_USAGE_REPORT_CLIENT_CERT_SHA256")
	for _, name := range []string{"IDENTITY_CONTROL_CLIENT_CERT_SHA256", "IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256",
		"IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", "IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256",
		"IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256"} {
		if strings.EqualFold(pin, os.Getenv(name)) {
			return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("usage reports require a distinct Governance verifier certificate"))
		}
	}
	pem, err := os.ReadFile(os.Getenv("IDENTITY_USAGE_REPORT_CLIENT_CA_FILE"))
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid usage report verifier CA"))
	}
	previous := opts.Internal
	opts.Internal = func(r *http.Request, op string) bool {
		switch op {
		case identity.UsageReportIssue, identity.UsageReportVerify:
			return reportPeer(r, op)
		default:
			return previous(r, op)
		}
	}
	return nil
}

func configureWorkflowDraftPeers(opts *identity.Options, pool *x509.CertPool) error {
	if opts.Internal == nil || opts.Operations[identity.WorkflowDraftIssue] == nil || opts.Operations[identity.WorkflowDraftVerify] == nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("workflow draft credentials require both handlers and platform peer configuration"))
	}
	controlPin := os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256")
	definitionPin := os.Getenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256")
	issue, issueErr := identity.PinnedServicePeer(controlPin, identity.WorkflowDraftIssue)
	verify, verifyErr := identity.PinnedServicePeer(definitionPin, identity.WorkflowDraftVerify)
	if issueErr != nil || verifyErr != nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid workflow draft client certificate pin"))
	}
	for _, pin := range []string{controlPin, os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256"),
		os.Getenv("IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256"), os.Getenv("IDENTITY_DIRECTORY_CLIENT_CERT_SHA256")} {
		if strings.EqualFold(definitionPin, pin) {
			return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("workflow verification requires a distinct Definition client certificate"))
		}
	}
	pem, err := os.ReadFile(os.Getenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CA_FILE"))
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid Workflow Definition client CA"))
	}
	previous := opts.Internal
	opts.Internal = func(r *http.Request, op string) bool {
		switch op {
		case identity.WorkflowDraftIssue:
			return issue(r, op)
		case identity.WorkflowDraftVerify:
			return verify(r, op)
		default:
			return previous(r, op)
		}
	}
	return nil
}

func configureCatalogPeers(opts *identity.Options, pool *x509.CertPool, taskBFF, syncDirectory bool) error {
	if opts.Internal == nil || opts.Operations[identity.ResourceCatalogIssue] == nil || opts.Operations[identity.ResourceCatalogVerify] == nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("catalog credentials require both handlers and platform peer configuration"))
	}
	controlPin := os.Getenv("IDENTITY_CONTROL_CLIENT_CERT_SHA256")
	catalogPin := os.Getenv("IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256")
	issue, issueErr := identity.PinnedServicePeer(controlPin, identity.ResourceCatalogIssue)
	verify, verifyErr := identity.PinnedServicePeer(catalogPin, identity.ResourceCatalogVerify)
	if issueErr != nil || verifyErr != nil || strings.EqualFold(catalogPin, controlPin) ||
		(taskBFF && strings.EqualFold(catalogPin, os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256"))) ||
		(syncDirectory && strings.EqualFold(catalogPin, os.Getenv("IDENTITY_DIRECTORY_CLIENT_CERT_SHA256"))) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("catalog verification requires a distinct Governance client certificate"))
	}
	pem, err := os.ReadFile(os.Getenv("IDENTITY_CATALOG_GOVERNANCE_CLIENT_CA_FILE"))
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid catalog Governance client CA"))
	}
	previous := opts.Internal
	opts.Internal = func(r *http.Request, op string) bool {
		switch op {
		case identity.ResourceCatalogIssue:
			return issue(r, op)
		case identity.ResourceCatalogVerify:
			return verify(r, op)
		default:
			return previous(r, op)
		}
	}
	return nil
}

// runWorkerCoordinationPilot owns a dedicated loopback listener. It intentionally
// does not call NewHandler: enterprise login and the other private routes are absent.
func runWorkerCoordinationPilot(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("worker coordination pilot requires a literal loopback listener"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	server, closeDBs, err := configureWorkerCoordinationPilot(ctx, addr, os.Getenv)
	if err != nil {
		return err
	}
	defer closeDBs()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return specconst.Wrap(specconst.CodeDependencyUnavailable, errors.New("cannot bind worker coordination pilot listener"))
	}
	defer listener.Close()
	done := make(chan error, 1)
	// TLS configuration has already been checked before the socket becomes visible.
	go func() { done <- server.ServeTLS(listener, "", "") }()
	log.Printf("worker coordination verification pilot listening on %s; other routes disabled", listener.Addr())
	select {
	case err = <-done:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return specconst.Wrap(specconst.CodeDependencyUnavailable, errors.New("worker coordination pilot listener failed"))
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
) (*http.Server, func(), error) {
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
	coordinationDSN := env("IDENTITY_WORKER_PILOT_POSTGRES_DSN")
	db, err := openWorkerCoordinationReader(ctx, coordinationDSN)
	if err != nil {
		return nil, nil, err
	}
	var readDB *sql.DB
	closeDBs := func() {
		if readDB != nil {
			_ = readDB.Close()
		}
		_ = db.Close()
	}
	pin := env("IDENTITY_WORKER_PILOT_CLIENT_CERT_SHA256")
	coordination := pgstore.WorkerBearerAuthority{DB: db}
	h, err := identity.NewWorkerCoordinationVerification(pin, coordination)
	if err != nil {
		closeDBs()
		return nil, nil, errors.New("invalid worker coordination pilot Governance certificate pin")
	}
	if dsn := env("IDENTITY_WORKER_EXECUTION_READ_POSTGRES_DSN"); dsn != "" {
		if !sameWorkerPilotDatabase(coordinationDSN, dsn) {
			closeDBs()
			return nil, nil, errors.New("worker execution read pilot requires the same local Identity database")
		}
		readDB, err = openWorkerPilotReader(ctx, dsn, workerExecutionReadRoleCheck)
		if err != nil {
			closeDBs()
			return nil, nil, errors.New("worker execution read pilot requires local primary PostgreSQL and a dedicated read-only role")
		}
		h, err = identity.NewWorkerVerification(pin, coordination, pgstore.WorkerExecutionReadVerifier{DB: readDB})
		if err != nil {
			closeDBs()
			return nil, nil, errors.New("cannot configure worker execution read verification")
		}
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
	return server, closeDBs, nil
}

func openWorkerCoordinationReader(ctx context.Context, dsn string) (*sql.DB, error) {
	return openWorkerPilotReader(ctx, dsn, workerCoordinationRoleCheck)
}

func openWorkerPilotReader(ctx context.Context, dsn, roleCheck string) (*sql.DB, error) {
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
	if err := db.QueryRowContext(check, roleCheck, pg.User).Scan(&ready); err != nil || !ready {
		db.Close()
		return nil, errors.New("worker pilot requires primary PostgreSQL and a dedicated read-only role")
	}
	return db, nil
}

func sameWorkerPilotDatabase(coordinationDSN, executionDSN string) bool {
	a, ea := pgx.ParseConfig(coordinationDSN)
	b, eb := pgx.ParseConfig(executionDSN)
	if ea != nil || eb != nil || a.User == b.User || a.Host != b.Host || a.Port != b.Port || a.Database != b.Database {
		return false
	}
	for _, c := range []*pgx.ConnConfig{a, b} {
		for _, f := range c.Fallbacks {
			if f == nil || f.Host != c.Host || f.Port != c.Port {
				return false
			}
		}
	}
	return true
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

// The execution verifier has column-scoped holder reads and no access to the
// separate coordination bearer table. Check all inherited write/ownership grants.
const workerExecutionReadRoleCheck = `SELECT NOT pg_is_in_recovery() AND session_user=current_user AND current_user=$1
 AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user
   AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
 AND has_schema_privilege(current_user,'identity_auth','USAGE')
 AND NOT has_schema_privilege(current_user,'identity_auth','CREATE')
 AND has_table_privilege('identity_auth.worker_execution_read','SELECT')
 AND NOT has_any_column_privilege('identity_auth.worker_bearer','SELECT,INSERT,UPDATE,REFERENCES')
 AND NOT EXISTS (SELECT 1 FROM pg_class AS c
   WHERE c.oid IN ('identity_auth.worker_holder'::regclass,'identity_auth.worker_bearer'::regclass,
     'identity_auth.worker_execution_read'::regclass)
   AND (pg_has_role(c.relowner,'MEMBER') OR has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
     OR has_any_column_privilege(c.oid,'INSERT,UPDATE,REFERENCES')))
 AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY['certificate_thumbprint','tenant_id','environment_ref',
    'lane_key','worker_ref','not_before','expires_at','revoked_at']) AS col(name)
    WHERE NOT has_column_privilege('identity_auth.worker_holder',col.name,'SELECT'))`

var scopeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func configureWeCom(enableExchange, enableTaskBFF, taskOrigins bool) (identity.Options, *sql.DB, func(context.Context) error, error) {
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
	if taskOrigins {
		if err := checkTaskOriginDatabase(ctx, db, tenant); err != nil {
			db.Close()
			return opts, nil, nil, err
		}
	}
	store := &pgstore.Login{DB: db, Environment: env, Tenant: tenant, Connection: cfg.ConnectionID, Corp: cfg.CorpID, App: strconv.FormatUint(appID, 10), Origin: cfg.PublicOrigin, Provider: p, RequireAuthPolicy: taskOrigins}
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
		if err := attachTaskBFF(opts, exchange, taskOrigins); err != nil {
			db.Close()
			return identity.Options{}, nil, nil, err
		}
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

func checkTaskOriginDatabase(ctx context.Context, db *sql.DB, tenant string) error {
	var ready bool
	err := db.QueryRowContext(ctx, `SELECT current_user=session_user
 AND NOT pg_is_in_recovery()
 AND NOT current_setting('transaction_read_only')::boolean
 AND EXISTS (SELECT 1 FROM identity_auth.identity_auth_policy WHERE tenant_id=$1)
 AND to_regclass('identity_auth.runtime_delegation') IS NOT NULL
 AND to_regclass('identity_auth.runtime_revocation') IS NOT NULL
 AND has_table_privilege(current_user, 'identity_auth.identity_auth_policy_method', 'SELECT')
 AND NOT has_any_column_privilege(current_user, 'identity_auth.identity_auth_policy', 'INSERT, UPDATE')
 AND NOT has_table_privilege(current_user, 'identity_auth.identity_auth_policy', 'DELETE, TRUNCATE')
 AND NOT has_any_column_privilege(current_user, 'identity_auth.identity_auth_policy_method', 'INSERT, UPDATE')
 AND NOT has_table_privilege(current_user, 'identity_auth.identity_auth_policy_method', 'DELETE, TRUNCATE')
 AND has_table_privilege(current_user, 'identity_auth.runtime_task_login_origin', 'SELECT')
 AND has_table_privilege(current_user, 'identity_auth.runtime_task_login_origin', 'INSERT')
 AND NOT has_any_column_privilege(current_user, 'identity_auth.runtime_task_login_origin', 'UPDATE')
 AND NOT has_table_privilege(current_user, 'identity_auth.runtime_task_login_origin', 'DELETE, TRUNCATE')`, tenant).Scan(&ready)
	if err != nil || !ready {
		return specconst.Wrap(specconst.CodeRequiredDatabaseDown, errors.New("task login origins require a writable primary, initialized tenant policy, and least-privilege runtime grants"))
	}
	return nil
}

func attachTaskBFF(opts identity.Options, exchange identity.TaskSessionAuthority, taskOrigins bool) error {
	return attachTaskBFFWithDebug(opts, exchange, taskOrigins, false)
}

// attachTaskBFFWithDebug 使调试交换与 BFF 签发使用同一会话权威和密钥实例。
// 仍按显式开关开放 DEBUG，不改变其他登录提供方的现有装配。
func attachTaskBFFWithDebug(opts identity.Options, exchange identity.TaskSessionAuthority,
	taskOrigins, debug bool) error {
	key, err := readMountedKey("IDENTITY_TASK_BFF_KEY_FILE")
	if err != nil {
		return err
	}
	defer clear(key)
	task, err := identity.NewTaskBFF(exchange, key)
	if err != nil {
		return err
	}
	if taskOrigins {
		origin, err := task.LoginOriginHandler(os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256"))
		if err != nil {
			return err
		}
		opts.Operations[identity.TaskLoginOriginOperation] = origin
	}
	opts.Operations[identity.TaskBFFIssue] = task.Handler(true)
	opts.Operations[identity.TaskBFFVerify] = task.Handler(false)
	if debug {
		return attachWorkflowDebug(opts, task)
	}
	return nil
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
