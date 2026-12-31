package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/pgstore"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// runWorkflowInputMode 不复用登录、员工委托或 Worker 监听；任何其他显式模式均冲突。
// 先完成证书与主库预检，宿主不执行迁移，也不读取签发角色的凭据。
func runWorkflowInputMode(addr string) error {
	if err := validateWorkflowInputMode(flag.CommandLine, addr); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dsn := strings.TrimSpace(os.Getenv("IDENTITY_WORKFLOW_INPUT_READER_DSN"))
	if dsn == "" {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("INPUT_READ requires a dedicated reader DSN"))
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid INPUT_READ reader DSN"))
	}
	defer db.Close()
	db.SetMaxOpenConns(8)
	server, err := newWorkflowInputServer(addr, os.Getenv, pgstore.WorkflowInputIdentity{DB: db})
	if err != nil {
		return err
	}
	if err := checkWorkflowInputDatabase(ctx, db); err != nil {
		return err
	}
	return serveWorkflowInput(ctx, server)
}

// 私有监听限制到明确的回环或私网地址，不接受通配、主机名或公开地址。
// 后续如需跨网络段部署，仍须通过专用客户端 CA 与叶证书固定值核验。
func validateWorkflowInputMode(flags *flag.FlagSet, addr string) error {
	extra := flags.NArg() != 0
	flags.Visit(func(f *flag.Flag) {
		extra = extra || (f.Name != "listen" && f.Name != "workflow-input-identity")
	})
	host, port, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	if extra || err != nil || port == "" || ip == nil || (!ip.IsLoopback() && !ip.IsPrivate()) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("INPUT_READ requires an exclusive mode and explicit private listen address"))
	}
	return nil
}

// 仅暴露身份核验处理器。客户端 CA 和固定证书均专用于此跳，不合并公共监听的信任池。
func newWorkflowInputServer(addr string, env func(string) string, store identity.WorkflowInputIdentity) (
	*http.Server, error,
) {
	pin := env("IDENTITY_WORKFLOW_INPUT_GOVERNANCE_CERT_SHA256")
	for _, name := range []string{"IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256",
		"IDENTITY_CONTROL_CLIENT_CERT_SHA256", "IDENTITY_WORKER_CLIENT_CERT_SHA256",
		"IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", "IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256",
		"IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256"} {
		if other := env(name); other != "" && strings.EqualFold(pin, other) {
			return nil, errors.New("INPUT_READ requires a separate Governance certificate")
		}
	}
	h, err := identity.NewWorkflowInputVerification(pin, store)
	if err != nil {
		return nil, errors.New("invalid INPUT_READ Governance pin or identity store")
	}
	pem, err := os.ReadFile(env("IDENTITY_WORKFLOW_INPUT_GOVERNANCE_CA_FILE"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid INPUT_READ Governance CA")
	}
	cert, err := tls.LoadX509KeyPair(env("IDENTITY_WORKFLOW_INPUT_TLS_CERT_FILE"),
		env("IDENTITY_WORKFLOW_INPUT_TLS_KEY_FILE"))
	if err != nil || cert.Leaf == nil || time.Now().Before(cert.Leaf.NotBefore) ||
		!time.Now().Before(cert.Leaf.NotAfter) {
		return nil, errors.New("invalid INPUT_READ server TLS material")
	}
	return &http.Server{Addr: addr, Handler: h, MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second,
		WriteTimeout: 8 * time.Second, IdleTimeout: 20 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}}, nil
}

// 主库预检不扫描正文或摘要；检查迁移和读权限，并拒绝常见的写角色误装配。
// 请求仍实时判定主库及撤权；预检成功不能成为后续请求的通行证明。
func checkWorkflowInputDatabase(ctx context.Context, db *sql.DB) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	const query = `SELECT NOT pg_is_in_recovery() AND bool_and(
 has_table_privilege(name, 'SELECT') AND NOT has_table_privilege(name, 'INSERT,DELETE,TRUNCATE')
 AND NOT has_any_column_privilege(name, 'INSERT,UPDATE'))
 FROM unnest(ARRAY['identity_auth.workflow_input_holder', 'identity_auth.workflow_input_bearer']) AS t(name)`
	var ready bool
	if err := db.QueryRowContext(ctx, query).Scan(&ready); err != nil || !ready {
		return specconst.Wrap(specconst.CodeRequiredDatabaseDown, errors.New("INPUT_READ primary database, migration or read-only role unavailable"))
	}
	return nil
}

// 先绑定再等待关停，避免监听失败后遗留等待信号的协程。
func serveWorkflowInput(ctx context.Context, server *http.Server) error {
	var cfg net.ListenConfig
	listener, err := cfg.Listen(ctx, "tcp", server.Addr)
	if err != nil {
		return specconst.Wrap(specconst.CodeDependencyUnavailable, errors.New("INPUT_READ private listener unavailable"))
	}
	defer listener.Close()
	log.Print("INPUT_READ private TLS listener bound")
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
	}()
	err = server.ServeTLS(listener, "", "")
	cancel()
	<-done
	if !errors.Is(err, http.ErrServerClosed) {
		return specconst.Wrap(specconst.CodeDependencyUnavailable, errors.New("INPUT_READ private TLS server stopped unexpectedly"))
	}
	return nil
}
