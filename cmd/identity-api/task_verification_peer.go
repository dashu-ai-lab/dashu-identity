package main

import (
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

const taskVerifyPinEnv = "IDENTITY_TASK_VERIFY_CLIENT_CERT_SHA256"
const taskVerifyCAEnv = "IDENTITY_TASK_VERIFY_CLIENT_CA_FILE"

// configureTaskVerificationPeer 在迁移窗口显式信任 dashu-task 的独立身份。
// 该证书只能验证 taskBff；不能签发凭据、登记登录来源或调用其它内部操作。
// 未配置时不改变旧证书及其路由，不扩大客户端 CA 信任池。
func configureTaskVerificationPeer(opts *identity.Options, pool *x509.CertPool, env func(string) string) error {
	pin := env(taskVerifyPinEnv)
	ca := env(taskVerifyCAEnv)
	if pin == "" && ca == "" {
		return nil
	}
	if opts.Operations[identity.TaskBFFVerify] == nil || opts.Internal == nil || pool == nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("dedicated task verification peer requires enabled task BFF verification"))
	}
	peer, err := identity.PinnedServicePeer(pin, identity.TaskBFFVerify)
	if err != nil || taskVerifierPinSharesRole(pin, env) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("task verification requires a distinct dashu-task client certificate pin"))
	}
	pem, err := readTaskVerifierCA(ca)
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid dashu-task verification client CA"))
	}
	previous := opts.Internal
	opts.Internal = func(r *http.Request, op string) bool {
		// 先识别专用证书，再决定操作；不让它命中历史或以后新增的组合判权器。
		if peer(r, identity.TaskBFFVerify) {
			return op == identity.TaskBFFVerify
		}
		return previous(r, op)
	}
	return nil
}

func taskVerifierPinSharesRole(pin string, env func(string) string) bool {
	for _, key := range []string{"IDENTITY_CONTROL_CLIENT_CERT_SHA256", "IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256",
		"IDENTITY_DIRECTORY_CLIENT_CERT_SHA256", "IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256",
		"IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256", "IDENTITY_WORKFLOW_INPUT_GOVERNANCE_CERT_SHA256",
		"IDENTITY_USAGE_REPORT_CLIENT_CERT_SHA256", "IDENTITY_WORKER_CLIENT_CERT_SHA256",
		"IDENTITY_WORKER_PILOT_CLIENT_CERT_SHA256"} {
		if strings.EqualFold(pin, env(key)) {
			return true
		}
	}
	return false
}

// CA 文件可以通过秘密挂载符号链接提供，但目标必须是普通文件；不能阻塞在 FIFO 上。
func readTaskVerifierCA(path string) ([]byte, error) {
	bad := errors.New("task verification CA must be an absolute mounted regular file")
	if !filepath.IsAbs(path) {
		return nil, bad
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, bad
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 || len(data) > limit {
		return nil, bad
	}
	return data, nil
}
