package main

import (
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// attachWorkflowDebug 只在显式试点开关启用时构建处理器。
// 复用密码会话的实际存储和原 BFF 签名域，不复制会话数据，也不增加数据库权限。
// 独立密钥从挂载文件读取，未配置或与原 BFF 相同则拒绝启动。
func attachWorkflowDebug(opts identity.Options, bff *identity.TaskBFF) error {
	if bff == nil || opts.Operations[identity.TaskBFFIssue] == nil || opts.Operations[identity.TaskBFFVerify] == nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("workflow debug requires both task BFF credential handlers"))
	}
	debugKey, err := readMountedKey("IDENTITY_WORKFLOW_DEBUG_KEY_FILE")
	if err != nil {
		return err
	}
	defer clear(debugKey)
	debug, err := identity.NewWorkflowDebugCredentials(bff, debugKey)
	if err != nil {
		return err
	}
	gov, def, err := workflowDebugPins()
	if err != nil {
		return err
	}
	issue, verify, err := debug.Handlers(gov, def)
	if err != nil {
		return err
	}
	// 仅显式挂载独立对象判权密钥时才额外启用下一跳凭据；原 DEBUG 试点保持兼容。
	if os.Getenv("IDENTITY_WORKFLOW_DEBUG_OBJECT_KEY_FILE") != "" {
		objectKey, err := readMountedKey("IDENTITY_WORKFLOW_DEBUG_OBJECT_KEY_FILE")
		if err != nil {
			return err
		}
		defer clear(objectKey)
		object, err := identity.NewWorkflowDebugObjectCredentials(debug, objectKey)
		if err != nil {
			return err
		}
		i, v, err := object.Handlers(def, gov)
		if err != nil {
			return err
		}
		opts.Operations[identity.WorkflowDebugObjectIssue], opts.Operations[identity.WorkflowDebugObjectVerify] = i, v
	}
	opts.Operations[identity.WorkflowDebugIssue], opts.Operations[identity.WorkflowDebugVerify] = issue, verify
	return nil
}

// workflowDebugPins 使用已有 Governance BFF 验真证书及 Definition 专用证书。
// 两者必须独立于其他主体；不能借控制面或目录的客户端证书冒充下游服务。
func workflowDebugPins() (string, string, error) {
	gov := os.Getenv("IDENTITY_GOVERNANCE_CLIENT_CERT_SHA256")
	def := os.Getenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CERT_SHA256")
	if gov == "" || def == "" || strings.EqualFold(gov, def) {
		return "", "", errors.New("workflow debug requires distinct Governance and Definition certificate pins")
	}
	for _, name := range []string{"IDENTITY_CONTROL_CLIENT_CERT_SHA256",
		"IDENTITY_CATALOG_GOVERNANCE_CLIENT_CERT_SHA256", "IDENTITY_DIRECTORY_CLIENT_CERT_SHA256"} {
		other := os.Getenv(name)
		if strings.EqualFold(gov, other) || strings.EqualFold(def, other) {
			return "", "", errors.New("workflow debug service certificate must not be shared with another service")
		}
	}
	return gov, def, nil
}

// configureWorkflowDebugPeers 在 HTTPS 监听启动前完成 CA 及专用操作的认证装配。
// 未启用时保留所有旧路由的认证规则；单边处理器或缺少任一必要条件时拒绝启动。
func configureWorkflowDebugPeers(opts *identity.Options, pool *x509.CertPool, taskBFF bool) error {
	issue := opts.Operations[identity.WorkflowDebugIssue] != nil
	verify := opts.Operations[identity.WorkflowDebugVerify] != nil
	objectIssue := opts.Operations[identity.WorkflowDebugObjectIssue] != nil
	objectVerify := opts.Operations[identity.WorkflowDebugObjectVerify] != nil
	if !issue && !verify && !objectIssue && !objectVerify {
		return nil
	}
	if !issue || !verify || objectIssue != objectVerify || !taskBFF || opts.Internal == nil || pool == nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("workflow debug requires complete credential and mTLS configuration"))
	}
	gov, def, err := workflowDebugPins()
	if err != nil {
		return err
	}
	issuePeer, issueErr := identity.PinnedServicePeer(gov, identity.WorkflowDebugIssue)
	verifyPeer, verifyErr := identity.PinnedServicePeer(def, identity.WorkflowDebugVerify)
	if issueErr != nil || verifyErr != nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid workflow debug certificate pin"))
	}
	// Governance CA 已由 BFF 验真装配；即使未启用草稿路由也需加载 Definition CA。
	pem, err := os.ReadFile(os.Getenv("IDENTITY_WORKFLOW_DEFINITION_CLIENT_CA_FILE"))
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid Workflow Definition client CA"))
	}
	objectIssuePeer, oiErr := identity.PinnedServicePeer(def, identity.WorkflowDebugObjectIssue)
	objectVerifyPeer, ovErr := identity.PinnedServicePeer(gov, identity.WorkflowDebugObjectVerify)
	if oiErr != nil || ovErr != nil {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid workflow debug object certificate pin"))
	}
	previous := opts.Internal
	opts.Internal = func(r *http.Request, operation string) bool {
		switch operation {
		case identity.WorkflowDebugIssue:
			return issuePeer(r, operation)
		case identity.WorkflowDebugVerify:
			return verifyPeer(r, operation)
		case identity.WorkflowDebugObjectIssue:
			return objectIssue && objectIssuePeer(r, operation)
		case identity.WorkflowDebugObjectVerify:
			return objectVerify && objectVerifyPeer(r, operation)
		default:
			return previous(r, operation)
		}
	}
	return nil
}
