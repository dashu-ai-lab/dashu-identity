# 逐操作契约目录（IDCA-01／D3）

本目录由 `scripts/build_contract_catalog.py` 从 [身份认证服务 API 协议 V1](<../../../dashu-document/03-接口协议/01-平台权威契约/身份认证服务 API 协议-正式版-V1.md>) §接口级审核状态、逐接口定义标题与 10 个 `openapi.*.yaml` 评审稿生成，未改写任何正式文档或评审稿。审核状态以正式协议为权威口径；目录只作静态标注，不注册路由、不生成生产客户端，不作联签、真实联验或放行证据。

- 目录行 118 条；四类状态：P0-BG 已通过设计审核 6 条、仅试点基线 15 条、待独立审核 73 条、候选默认关闭 24 条。
- 6 项 P0-BG 分支仅为设计审核通过的开发基线，均未通过上线验收；范围限隔离受管环境、单模型、`BACKGROUND`、`runtime_resources=[]`。
- 同路径 WORKER/TASK 与 WORKFLOW／通用草案分支分行登记，不共享审核结论；候选开关 ID 与 `docs/gate-pending.md`／`internal/identity/gates.go` 一致，状态恒为 `GATE_PENDING`。
- 复验：`python3 scripts/build_contract_catalog.py --check`。

| 方法 | 路径 | operationId | 契约分支 | 审核状态 | 候选开关 | 来源 |
|---|---|---|---|---|---|---|
| GET | /api/v1/identity/callbacks/{connection_id} | completeProviderLogin | §1.5；方法、载荷和正式首登按连接逐一验收 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| GET | /api/v1/identity/callbacks/{connection_id} | completeProviderLogin | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /api/v1/identity/callbacks/{connection_id} | completeProviderLogin | §1.5；方法、载荷和正式首登按连接逐一验收 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/callbacks/{connection_id} | completeProviderLogin | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /api/v1/identity/gateway-token-exchanges | exchangeNativeGatewayToken | §3.1；桌面原生兑换与 P0-LOCAL | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/gateway-token-exchanges | exchangeNativeGatewayToken | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| GET | /api/v1/identity/login-providers | listLoginProviders | §1.1；tenant_kind 目标增量待独立审核 | 仅试点基线 | TENANT_KIND | API 协议 V1 接口级审核状态 |
| GET | /api/v1/identity/login-providers | listLoginProviders | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| GET | /api/v1/identity/login-providers | listLoginProviders | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /api/v1/identity/login-transactions | createLoginTransaction | §1.3；桌面事务，不用于 Web | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/login-transactions | createLoginTransaction | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| POST | /api/v1/identity/login-transactions | createLoginTransaction | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| GET | /api/v1/identity/login-transactions/{login_transaction_id}/authorization | redirectToProvider | §1.4；目标错误页不按试点放行 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| GET | /api/v1/identity/login-transactions/{login_transaction_id}/authorization | redirectToProvider | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| GET | /api/v1/identity/login-transactions/{login_transaction_id}/authorization | redirectToProvider | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /api/v1/identity/password-sessions | passwordLogin | §1.2；仅默认个人租户，不扩至企业 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/password-sessions | passwordLogin | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| POST | /api/v1/identity/password-sessions | passwordLogin | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /api/v1/identity/provider-events/{connection_id} | receiveProviderIdentityEvent | §4.2；握手方法、事件接收和回执按连接定版 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/provider-events/{connection_id} | receiveProviderIdentityEvent | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /api/v1/identity/session-exchanges | exchangePlatformSession | §1.6；七字段不变，正式原生证明线规待定 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/session-exchanges | exchangePlatformSession | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| POST | /api/v1/identity/session-exchanges | exchangePlatformSession | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| DELETE | /api/v1/identity/sessions/{session_id} | revokePlatformSession | §1.9；正式原生证明与退出恢复窗口独立定版 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| DELETE | /api/v1/identity/sessions/{session_id} | revokePlatformSession | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| DELETE | /api/v1/identity/sessions/{session_id} | revokePlatformSession | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| GET | /api/v1/identity/sessions/{session_id} | getPlatformSession | §1.7；只读自身会话 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| GET | /api/v1/identity/sessions/{session_id} | getPlatformSession | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| GET | /api/v1/identity/sessions/{session_id} | getPlatformSession | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /api/v1/identity/sessions/{session_id}/renewals | renewPlatformSession | §1.8；受管续期及设备权威独立验收 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/sessions/{session_id}/renewals | renewPlatformSession | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.desktop-session-pilot.yaml |
| POST | /api/v1/identity/sessions/{session_id}/renewals | renewPlatformSession | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| GET | /api/v1/identity/web/* | —（逐接口定义与评审稿均未登记） | Web §1A 十项候选路由族，不注册、不生成生产客户端 | 候选默认关闭 | WEB_ADMIN_1A | IDCA-01 候选路径上架场景 |
| POST | /api/v1/identity/web/browser-initializations | initializeWebBrowser | 补充协议 §2.1；只初始化浏览器关联 | 候选默认关闭 | WEB_ADMIN_1A | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/web/browser-initializations | initializeWebBrowser | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A | openapi.web-admin-target.yaml |
| GET | /api/v1/identity/web/callbacks/{connection_id} | completeWebLogin | §1A；Web 回调和跨族切换 | 候选默认关闭 | WEB_ADMIN_1A | API 协议 V1 接口级审核状态 |
| GET | /api/v1/identity/web/callbacks/{connection_id} | completeWebLogin | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A | openapi.web-admin-target.yaml |
| GET | /api/v1/identity/web/login-providers | listWebLoginProviders | §1A；企业 Web 连接发现 | 候选默认关闭 | WEB_ADMIN_1A | API 协议 V1 接口级审核状态 |
| GET | /api/v1/identity/web/login-providers | listWebLoginProviders | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A | openapi.web-admin-target.yaml |
| POST | /api/v1/identity/web/login-transactions | createWebLoginTransaction | §1A；Web 事务及 Cookie 边界 | 候选默认关闭 | WEB_ADMIN_1A | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/web/login-transactions | createWebLoginTransaction | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A | openapi.web-admin-target.yaml |
| DELETE | /api/v1/identity/web/session | deleteWebSession | §1A；跨会话族退出与清理 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | API 协议 V1 接口级审核状态 |
| DELETE | /api/v1/identity/web/session | deleteWebSession | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | openapi.web-admin-target.yaml |
| GET | /api/v1/identity/web/session | getWebSession | §1A；当前浏览器会话查询 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | API 协议 V1 接口级审核状态 |
| GET | /api/v1/identity/web/session | getWebSession | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | openapi.web-admin-target.yaml |
| POST | /api/v1/identity/web/session/renewals | renewWebSession | §1A；跨会话族迟到响应 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | API 协议 V1 接口级审核状态 |
| POST | /api/v1/identity/web/session/renewals | renewWebSession | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | openapi.web-admin-target.yaml |
| POST | /internal/v1/identity/accounts | createInternalAccount | §2.3；开户或邀请线规 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/accounts | createInternalAccount | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| PATCH | /internal/v1/identity/accounts/{account_id} | updateInternalAccount | §2.4；改名及受权当前资料读回 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| PATCH | /internal/v1/identity/accounts/{account_id} | updateInternalAccount | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/accounts/{account_id}/disable | disableInternalAccount | §2.7；密码账号停用与作用域 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/accounts/{account_id}/disable | disableInternalAccount | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/accounts/{account_id}/password-resets | resetInternalAccountPassword | §2.5；密码重置线规 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/accounts/{account_id}/password-resets | resetInternalAccountPassword | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/accounts/{account_id}/unlock | unlockInternalAccount | §2.6；解锁线规 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/accounts/{account_id}/unlock | unlockInternalAccount | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| GET | /internal/v1/identity/auth-policies/{tenant_id} | getAuthPolicy | §2.1；正式多连接策略读回 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| GET | /internal/v1/identity/auth-policies/{tenant_id} | getAuthPolicy | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.admission-revocation-target.yaml |
| GET | /internal/v1/identity/auth-policies/{tenant_id} | getAuthPolicy | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| PUT | /internal/v1/identity/auth-policies/{tenant_id} | putAuthPolicy | §2.2；正式策略写入与紧急阻断另定 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| PUT | /internal/v1/identity/auth-policies/{tenant_id} | putAuthPolicy | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.admission-revocation-target.yaml |
| PUT | /internal/v1/identity/auth-policies/{tenant_id} | putAuthPolicy | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/bindings | —（逐接口定义与评审稿均未登记） | §2.8；管理绑定与独立恢复命令 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| DELETE | /internal/v1/identity/bindings/{binding_id} | —（逐接口定义与评审稿均未登记） | §2.8；管理解绑与在线撤权 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| PUT | /internal/v1/identity/connections/{connection_id}/employee-bindings/{provider_subject_id} | syncEmployeeBinding | §2.9；目录稳定键、首次建档及正式增量待独立审核 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| PUT | /internal/v1/identity/connections/{connection_id}/employee-bindings/{provider_subject_id} | syncEmployeeBinding | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.admission-revocation-target.yaml |
| PUT | /internal/v1/identity/connections/{connection_id}/employee-bindings/{provider_subject_id} | syncEmployeeBinding | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| GET | /internal/v1/identity/directory/employees | —（逐接口定义与评审稿均未登记） | 补充协议 §3.1；受权员工查询 | 待独立审核 | DIRECTORY_CANDIDATES | API 协议 V1 接口级审核状态 |
| GET | /internal/v1/identity/directory/employees/{employee_id} | —（逐接口定义与评审稿均未登记） | 补充协议 §3.1；受权员工详情 | 待独立审核 | DIRECTORY_CANDIDATES | API 协议 V1 接口级审核状态 |
| GET | /internal/v1/identity/directory/organizations | —（逐接口定义与评审稿均未登记） | 补充协议 §3.1；受权组织与关系查询 | 待独立审核 | DIRECTORY_CANDIDATES | API 协议 V1 接口级审核状态 |
| GET | /internal/v1/identity/directory/organizations/{org_id} | —（逐接口定义与评审稿均未登记） | 补充协议 §3.1；受权组织详情 | 待独立审核 | DIRECTORY_CANDIDATES | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/gateway-token-exchanges | exchangeWorkerGatewayToken/exchangeWorkloadGatewayToken | 仅 WORKER/TASK 单模型凭据兑换与续签，沿用选定线规（§3.4.1） | P0-BG 已通过设计审核 | — | API 协议 V1 接口级审核状态（P0-BG） |
| POST | /internal/v1/identity/gateway-token-exchanges | exchangeWorkerGatewayToken/exchangeWorkloadGatewayToken | §3.3、§3.4.2；通用草案及 WORKFLOW 分支 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/gateway-token-exchanges | exchangeWorkerGatewayToken/exchangeWorkloadGatewayToken | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.worker-credentials-pilot.yaml |
| POST | /internal/v1/identity/gateway-token-exchanges | exchangeWorkerGatewayToken/exchangeWorkloadGatewayToken | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/gateway-token-verifications | verifyWorkerGatewayToken/verifyGatewayToken | 仅 WORKER/TASK 单模型核验，以既定报文参与双次核验；正式 Bearer 响应头仍按全局规范对齐（§3.4.1、§5.1） | P0-BG 已通过设计审核 | — | API 协议 V1 接口级审核状态（P0-BG） |
| POST | /internal/v1/identity/gateway-token-verifications | verifyWorkerGatewayToken/verifyGatewayToken | §3.4、§3.4.2；通用草案及 WORKFLOW 分支 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/gateway-token-verifications | verifyWorkerGatewayToken/verifyGatewayToken | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.worker-gateway-verification-pilot.yaml |
| POST | /internal/v1/identity/gateway-token-verifications | verifyWorkerGatewayToken/verifyGatewayToken | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/platform-session-verifications | verifyPlatformSession | §5；保留独立平台会话试点线规，不计入六项 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/platform-session-verifications | verifyPlatformSession | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.platform-verification-pilot.yaml |
| POST | /internal/v1/identity/revocations | submitIdentityRevocation | §4.1；撤权授权矩阵与适用入口在线拒绝证据 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/revocations | submitIdentityRevocation | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.admission-revocation-target.yaml |
| POST | /internal/v1/identity/revocations | submitIdentityRevocation | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/runtime-delegations | issueWorkerDelegation/issueRuntimeDelegation | 仅 WORKER/TASK 单模型委托签发，沿用选定线规（§3.4.1） | P0-BG 已通过设计审核 | — | API 协议 V1 接口级审核状态（P0-BG） |
| POST | /internal/v1/identity/runtime-delegations | issueWorkerDelegation/issueRuntimeDelegation | §3.2、§3.4.2；桌面、通用草案及 WORKFLOW 分支，不继承 WORKER 结论 | 待独立审核 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/runtime-delegations | issueWorkerDelegation/issueRuntimeDelegation | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.worker-credentials-pilot.yaml |
| POST | /internal/v1/identity/runtime-delegations | issueWorkerDelegation/issueRuntimeDelegation | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/task-bff-credential-verifications | verifyTaskBFFCredentials/TaskBFFVerify | TaskBFF 目标只读验真，要求 action；不批准旧报文作为目标兼容格式（§3.4.4） | P0-BG 已通过设计审核 | — | API 协议 V1 接口级审核状态（P0-BG） |
| POST | /internal/v1/identity/task-bff-credential-verifications | verifyTaskBFFCredentials/TaskBFFVerify | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.background-task-identity-target.yaml |
| POST | /internal/v1/identity/task-bff-credential-verifications | verifyTaskBFFCredentials/TaskBFFVerify | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/task-bff-credentials | issueTaskBFFCredentials | TaskBFF 目标签发，仅 BACKGROUND_TASK_SUBMIT（§3.4.3a） | P0-BG 已通过设计审核 | — | API 协议 V1 接口级审核状态（P0-BG） |
| POST | /internal/v1/identity/task-bff-credentials | issueTaskBFFCredentials | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.background-task-identity-target.yaml |
| POST | /internal/v1/identity/task-bff-credentials | issueTaskBFFCredentials | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/task-login-origins | recordTaskLoginOrigin | 目标来源登记，要求 action，回执含 task_id、origin_ref；不批准旧单字段回执用于目标领取（§3.5） | P0-BG 已通过设计审核 | — | API 协议 V1 接口级审核状态（P0-BG） |
| POST | /internal/v1/identity/task-login-origins | recordTaskLoginOrigin | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.background-task-identity-target.yaml |
| POST | /internal/v1/identity/task-login-origins | recordTaskLoginOrigin | 逐接口定义，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | API 协议 V1 逐接口定义 |
| POST | /internal/v1/identity/web/admin-delegation-verifications | verifyWebAdminDelegation | 补充协议 §2.4；管理业务委托只读验真，返回签发时绑定的 caller_service_id，由下游在授权及业务读写前核对本次可信 BFF 入站身份 | 候选默认关闭 | WEB_ADMIN_1A | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/web/admin-delegation-verifications | verifyWebAdminDelegation | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A | openapi.web-admin-target.yaml |
| POST | /internal/v1/identity/web/admin-delegations | issueWebAdminDelegation | 补充协议 §2.4；管理业务委托签发 | 候选默认关闭 | WEB_ADMIN_1A | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/web/admin-delegations | issueWebAdminDelegation | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A | openapi.web-admin-target.yaml |
| POST | /internal/v1/identity/web/session-verifications | verifyWebSession | §1A；BFF 内部 Web 会话验真 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/web/session-verifications | verifyWebSession | 评审稿目标／候选线规 | 候选默认关闭 | WEB_ADMIN_1A/WEB_CONTEXT_409003 | openapi.web-admin-target.yaml |
| POST | /internal/v1/identity/worker-claim-admissions | —（逐接口定义与评审稿均未登记） | Worker 领取准入候选受众，不注册、不生成生产客户端 | 候选默认关闭 | P0_BG_TARGET_V1/WORKER_CLAIM_ADMISSIONS | IDCA-01 候选路径上架场景 |
| POST | /internal/v1/identity/worker-runtime-verifications | —（逐接口定义与评审稿均未登记） | §3.4.1；独立 Worker 身份及执行读回验真，不计入六项 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/workflow-debug-credential-verifications | —（逐接口定义与评审稿均未登记） | §3.4.3；DEBUG 正式凭据边界待独立审核 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/workflow-debug-credentials | —（逐接口定义与评审稿均未登记） | §3.4.3；不将固定后台提交用途的目标凭据用作 DEBUG | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/workflow-draft-credential-verifications | verifyWorkflowDraftCredentials | §5 平台验真试点分册；设计态目标另审 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/workflow-draft-credential-verifications | verifyWorkflowDraftCredentials | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.platform-verification-pilot.yaml |
| POST | /internal/v1/identity/workflow-draft-credentials | issueWorkflowDraftCredentials | §5 平台验真试点分册；设计态目标另审 | 仅试点基线 | — | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/workflow-draft-credentials | issueWorkflowDraftCredentials | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.platform-verification-pilot.yaml |
| POST | /internal/v1/identity/workflow-input-verifications | verifyWorkflowInputIdentity | §3.4.2a；目标受众切换与跨进程联验 | 待独立审核 | W1_AUDIENCE_MIGRATION | API 协议 V1 接口级审核状态 |
| POST | /internal/v1/identity/workflow-input-verifications | verifyWorkflowInputIdentity | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | W1_AUDIENCE_MIGRATION | openapi.workflow-input-identity-target.yaml |
| POST | /worker-claim-admission-verifications | verifyWorkerClaimAdmission | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.worker-background-target-v1-review.yaml |
| POST | /worker-claim-admissions | issueWorkerClaimAdmission | 评审稿目标／候选线规 | 候选默认关闭 | P0_BG_TARGET_V1/WORKER_CLAIM_ADMISSIONS | openapi.worker-background-target-v1-review.yaml |
| POST | /worker-execution-read-credentials | issueWorkerExecutionReadCredential | 评审稿目标／候选线规 | 候选默认关闭 | P0_BG_TARGET_V1/WORKER_CLAIM_ADMISSIONS | openapi.worker-background-target-v1-review.yaml |
| POST | /worker-runtime-verifications | verifyWorkerDirectExecutionReadTarget | 评审稿线规，状态以协议 V1 接口级审核状态为准 | 待独立审核 | — | openapi.worker-background-target-v1-review.yaml |
