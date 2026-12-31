# 开发线基线证据（2026-12-30）

变更 ID：`dashu-identity-dev`。本文件只记录开发线命令输出与阻塞项，不作联签、契约冻结、真实联验或生产放行证据；「移交 ≠ 解除 ≠ 启用」。

## 环境口径

- 本机：`go version go1.27.5 darwin/arm64`、`GOTOOLCHAIN=local`。
- `go.mod` 要求 `go 1.24.0`；总体方案 V3.5 冻结 Go `1.24.0` 基线。
- 本机工具链不等于冻结基线，以下结果不得冒充 `go1.24.0` 同条件复测。
- 命令工作目录：`dashu-identity`；`openspec validate` 在 OpenSpec 根执行。

## 三项基线命令

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `GOTOOLCHAIN=local go test ./... -count=1` | **失败（3 例被沙箱阻断）** | `ok identity-api/internal/directorycheckpoint 0.300s`、`ok identity-api/internal/identity 2.523s`、`ok identity-api/internal/pgstore 0.989s`、`ok identity-api/internal/provider/localoidc 1.295s`、`ok identity-api/internal/provider/wecom 0.709s`；`FAIL identity-api/cmd/identity-api`，`TestUsageReportPeerWiring`／`TestTaskLoginOriginPeerWiring`／`TestWorkflowDebugHandlerAssembly/完整装配` 报 `open .../*.pem: operation not permitted` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，退出码 0 |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

`go test -v -count=1` 采集到 62 条 `--- SKIP`，按口径**不计为通过**，与缺失夹具一并列入阻塞项。

## 阻塞项（单列，不视为通过）

- 3 例 `cmd/identity-api` 装配测试在 `os.WriteFile(..., 0600)` 创建 `*.pem` 时被沙箱以 `operation not permitted` 阻断；`/var/folders/...` 与把 `TMPDIR` 指向工作区内 `.tmp-baseline` 两种路径均复现，说明不是临时目录位置问题，而是测试进程创建证书夹具文件被限制。需在无沙箱环境重跑：
  ```
  cd dashu-identity && GOTOOLCHAIN=local go test ./... -count=1
  ```
- `GOTOOLCHAIN=go1.24.0` 同条件复测未取得：本机仅有 `go1.27.5`，以 `GOTOOLCHAIN=local` 结果记录，不手写替代校验结论。
- 62 条 `--- SKIP` 与关键集成路径依赖外部夹具：已删除 `schema/` 的 `../../schema/...` 与 `candidate/*.sql` 引用、不存在的 `./internal/task-coordinator`、外部 `IDENTITY_TEST_POSTGRES_DSN`／`IDENTITY_TEST_BINARY` 等环境变量；仓内无 CI 配置。
- `internal/pgstore/login_test.go` 在 2.4 反例注入时被误回滚到 `HEAD`，基线时约 109 行未提交测试改动丢失；已恢复本变更的导入前缀；用户裁决「按当前状态继续、不再恢复」，穷尽可恢复源后不补造该测试，详见 `docs/fixture-blockers.md`「事故与未恢复项」。此项仍按阻塞／历史证据冲突登记，不得写成测试覆盖未受影响或已恢复。
- 3.7 层间带码错误：基线登记的 38 处裸 `error` 上抛已按 `specconst.Wrap`／登记码收敛，原因文本保留在 `Unwrap()` 链；`docs/coded-error-baseline.md` 已按实际结果重生成（存量裸上抛 0 处）。这是开发线代码整改与静态断言证据，不等于联签、真实联验或生产放行；`IDCA-08` 的传输层取码映射仍按 D9 口径单独判定。
- 4.3 首次入驻 `internal/pgstore/first_enrollment.go` 的事务级咨询锁、主体/绑定唯一约束与提交未知失败关闭，只有领域假仓储并发用例、静态接线断言与带码错误门禁证据；缺外部 `IDENTITY_TEST_POSTGRES_DSN` 时真实联库建档、跨副本串行与提交结果未知注入未实测，按开发线模拟／隔离组件级登记，不写成联签或放行结论。
- 4.4 正式 `passwordLogin` 准入处理器只作窄端口装配点，未注册进生产组合根、未启用正式 `localaccount` 能力；四维限流、固定成本 Argon2id 同成本虚拟校验与失败锁定只有领域假端口用例和静态接线断言，候选上限（每分钟 60／8 次、5 次失败／15 分钟锁定、每进程并行 2 次派生）仍须按技术方案 §208/§210 压测与可信网关限流确认，缺外部 DSN 的真实联库及容量测试未实测，不写成联签或放行结论。
- 4.5 `internal/pgstore/account_lifecycle.go` 的账号行锁、条件写、审计、`binding` 来源撤权与账号会话撤销共事务，只有领域协调器/结果不变量用例与静态接线断言证据；所依赖的 `identity_auth.change_internal_account`／`submit_identity_revocation` 等仍属候选 SQL 函数与 pilot 表名，缺外部 DSN 时真实原子提交、旧凭据网关兑换拒绝及登录/续期/委托兑换/网关核验四类在线消费点未实测（7.2 继续登记），不写成联签或放行结论。
- 4.6 按设计 D14 只交付机制层不变量：`internal/identity/binding_sync_admission.go` 的专用 mTLS 判权、`source_revision` 水位决策、新鲜度失败关闭与回执不变量，以及 `internal/pgstore/binding_sync_admission.go` 的事务内条件写、`directory_member_ref` 复用／原子建档、单连接会话撤销。证据为 `internal/identity/binding_sync_admission_test.go` 的表驱动用例（旧版本 `409001`、同版本异参 `409002`、迟到不发 `412001`、终态不回退、超期／不可核验 `503002`、单连接解绑）、`TestConcurrentBindingReplayUnderRace` 的 compare-and-advance 并发重放（`go test -race` 覆盖）与 `binding_sync_admission_wiring_test.go` 的静态接线断言。新适配器不进组合根、不注册、不调用企业侧能力；缺外部 `IDENTITY_TEST_POSTGRES_DSN` 时真实事务条件写、跨副本串行、提交结果未知注入与目录新鲜度在线回读未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 5.1 按设计 D14 只交付登录事务机制层不变量：`internal/identity/login_transaction_state.go` 的 `CREATED → CALLBACK_PROCESSING → READY → EXCHANGED`（`FAILED`／`EXPIRED` 终态）只读状态映射、精确回环与 S256 挑战校验、回调原子占有与 state/nonce 绑定、换码结果未知失败关闭、回环短码三类字段/严格 CSP 页面/结束即关监听。证据为 `internal/identity/login_transaction_state_test.go` 四类表驱动反例（非法回环地址 `400003`、重复读取授权入口不消费、回调重放 `409001`、换码结果未知 `503002`）与 `login_transaction_state_wiring_test.go` 对既有 `ValidateLoopback`、302/`no-referrer`、`Claim` 条件写、`Complete` 就绪回执、`consumed_at` 一次性消费的静态接线断言；试点仓储小写状态与 `consumed_at` 只作只读映射，不改协议字段、路径或错误码，不启用企业登录来源。缺外部 `IDENTITY_TEST_POSTGRES_DSN` 与桌面客户端夹具时真实并发回调、提交结果未知注入、回环监听与页面渲染未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 5.2 按设计 D14 只交付兑换机制层不变量：`internal/identity/platform_session_exchange.go` 的 43–128 位 `code_verifier` 校验、兑换码摘要与 S256 事实核对、一次性消费与会话写入同事务、精确七字段 `PlatformSession`、禁止员工目录/账号状态/权限字段，以及兑换码复用与密码登录同构响应判定。证据为 `internal/identity/platform_session_exchange_test.go` 的表驱动反例（复用 `401001`／`409001` 不返回七字段且不新增会话、非法验证器、过期/摘要不符/PKCE 不符、附加目录或权限字段被拒）与 `platform_session_exchange_wiring_test.go` 对既有 `INSERT ... DO NOTHING`、`SET consumed_at ... WHERE consumed_at IS NULL`、`VerifyPKCE`、两处 `writeJSON(w, 200, 0, "success", session)` 与密码登录共用 `platformAccessTTL`／`platformRefreshTTL`／`platformSessionTTL` 分档的静态接线断言；不改协议字段、路径或错误码，不启用企业登录来源。缺外部 `IDENTITY_TEST_POSTGRES_DSN` 时真实同事务提交、并发兑换、同键短窗恢复与提交结果未知注入未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 5.3 按设计 D14 只交付会话状态机制层不变量：`internal/identity/platform_session_state.go` 的 `ACTIVE → REVOKED/EXPIRED` 终态跃迁与试点仓储 `revoked_at`／截止只读映射、精确三字段 `SessionStatus`（`session_id`／`status:active`／`session_expires_at`）、终态读取只回 `401001`／`401002`／`403001`、普通设备 ID 不能替代原生密钥指纹或 DPoP 证明、刷新凭证仅存受管钥匙串且不进普通日志／响应诊断字段。证据为 `internal/identity/platform_session_state_test.go` 的表驱动反例（终态复活、跨终态改写、附加令牌字段、旧令牌读终态会话、设备号顶替指纹、刷新凭证进日志或诊断、裸错误 `503002` 失败关闭）与 `platform_session_state_wiring_test.go` 对既有 `writeJSON(w, 200, 0, "success", out)` 三字段响应、`r.revoked.Valid || !r.bindingActive`、`r.validAt(r.now)`、`WHERE id=$1 AND revoked_at IS NULL RETURNING revoked_at`、`verifyBoundDPoP`／`r.device != proof.KeyThumbprint` 与两类会话族 `Status: "active"` 的静态接线断言；不改协议字段、路径或错误码，不为只读查询新增线规头，不启用企业登录来源。缺外部 `IDENTITY_TEST_POSTGRES_DSN` 时真实终态读回、并发撤销、提交结果未知注入与桌面钥匙串／内存驻留实测未验证，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 5.4 按设计 D14 只交付刷新机制层不变量：`internal/identity/platform_session_renewal.go` 的会话串行单次轮换、绝对截止不变、不要求有效访问令牌、同设备／同旧令牌／同键／同请求且当前代仍有效的短窗恢复只回原结果、已确认异常复用撤销整个凭证族、已确认失管 `403001` 与状态过期且依赖不可用 `503002` 失败关闭。证据为 `internal/identity/platform_session_renewal_test.go` 的表驱动反例（轮换两次／无条件写／延长截止／沿用旧令牌、恢复窗越界／代次已推进／四同条件缺失、受管与 DPoP 分离、凭证族撤销仍回显令牌、裸错误 `503002` 收敛）、`TestConcurrentRenewalRotationUnderRace` 的 8 并发互斥条件写用例（只轮换一次、其余回原结果、绝对截止不变，`go test -race` 覆盖）与 `platform_session_renewal_wiring_test.go` 对既有 `connection_id=$4 FOR UPDATE`、`INSERT INTO identity_refresh_consumption`、`SET refresh_generation=refresh_generation+1`、`s.box.Seal`／`s.box.Open`、`s.renewalAAD`、`SET revoked_at=$2,logout_key_digest=NULL`、`SessionExpiresAt: sessionEnd.UTC()` 与 `platformAccessTTL`／`platformRefreshTTL`／`platformSessionTTL`／`exchangeRecoveryTTL` 具名分档的静态接线断言；不改协议字段、路径或错误码，不启用企业登录来源。竞态用例以互斥条件写模拟代次推进，缺外部 `IDENTITY_TEST_POSTGRES_DSN` 时真实联库条件写、跨副本并发续期、受管设备权威回读与提交结果未知注入未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 5.5 按设计 D14 只交付退出机制层不变量：`internal/identity/platform_session_revocation.go` 的原操作持久撤销回执（精确 `session_id`／`revoked_at` 两字段）、只影响本会话及绑定委托而不撤销独立有效工作负载授权、短窗重放只回原 `revoked_at` 且不恢复权限或延长回执有效期、断链／`503` 保留原键短窗核对且不宣称已撤销、「本机已退出，服务端退出未确认」本机提示，以及 DPoP 不证明设备入管、状态超期或依赖不可用 `503002` 失败关闭。证据为 `internal/identity/platform_session_revocation_test.go` 的表驱动反例（撤销独立有效授权、非原操作／未持久回执、重放恢复权限／改写撤销时间、断链换键或宣称已撤销、本机断开宣称服务端已撤销、受管权威未确认／新鲜度超期、同键异参 `409002`、裸错误 `503002` 收敛）与 `platform_session_revocation_wiring_test.go` 对既有 `WHERE id=$1 AND revoked_at IS NULL RETURNING revoked_at`、`recovery_ciphertext=NULL`、`subtle.ConstantTimeCompare(hash, r.logoutKey)`、`r.revoked.Time.Add(exchangeRecoveryTTL)`、`now = r.revoked.Time`、两处 `identity.SessionRevocation{...}` 与 `ValidateManagedDevice` 的静态接线断言；不改协议字段、路径或错误码，不启用企业登录来源。缺外部 `IDENTITY_TEST_POSTGRES_DSN` 与桌面客户端夹具时真实并发退出、断链注入、受管权威回读与本机钥匙串清除后原键查证未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 5.6 按设计 D14 与 IDPS-07／IDCA-01 只登记候选隔离装配点：`internal/identity/web_session_candidate.go` 把 `openapi.web-admin-target.yaml` 的 §1A 十项（`initializeWebBrowser`／`listWebLoginProviders`／`createWebLoginTransaction`／`completeWebLogin`／`getWebSession`／`renewWebSession`／`deleteWebSession`／`verifyWebSession`／`issueWebAdminDelegation`／`verifyWebAdminDelegation`）逐项登记为 `GATE_PENDING`、默认关闭、不含处理器或路由的只读装配点；`RegisterWebCandidateRoute` 忽略任何注册尝试；`X-Web-Context`／`X-CSRF-Token`／精确 `Origin` 与「不匹配不发新上下文或 CSRF、不轮换不撤销」作为候选设计边界；桌面 `10 分钟／8 小时／24 小时` 与 Web `30 分钟／8 小时` 五类具名分档单独登记并禁止混用。证据为 `internal/identity/web_session_candidate_test.go` 的表驱动反例（状态提级、开关启用、重复或缺项、未登记门禁、注册尝试不产生入口、两族分档互换、上下文编号登记写成启用、正式路由无 Web 路径）与 `web_session_candidate_wiring_test.go` 对 `gates.go`／`docs/gate-pending.md`／`docs/contract-catalog.md`／`openapi.web-admin-target.yaml`／`internal/identity/http.go`／`pgstore/session_exchange.go` 的只读一致性断言；候选编号 `409003` 只在台账与评审稿登记，不在生产 Go 代码写入编号字面量、不注册路由、不生成生产客户端，也不改正式文档或评审稿。缺责任域签认与真实联验时十项操作均无可用路由证据，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 6.1 按 IDCD-01 只交付委托签发机制层不变量：`internal/identity/runtime_delegation_issuance.go` 的严格三字段报文（自报 `employee_id` `400001`、自报 `audience` `403001`，`authorization_ref`／`runtime_config_ref`／`resource_version_ref`／`policy_revision` 由服务端读回）、mTLS 服务身份与 `Idempotency-Key` 精确绑定、在线授权决定的 `policy_revision`、模型恰一确切版本（`id`／`version_id`／`digest` 全等）或 MCP 空数组、回执精确九字段与服务端解析受众，以及同键有效重放回原 `delegation_ref`／`expires_at`、确知过期且仍有权 `409001` 且不延长原截止／不恢复终态、同键异参 `409002`、结果未知不换键不伪造成功 `503002`。证据为 `internal/identity/runtime_delegation_issuance_test.go` 的表驱动反例（自报员工／受众与四类服务端解析字段、无 mTLS／缺或非法幂等键、运行配置引用与目标不符、多版本／版本区间／摘要或版本不符／MCP 附带模型、受众或策略版本漂移、确知过期重放延长截止／恢复终态／签发新引用、结果未知换键或伪造成功、裸错误 `503002` 收敛）与 `runtime_delegation_issuance_wiring_test.go` 对既有 `worker_runtime.go`／`worker_runtime_authority.go`／`pgstore/worker_delegation_issuer.go`／`internal/identity/http.go` 的 `ON CONFLICT ... DO NOTHING`、`d.expires_at>statement_timestamp()`、`v.Policy != d.Revision`、`[]identity.WorkerRef{t.Model}`、`workerCommandKey` 及 `openapi.worker-credentials-pilot.yaml`／`docs/contract-catalog.md` 的只读一致性断言；不改协议字段、路径或错误码，不注册候选路由、不提级 `GATE_PENDING`。缺外部 `IDENTITY_TEST_POSTGRES_DSN` 时真实联库同键重放、并发签发、提交结果未知注入与在线策略权威回读未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 6.2 按 IDCD-02 只交付兑换／续签机制层不变量：`internal/identity/gateway_credential_bound.go` 的四上界最早值（委托、当前会话或租约、任务截止、配置上限）与「不晚于领取窗口」、发送方约束（DPoP RFC 9449 或可信工作负载证书绑定，降级纯 Bearer／自报设备号／`delegation_ref` 当凭据／受众自报均 `403001`）、续签只替换凭证且不重放结果未知模型请求、首笔未知不换键不伪造成功 `503002`，以及网关令牌 `2 分钟`／适配器 `5 分钟`／恢复窗 `30 秒`／幂等记录 `24 小时`／TaskBFF `30 秒`／执行读回 `30 秒` 六类具名分档不合并。证据为 `gateway_credential_bound_test.go` 的表驱动反例（四类上界分别最早、签名 TTL 延长、越过领取窗口、缺任一权威上界、降级纯 Bearer、受众自报、未知结果重放模型请求或换键、续签延长委托、分档互换、裸错误 `503002` 收敛）与 `gateway_credential_bound_wiring_test.go` 对既有 `pgstore/worker_credential_issuer.go`／`worker_runtime.go`／`gateway_verification.go`／`target_line.go`／`native_gateway.go`／评审稿／契约目录的只读一致性断言；不改协议字段、路径或错误码，不注册候选路由、不提级 `GATE_PENDING`。缺外部 DSN 时真实联库上界、并发续签、证书绑定实测与提交结果未知注入未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 6.3 按 IDCD-03 只交付双次时点核验机制层不变量：`internal/identity/gateway_point_verification.go` 的 `admission`／`pre_upstream` 两阶段、同一 `invocation_id` 与同一原绑定、两次不同请求号、`valid_until=checked_at` 时点判定、固定六类回执字段（`employee_id` 键必须有）、不缓存正向许可／不写计量／不产生额度预占或首次发送权／不两次消费原始证明，以及权威不可用 `503002`、撤权后复用先前结论 `403001`。证据为 `gateway_point_verification_test.go` 的表驱动反例（未来有效发送许可、正向缓存、额度预占、首次发送权、证明二次消费、写计量、调用标识或绑定改变、阶段顺序颠倒、第二次超时回落首验、第二次撤权后复用、裸错误收敛）与 `gateway_point_verification_wiring_test.go` 对既有 `gateway_verification.go`／`workflow_verification_http.go`／`target_line.go`／`openapi.worker-gateway-verification-pilot.yaml`／契约目录的只读一致性断言；不改现行 WORKER 报文、不新增 `invocation_id`／`stage` 字段、不注册候选路由、不提级 `GATE_PENDING`。缺 Higress／计量联合联验时双次关联、预占与首次发送权回执、`SEND_INTENT` 与唯一出站记录未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 6.4 按 IDCD-04 只交付 TaskBFF 目标机制层不变量：`internal/identity/task_bff_target.go` 的 8192 字节严格报文（签发三字段／验真四字段分别登记）、`audience=taskBff` 与 `action=BACKGROUND_TASK_SUBMIT`、缺 `action` 旧报文 `400002`、验真必带 `action` 且无幂等键／不消费凭据／不写业务状态／不判断受理资格、只读验真证书不能签发／登记／兑换（`403001`）、期限取 30 秒与原凭据截止的较早者、核验失败按 `400002`／`401001`／`401002`／`403001`／`503002` 分别取码且不映射成 `404001`。证据为 `task_bff_target_test.go` 的表驱动反例（缺或非法 action、受众自报扩档、超 8192 字节、附加或漂移字段、带幂等键、消费凭据、写业务状态、判断受理资格、只读证书三类写动作、越过原凭据截止、任意 TTL、任务不存在误映射）与 `task_bff_target_wiring_test.go` 对既有 `contract_limits.go`／`target_line.go`／`task_bff.go`／`http.go`／`openapi.background-task-identity-target.yaml`／契约目录的只读一致性断言；不改协议字段、路径或错误码，验真成功不写成写已接通，不注册候选路由、不提级 `GATE_PENDING`。缺责任域联签与真实联验时目标入口无可用路由证据，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 6.5 按 IDCD-05 只交付任务来源登记机制层不变量：`internal/identity/task_origin_registration.go` 的独立专用授权 mTLS 证书、8192 字节严格八字段报文、`audience=taskBff`／`action=BACKGROUND_TASK_SUBMIT`、非空不可变 `origin_ref`、`data:{task_id,origin_ref}` 双字段目标回执（单字段旧回执 `400002`、回执不匹配 `409001`、附加字段 `400001`）、缺字段／超时／未知／回执不匹配均不入队、`LOCAL` 不走登记、只读验真成功不证明写已接通，以及来源停用标记 `withdrawn_at`＋委托级撤权事实、未归类且仍有效员工委托时拒绝策略切换、权威不可用 `503002`。证据为 `task_origin_registration_test.go` 的表驱动反例（只读验真证书、超档、缺或附加字段、缺 action、受众自报、点段任务标识、带幂等键、验真成功冒充登记、单字段旧回执、回执任务不匹配、超时／结果未知／截止不合法、LOCAL 误入队、未标记停用或未写撤权、未归类委托仍切换策略）与 `task_origin_registration_wiring_test.go` 对既有 `task_bff.go`／`pgstore/task_login_origin.go`／`contract_limits.go`／`target_line.go`／`openapi.background-task-identity-target.yaml`／契约目录的只读一致性断言；既有试点单字段回执与目标双字段差异只登记，不改写分册正文或仓储表名，不注册候选路由、不提级 `GATE_PENDING`。缺外部 DSN 时真实登记事务、来源停用与委托级撤权原子提交未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 6.6 按 IDCD-06／IDCD-07 只交付分受众与凭据脱敏机制层不变量：`internal/identity/workload_audience_isolation.go` 按 `contract_profile` 登记 WORKER/TASK、WORKFLOW/TASK、INPUT_READ、DEBUG/RELEASE、目录与成果七档互不共用的受众／动作，`taskRecovery` 读 `runtimeRead` 事实、DEBUG 档请求 RELEASE 档受众、旧受众回落与跨档兼容解码均 `403001`；`P0_BG_TARGET_V1`／W1 受众迁移与 `worker.execution-read.issue`／`worker.claim-admission.issue` 保持 `JOINT_REVIEW_REQUIRED`／`GATE_PENDING`、默认关闭、启用尝试被忽略、不注册路由；结构化诊断只认八类登记关联字段，令牌／验证码／证明原文／回跳查询串／密钥引用不得进普通日志、追踪属性或审计全文，也不交给 React、提示词或流程变量；厂商应用密钥、上游地址与已解码令牌原文入站被拒且不记录原文。证据为 `workload_audience_isolation_test.go` 的表驱动反例（跨受众互用、跨档回落、未联签迁移受众、候选启用或状态提级、各类凭据字段进日志／追踪／审计、未登记诊断字段、凭据交给前端或提示词、厂商密钥入站）与 `workload_audience_isolation_wiring_test.go` 对既有 `gates.go`／`worker_task_governance.go`／`workflow_input_identity.go`／`workflow_debug_object.go`／`worker_runtime.go`／`platform_session_state.go`／`docs/gate-pending.md`／`openapi.worker-background-target-v1-review.yaml` 的只读一致性断言；不改协议字段或错误码，不注册候选路由、不提级 `GATE_PENDING`。缺责任域签认与真实联验时候选受众无可用路由证据，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 7.1 按 IDRE-01 只交付撤权授权证据机制层不变量：`internal/identity/revocation_authority.go` 的四类 `target_kind`／五类 `reason` 登记枚举、写入前（含同键重放）重新授权窄端口、环境由受信调用方登记确定、`evidence_ref` 须来自获准权威且绑定实际目标／原因、客户端自报环境与未校验源 payload 不得作证据（`400003`／`403001`），以及单来源解绑／单会话退出只撤销依赖会话与绑定委托、员工全局停用才拒绝双端会话与员工归因后台授权、独立有效授权不被误伤。证据为 `revocation_authority_test.go` 的表驱动反例（非获准权威、证据未绑定目标／原因／类别／引用、自报环境、源 payload 作证据、未登记类别或原因、点段目标标识、局部撤权扩大到双端或后台、误伤独立授权、缺权威／无效主体／裸错误收敛）与 `revocation_authority_wiring_test.go` 对既有 `revocation.go`／`pgstore/revocation.go`／`gates.go`／台账／`openapi.admission-revocation-target.yaml` 的只读一致性断言；证据不匹配不写事实、不发事件，不改协议字段或错误码，不注册正式撤权生产授权器、不提级 `GATE_PENDING`。缺外部 DSN 时真实授权证据在线读回、并发写入与原子提交未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 7.2 按 IDRE-02／IDRE-03 只交付原子提交与在线验权边界机制层不变量：`internal/identity/revocation_commit_boundary.go` 的权威拒绝事实／身份审计／发件箱同事务且恰一事实与恰一发件箱、不依赖批量更新令牌、重放只回原 `revocation_id`／`revoked_at`、同键异参 `409002`、结果未知 `503002`、候选仓储写入不注册正式入口或宣称下游已消费；四类在线验权点（桌面/Web 签发续期、控制面/任务中心会话核验、后台委托签发兑换续签、Higress 新准入及出站前复核）在 `t0` 权威提交后的新准入按 `403001` 拒绝且不复用缓存许可或历史回执；`REV-03` 的 `t0`／`t0→t2` 分开登记，窗口竞争只尝试取消并记录边界证据、逐次独立在线验权，不宣称跨域原子顺序、零竞态或已回收已发送数据。证据为 `revocation_commit_boundary_test.go` 的表驱动反例（结果未知、同键异参、候选仓储冒充、审计未同事务、两条事实或发件箱、批量令牌更新、重放改写引用或时间、权威不可用、未消费撤权事实、复用缓存许可或历史回执、四类边界越界宣称）与 `revocation_commit_boundary_wiring_test.go` 对既有 `pgstore/revocation.go`／`revocation.go`／`platform_session_state.go`／`docs/gate-pending.md`／`docs/conflict-register.md`／`openapi.admission-revocation-target.yaml` 的只读一致性断言；不改协议字段或错误码，`REV-03` 仍 `GATE_PENDING`，不注册候选路由、不提级门禁。缺外部 DSN 与 Higress／计量联验时真实四点消费、跨域窗口竞争与取消尝试未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 7.3 按 IDRE-04 只交付撤权事件与投递去重机制层不变量：`internal/identity/revocation_event.go` 的 `identity.revocation-committed.v1` 固定十字段信封（`schema_version=1`、`event_id`／`source`／`tenant_id`／`environment`／`aggregate_id`／`occurred_at`／`correlation_id`／最小必要 `payload`）、秘密字段不得入载荷、发件箱至少一次投递、消费方按 `source + event_id` 去重、重复投递不重复撤销或写审计、事件不替代新调用在线验权且不承诺全局顺序，以及未采样仍凭 `X-Request-ID` 在诊断索引定位权威结论、追踪元数据只作消息元数据或另开 Trace 的 Span Link。证据为 `revocation_event_test.go` 的表驱动反例（类型或版本改写、附加或漂移字段、缺事件编号或发生时刻、payload 含令牌／证明原文／秘密引用、重复撤销、重复写审计、事件替代在线验权、宣称全局顺序、按正文猜重、未采样缺请求号索引或追踪元数据、权威不可用）与 `revocation_event_wiring_test.go` 对既有 `database/identity_auth/schema.sql`／`http.go`／`pgstore/revocation.go`／`platform_session_state.go` 的只读一致性断言；不改协议字段或错误码，SQL 基线与评审稿保持只读，不注册候选路由、不提级 `GATE_PENDING`。缺外部消息通道时真实至少一次投递、重复投递与消费方去重未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 7.4 按 IDRE-05 只交付厂商事件收件箱与目录对账机制层不变量：`internal/identity/provider_event_inbox.go` 的先验来源与连接归属、`source_scope + event_id` 去重、可靠持久接收后才按厂商原生协议确认、验签或持久化失败按厂商重试契约 `503003` 且不发确认／不触发审批或消息事件、权威版本防乱序与水位非单调拒绝、迟到事件不回退终态、超新鲜度失败关闭，以及全量／增量对账、水位恢复、补偿队列与受影响主体覆盖、目录不可核验不推定为正常且受影响新敏感调用拒绝。证据为 `provider_event_inbox_test.go` 的表驱动反例（未验来源或连接、按正文猜重、验签或持久化失败仍确认、未确认即回成功、失败触发审批或消息、权威版本回退、迟到回退终态、水位非单调、超新鲜度或检查时刻异常、未登记对账模式、目录不可核验推定为正常、漏送未恢复水位或未登记补偿、补偿未覆盖受影响主体、漏送仍放行敏感调用）与 `provider_event_inbox_wiring_test.go` 对既有 `database/identity_auth/schema.sql`／`internal/directorycheckpoint/{source,runner}.go`／`binding_sync_admission.go` 的只读一致性断言；不改协议字段或错误码，SQL 基线保持只读、不新增别名，不注册候选路由、不提级 `GATE_PENDING`。缺外部 DSN 与厂商回调夹具时真实验签、持久接收、水位与补偿队列对账未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- 7.5 按 IDRE-06 只交付失败关闭与证据分离机制层不变量：`internal/identity/revocation_failure_separation.go` 把已确认撤权（`403001`）与权威依赖不可用（`503002`）的结论码、状态与指标分开记录，权威不可用不按 `403001`、不记入已确认指标、不返回成功空列表；两个独立时延指标「身份撤权提交至拒绝」与「企业源变化至平台确认」按目标类型和入口分别测量且不合并；旧凭据／通知延迟／权威不可用／最终准入竞争四类注入的状态与副作用分别断言，撤权日志与审计索引只保留脱敏诊断字段。证据为 `revocation_failure_separation_test.go` 的表驱动反例（不可用误按 `403001`、误记已确认指标、成功空列表、宣称新准入已拒绝、已确认缺指标或复用缓存许可、指标合并／未按目标类型或入口测量、旧凭据仍放行、通知延迟改写事实、不可用伪装成已撤销、竞争宣称原子封闭、未登记注入类别、令牌或证明原文进日志）、`TestConcurrentRevocationCommitUnderRace` 的 8 并发同键互斥条件写（只一条事实与一条发件箱、原引用与原时间不变，`go test -race` 覆盖）与 `revocation_failure_separation_wiring_test.go` 的静态接线断言；不改协议字段或错误码，不注册候选路由、不提级 `GATE_PENDING`。缺外部 DSN 与消息通道时真实通知延迟、权威不可用与容量注入未实测，按开发线模拟／隔离组件级登记，不写成联签、真实联验或放行结论。
- `dashu-document` 基线时已有 2 个与本变更无关的未提交改动（总体方案 V3.5 域名规划、04 规范 1 行），已登记于 `docs/conflict-register.md` 历史证据冲突；本变更不触碰、不归因、不作为证据。
- `openspec/specs/` 主规格与 10 个 `openapi.*.yaml`、两份 `database/*/schema.sql` 基线时无本变更改写。

## 4.6 复验命令（22/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 40 个 Go 文件，违规 0 项` |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 69 份 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，退出码 0 |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0`；`-skip` 结果不等于无 skip 的全量通过 |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0`；覆盖 `TestConcurrentBindingReplayUnderRace` 与既有 `TestReplayBindingBatch*` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 5.1–5.2 复验命令（24/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 46 个 Go 文件，违规 0 项`（5.2 新增 3 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | 同 `docs/fixture-blockers.md` 已登记的 69 份 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，退出码 0 |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0` |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 5.3 复验命令（25/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 49 个 Go 文件，违规 0 项`（5.3 新增 3 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 69 份 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0`；`-skip` 结果不等于无 skip 的全量通过 |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 5.4 复验命令（26/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 52 个 Go 文件，违规 0 项`（5.4 新增 3 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 69 份 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0` |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0`；`TestConcurrentRenewalRotationUnderRace` 单独在 `-race` 下复验通过 |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 5.5 复验命令（27/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 55 个 Go 文件，违规 0 项`（5.5 新增 3 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 69 份 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0` |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 5.6 复验命令（28/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 58 个 Go 文件，违规 0 项`（5.6 新增 3 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 69 份 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0` |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 6.1 复验命令（29/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 61 个 Go 文件，违规 0 项`（6.1 新增 3 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0`；`-skip` 结果不等于无 skip 的全量通过 |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 6.2–6.6 复验命令（34/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 76 个 Go 文件，违规 0 项`（6.2–6.6 新增 15 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0`；`-skip` 结果不等于无 skip 的全量通过 |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 7.1–7.5 复验命令（39/43 状态，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 91 个 Go 文件，违规 0 项`（7.1–7.5 新增 15 个 Go 文件后复验） |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；同 `docs/fixture-blockers.md` 已登记的 `dashu-document` 并发外部差异，不改写文档、不降低 `BASELINE_DOC_DIFF` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring\|TestTaskLoginOriginPeerWiring\|TestWorkflowDebugHandlerAssembly'` | 通过 | 7 个包 `ok`，`TEST_GATE=0`；`-skip` 结果不等于无 skip 的全量通过 |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0`；覆盖 `TestConcurrentRevocationCommitUnderRace` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

## 8.1 六项门禁输出（39/43 状态执行，勾选后 40/43，仅开发线证据）

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `gofmt -l <本变更新增／修改 Go 文件>` | 通过（本变更范围） | 91 个变更范围文件无输出；`check_go_quality.py` 的 gofmt 分面同结论。全仓 `gofmt -l` 另列出 18 个文件，逐一核对均属 `docs/style-baseline.txt` 的 131 个开工前存量文件，按 D13「04 §5 只作用于新增／修改手写 Go 代码」登记为存量事实，不改写 |
| `python3 scripts/check_go_quality.py` | 通过 | `检查 91 个 Go 文件，违规 0 项`（行宽 ≤120、函数 ≤80 行、中文有效注释 ≥30%、具名常量、表驱动 `t.Run`、禁 `gomonkey`） |
| `GOTOOLCHAIN=local go test ./... -count=1` | **失败（沙箱阻断）** | 7 包中 6 包 `ok`；`cmd/identity-api` 的 `TestUsageReportPeerWiring`／`TestTaskLoginOriginPeerWiring`／`TestWorkflowDebugHandlerAssembly/完整装配` 报 `open .../*.pem: operation not permitted`，与基线登记的 3 例一致 |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test -race ./... -count=1` | **失败（沙箱阻断）** | 同 3 例 `.pem` 夹具写入阻断；其余 6 包 `ok`，含 `TestConcurrentRevocationCommitUnderRace` 与 `TestConcurrentRenewalRotationUnderRace` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

静态脚本补充：`build_contract_catalog.py --check` → `目录 118 行，评审稿 10 份，违规 0 项`；`check_coded_errors.py` → `登记码 23 个，存量裸上抛 0 处，违规 0 项`；`check_fixture_boundaries.py` → `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`（已登记 `dashu-document` 并发外部差异）。

勾选前复验：变更范围 `gofmt -l` 列出 14 个文件，逐一核对均属 `docs/style-baseline.txt` 的 131 个存量文件；`check_go_quality.py` → `检查 91 个 Go 文件，违规 0 项`；`GOTOOLCHAIN=local go vet ./...` → `VET_GATE=0`；带登记 `-skip` 的 `go test`／`go test -race` → 7 个包 `ok`、`TEST_GATE=0`／`RACE_GATE=0`；`openspec validate dashu-identity-dev --strict` → `Change 'dashu-identity-dev' is valid`。勾选 8.1 只表示六项输出齐全、开发线质量指标达标且阻塞精确登记，不表示无 `-skip` 门禁已通过，也不表示联签、真实联验或放行。

阻塞项精确登记：`GOTOOLCHAIN=go1.24.0` 同条件复测未取得（本机 `go1.27.5 darwin/arm64`，以 `GOTOOLCHAIN=local` 结果记录，不冒充冻结基线结果）；全量 `go test`／`go test -race` 的 3 例被沙箱 `.pem` 夹具写入限制阻断，需在无沙箱环境重跑 `cd dashu-identity && GOTOOLCHAIN=local go test ./... -count=1` 与 `GOTOOLCHAIN=local go test -race ./... -count=1`；62 条 `--- SKIP` 与缺失 `IDENTITY_TEST_POSTGRES_DSN`／`IDENTITY_TEST_BINARY` 等外部夹具按 `docs/fixture-blockers.md` 登记，不以 `t.Skip` 或带 `-skip` 的通过结果冒充全量通过。六项输出齐全，失败与阻塞项单列，不写成联签、真实联验或放行结论。

## 8.2 可重复联调入口（仅开发线模拟级证据）

按 `IDHA-07` 与 04 §3.1 提供统一入口 `scripts/joint_validation_entry.py`：`--check` 做计划自检与四级标注，`--run` 在声明条件齐备后才走真实链路。入口按 8 阶段顺序（`prepare_environment`／`register_test_data`／`readback_identifiers`／`complete_prerequisites`／`invoke_business`／`assert_state`／`retest`／`cleanup`）组织，覆盖 `normal`／`unauthorized`／`revoked`／`expired`／`repeated`／`failure_boundary` 六类边界；正式业务用例只取 `internal/identity/http.go` 已登记范围内的 `listLoginProviders`／`createLoginTransaction`／`passwordLogin`／`exchangePlatformSession`／`getPlatformSession`／`renewPlatformSession`／`revokePlatformSession`，用正式接口注册并回读实际标识与状态，前置步骤等待真实成功回执，按范围／阶段／用例派生稳定幂等键，重跑先核对已有对象、不无条件重复创建、结果未知不换键或自动重发，收尾按本轮范围回收资源并保留证据。企业侧延期能力、Web §1A 候选与其他候选入口不注册、不调用；期望码只取自 `internal/platform/specconst/specconst.go` 登记码表，不改协议字段、路径或错误码。

机制层不变量在 `internal/identity/joint_validation_entry.go`：`ValidateJointEnvironment` 断言隔离环境与声明条件齐备、拒绝常驻／正式环境、候选提级与配置内密钥明文；`ValidateJointStage` 断言阶段顺序、正式接口回读、真实成功回执、幂等键与精确阻塞登记，拒绝直写业务表、固定成功响应、跳过前置、无条件重复创建与结果未知重发；`ValidateJointEvidenceReport` 断言四级标注不误标、六类边界与八项报告字段齐全、阻塞精确登记且不提级；`ValidateJointCleanup` 与 `ValidateJointRedaction` 分别断言资源回收／证据保留与报告字段名不含凭据明文。证据为 `joint_validation_entry_test.go` 的表驱动反例（8 环境、17 阶段、17 报告、6 收尾、6 脱敏、4 登记项）与 `joint_validation_entry_wiring_test.go` 对入口脚本、正式路由表、`docs/gate-pending.md` 与本证据文件的只读一致性断言及登记值／登记码核对；不注册处理器、不持有数据库句柄、不发起跨服务调用。

四级证据标注由入口 `levels` 字段单列：模拟（`simulation`）、真实组件集成（`component_integration`）、隔离端到端（`isolated_e2e`）、正式环境验收（`formal_acceptance`）。本轮只完成模拟级入口自检与机制层静态／隔离断言；真实组件集成与隔离端到端需隔离环境服务、正式操作装配、真实回执与逐项断言；正式验收只由责任域签认方给出，入口不自动提级。报告固定登记环境、候选版本、注册标识、步骤回执、预期与实际对照、拒绝副作用断言、清理结果与阻塞；凭据值只在运行时按环境变量名读取，明文不进入文档、代码、日志或测试报告，已用 `--run` 报告核对不含 DSN 与范围明文。

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 -m py_compile scripts/joint_validation_entry.py` | 通过 | 语法检查无输出 |
| `python3 scripts/joint_validation_entry.py --check` | 通过（模拟级） | `8 阶段／6 边界／5 条件／4 级标注`，`gate_status=GATE_PENDING`，`blockers=5`，`plan_issues` 无 |
| `python3 scripts/joint_validation_entry.py --run`（条件缺失） | **精确阻塞** | 退出码 2，`blockers=6`，`step_receipts=0`，`cleanup_result.status=未执行`，不伪造回执 |
| `python3 scripts/joint_validation_entry.py --run`（5 条件占位齐备、无真实服务） | **精确阻塞** | 退出码 2，`createLoginTransaction 真实回执失败：URLError`，`step_receipts=1`，收尾未完成亦登记；报告不含 DSN／范围明文 |
| `python3 scripts/check_go_quality.py` | 通过 | `检查 94 个 Go 文件，违规 0 项`（8.2 新增 3 个 Go 文件） |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./internal/identity/ -count=1 -run 'TestValidateJoint\|TestJointValidation'` | 通过 | `ok dashu-identity/internal/identity` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

阻塞项精确登记：5 个声明条件（`IDENTITY_JOINT_SCOPE_ID`／`IDENTITY_JOINT_BASE_URL`／`IDENTITY_JOINT_READY`／`IDENTITY_JOINT_POSTGRES_DSN`／`IDENTITY_JOINT_ADMIN_CREDENTIAL_REF`）未由测试环境责任域在批准的隔离范围提供；正式操作按 `cmd/identity-api/default_closed_test.go` 的 `Options.Operations` 缺省未装配口径返回 `503002`，不写成已可用；缺隔离环境服务、已声明 DSN 与正式操作装配时无真实成功回执，六类边界只交计划期望码、未取得实测结果；缺责任域签认单与真实联验记录，正式验收等级不自动提级。按 04 §3.1「缺少确需外部授权、付费额度、外部服务接入或基础设施等无法自行满足的条件时，应记录精确阻塞、已完成步骤及所需条件，并继续推进其他不受阻塞的工作」登记，不以 `--check` 通过或退出码 2 的阻塞报告冒充联调通过；`docs/gate-pending.md` 全部条目仍为 `GATE_PENDING`。

## 8.3 设计侧判据核对（仅静态证据）

按 8.3 对照 [接口评审状态清单](<../../../dashu-document/03-接口协议/04-索引与台账/接口评审状态清单.md>) §待决契约送审签认单五组（`ERR-01`／`IDEM-02`／`REV-03`／`SSE-04`／`AUD-05`）、`BG-S04`／`BG-S09`／`BG-S27`–`BG-S31` 七项验收判据与 [身份认证服务 API 协议 V1](<../../../dashu-document/03-接口协议/01-平台权威契约/身份认证服务 API 协议-正式版-V1.md>) §5.1 五步顺序，逐项输出状态／差异／责任域，登记在 `docs/conflict-register.md` §8.3。五组状态均对回 `docs/gate-pending.md` 的 `GATE_PENDING` 条目；七项判据按[全产品测试验收清单](<../../../dashu-document/06-补充资料/01-专项与评审/大树全产品测试验收清单 V1.0.md>) 原状态写「未测试」；五步顺序写「设计侧核对，未联验」，差异逐条对应 6.1–6.5、7.2／7.3／7.5 已交付的机制层不变量，不写成实测回执。变更顺序按清单 §「变更顺序（固化）」核对，代码位于末位，正式方案、API 分册、约束规范、`openspec/specs/` 主规格与验收清单均无改写。

证据为 `internal/identity/gate_review_wiring_test.go` 的表驱动静态断言：21 项逐项登记核对、台账 17 行与 `Candidates()` 数量一致且逐行状态恒为 `GATE_PENDING`、`[x]` 勾选与 `CandidateRoutes()` 均为 0，以及「静态核对不是联签」「不改五组送审单的推荐口径」「不把 `openspec validate --strict` 或静态断言写成放行证据」等边界措辞断言；未出现「已联签完成／已生产放行／契约已冻结／BG-S04 已通过」等提级表述。首份交付物仍由责任域签认方给出，本轮不代签、不勾选、不解除 `GATE_PENDING`。

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `python3 scripts/check_go_quality.py` | 通过 | `检查 95 个 Go 文件，违规 0 项`（8.3 新增 1 个 Go 文件） |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./internal/identity/ -count=1 -run 'TestGateReview'` | 通过 | 21 项登记、17 行台账与 10 项证据边界子测试全部 `PASS` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |

静态核对、严格校验与台账断言只证明材料完整性，不是联签、契约冻结、真实联验或生产放行证据；`BG-S*` 全部保持「未测试」、五步顺序全部保持「未联验」。

## 8.4 最终复核（开发线登记，不构成放行声明）

按 `IDHA-05`／`IDHA-06`／`IDHA-08` 逐项复核：① 六类冲突台账在 `docs/conflict-register.md` 保留归属／方案命名与目录／协议／门禁／历史证据／版本状态六行，登记内容、默认阻断、责任域与所需证据未删减，8.3 设计侧核对只追加差异不提级；② `docs/gate-pending.md` 17 行候选／门禁状态恒为 `GATE_PENDING`，与 `internal/identity/gates.go` 的 `Candidates()` 逐项一致，`CandidateRoutes()` 为空、显式启用请求不改变状态，台账与代码侧均无 `[x]` 勾选或状态提级；③ SQL 命名裁决落实为 `database/identity_auth/schema.sql` 与 `database/employee_org_sync/schema.sql` 每库恰一份，无 `<库名>.sql`／`identity_auth.sql` 别名，`internal/directorycheckpoint/001_checkpoint.sql` 只作迁移检查点，02 §1 与归档设计的命名口径差异只在台账登记、不改正文；④ 内部 `error` 带码裁决落实为 `internal/platform/specconst` 的 23 个登记码与 `CodeOf`／`Wrap`／`Fail`／`StatusOf` 能力，`check_coded_errors.py` 报 `存量裸上抛 0 处，违规 0 项`，传输层只做取码映射；⑤ `production` 装配按 `cmd/identity-api/root.go` 的 `ModeProduction`／`runProductionRoot` 单一组合根与缺配置带已登记码失败关闭实现，装配通过不等于放行，`RELEASE_ORDER` 仍为 `GATE_PENDING`；⑥ 本变更修改／新增文件不含 `dashu-document` 正式文档、`openspec/specs/` 主规格、两份基线 SQL 与 10 份 `openapi.*.yaml` 评审稿的改写，`check_fixture_boundaries.py` 的 SQL／评审稿／夹具引用断言均通过，唯一违规为已登记的 `dashu-document` 并发外部文档改动（69 份，不归因本变更、不加入白名单、不降低脚本口径）。

| 命令 | 结果 | 输出摘要 |
|---|---|---|
| `openspec status --change "dashu-identity-dev"` | 通过 | `Progress: 4/4 artifacts complete`，`[x] proposal`／`[x] specs`／`[x] design`／`[x] tasks` |
| `openspec validate dashu-identity-dev --strict` | 通过 | `Change 'dashu-identity-dev' is valid` |
| `openspec instructions apply --change "dashu-identity-dev" --json` | 通过 | `progress {'total': 43, 'complete': 43, 'remaining': 0}`，`state all_done` |
| `python3 scripts/check_fixture_boundaries.py` | **失败（并发外部文档改动，已登记）** | `夹具引用 62 处，SQL 库 2 个，评审稿 10 份，违规 1 项`；SQL 唯一命名、两份 SQL／10 份评审稿未改写与 62 处引用精确登记均通过 |
| `python3 scripts/check_go_quality.py` | 通过 | `检查 96 个 Go 文件，违规 0 项`（8.4 新增 1 个 Go 文件后终态复验） |
| `python3 scripts/check_coded_errors.py` | 通过 | `登记码 23 个，存量裸上抛 0 处，违规 0 项` |
| `python3 scripts/build_contract_catalog.py --check` | 通过 | `目录 118 行，评审稿 10 份，违规 0 项` |
| `GOTOOLCHAIN=local go vet ./...` | 通过 | 无输出，`VET_GATE=0` |
| `GOTOOLCHAIN=local go test ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`TEST_GATE=0` |
| `GOTOOLCHAIN=local go test -race ./... -count=1 -skip '...'` | 通过 | 7 个包 `ok`，`RACE_GATE=0` |

阻塞项复核后仍精确登记：`go1.24.0` 同条件复测、无 `-skip` 全量测试与竞态的 3 例 `.pem` 沙箱夹具写入、62 条跳过、缺失外部 DSN／二进制／外部检出、真实联库与桌面回环监听／渲染、真实并发回调／兑换／续期／撤权、提交结果未知注入、容量与四个在线消费方门禁、真实组件集成／隔离端到端联验与责任域签认。本节及 `tasks.md` 「Workflow follow-up」不写归档前置放行声明，归档不解除 `GATE_PENDING`、6 个增量规格不并入 `openspec/specs/`，不宣称联签、真实联验或生产放行。

## 证据等级

本文件全部证据（1.3 基线至 8.4 最终复核）均为开发线静态／隔离单元测试等级，按 04 §3.1 四级标注属于「模拟／真实组件集成／隔离端到端／正式验收」中的模拟与隔离组件级证据，不写为正式验收等级；8.2 入口的四级标注只是登记口径，真实组件集成／隔离端到端／正式验收均未取得。`docs/gate-pending.md` 全部 17 行仍为 `GATE_PENDING`，失败的 3 例与 62 条跳过不得写成已验证，静态校验、隔离测试与 `openspec validate --strict` 不作联签、真实联验或生产放行证据。
