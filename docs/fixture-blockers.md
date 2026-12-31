# 测试夹具边界与外部条件登记（2026-12-30）

变更 ID：`dashu-identity-dev`。按 `IDHA-03`／`IDHA-08`、设计 D10 与 SQL 命名裁决，已删除 `schema/` 的引用、不存在的外部目录依赖只作**精确阻塞登记**，不在本变更内伪造夹具、不改写 SQL 基线、不改写 10 个 `openapi.*.yaml` 评审稿，也不改 02 规范 §1 与归档设计正文。本文件不作联签、真实联验或放行证据。

## 登记口径

- 引用按 `文件:行号` 精确到行，共 62 行、74 处引用：`../../schema/` 12 行、`candidate/*.sql` 44 行、`internal/task-coordinator` 6 行。
- 前两类依赖 `IDENTITY_TEST_POSTGRES_DSN`（或各专项 `IDENTITY_TEST_*_DSN`）指向的一次性 PostgreSQL，以及已删除 `schema/` 目录中的迁移／授权脚本；仓内可复验基线只有 `database/identity_auth/schema.sql` 与 `database/employee_org_sync/schema.sql`，二者不是这些脚本的等价替身，禁止直接改路径假装通过。
- 第三类依赖外部 `IDENTITY_TEST_BINARY`／`IDENTITY_TEST_CONTROL_BINARY` 可执行体、`IDENTITY_TEST_LOGIN_SOURCE_DIR` 源码目录，以及 `../../../../governance/dashu-governance/internal/task-coordinator` 外部检出；`./internal/task-coordinator` 在本 module 内不存在。
- 证据等级按 04 §3.1 四级口径标注：以下条目均**未运行、未通过**，属于阻塞登记；`t.Skip`（基线 62 条）不计为通过，也不冒充「隔离端到端」或「正式验收」等级。
- 无外部夹具的测试编译与运行证据见下方命令；带条件的用例在条件缺失时精确跳过，条件与证据等级以本表为准。

## 一类：已删除 `schema/` 的 `../../schema/` 引用（12 行）

条件：一次性 PostgreSQL + `IDENTITY_TEST_POSTGRES_DSN`，并需由测试责任域给出与 `database/<库名>/schema.sql` 对齐的可复验迁移／授权夹具；当前为**阻塞／模拟级缺失，未验证**。

`internal/pgstore/binding_sync_test.go:162`
`internal/pgstore/login_test.go:59`
`internal/pgstore/login_test.go:89`
`internal/pgstore/password_receipt_test.go:71`
`internal/pgstore/password_session_role_test.go:32`
`internal/pgstore/session_exchange_test.go:664`
`internal/pgstore/session_source_test.go:21`
`internal/pgstore/worker_bearer_test.go:69`
`internal/pgstore/worker_bearer_test.go:211`
`internal/pgstore/worker_bearer_test.go:577`
`internal/pgstore/worker_execution_read_test.go:541`
`internal/pgstore/worker_execution_read_test.go:576`

## 二类：`candidate/*.sql` 引用（44 行）

条件：同上，另需已删除 `schema/candidate/` 中候选迁移与授权脚本的正式归位结论；本变更只登记差异、不新建别名或候选入口，证据等级为**阻塞／模拟级缺失，未验证**。

`internal/pgstore/core_management_postgres_test.go:25`
`internal/pgstore/core_management_postgres_test.go:26`
`internal/pgstore/core_management_postgres_test.go:27`
`internal/pgstore/core_management_postgres_test.go:28`
`internal/pgstore/core_management_postgres_test.go:29`
`internal/pgstore/core_management_postgres_test.go:30`
`internal/pgstore/core_management_postgres_test.go:31`
`internal/pgstore/core_management_postgres_test.go:32`
`internal/pgstore/core_management_postgres_test.go:33`
`internal/pgstore/internal_employee_test.go:11`
`internal/pgstore/internal_employee_test.go:12`
`internal/pgstore/internal_employee_test.go:69`
`internal/pgstore/internal_employee_test.go:70`
`internal/pgstore/internal_employee_test.go:101`
`internal/pgstore/internal_employee_test.go:126`
`internal/pgstore/login_test.go:127`
`internal/pgstore/login_test.go:306`
`internal/pgstore/password_receipt_test.go:13`
`internal/pgstore/password_receipt_test.go:14`
`internal/pgstore/password_receipt_test.go:62`
`internal/pgstore/password_session_http_test.go:40`
`internal/pgstore/password_session_http_test.go:41`
`internal/pgstore/password_session_role_test.go:15`
`internal/pgstore/password_session_role_test.go:16`
`internal/pgstore/password_sessions_test.go:20`
`internal/pgstore/password_sessions_test.go:21`
`internal/pgstore/password_sessions_test.go:117`
`internal/pgstore/password_sessions_test.go:118`
`internal/pgstore/task_login_origin_test.go:23`
`internal/pgstore/task_login_origin_test.go:89`
`internal/pgstore/task_login_origin_test.go:116`
`internal/pgstore/task_login_origin_test.go:117`
`internal/pgstore/usage_report_http_test.go:21`
`internal/pgstore/usage_report_http_test.go:22`
`internal/pgstore/worker_bearer_test.go:57`
`internal/pgstore/worker_bearer_test.go:196`
`internal/pgstore/worker_bearer_test.go:563`
`internal/pgstore/worker_delegation_issuer_test.go:17`
`internal/pgstore/worker_delegation_issuer_test.go:18`
`internal/pgstore/worker_execution_read_test.go:52`
`internal/pgstore/worker_execution_read_test.go:54`
`internal/pgstore/worker_execution_read_test.go:55`
`internal/pgstore/workflow_debug_test.go:121`
`internal/pgstore/workflow_debug_test.go:122`

## 三类：不存在的 `./internal/task-coordinator` 与外部可执行体（6 行）

条件：`IDENTITY_TEST_BINARY`／`IDENTITY_TEST_CONTROL_BINARY`、`IDENTITY_TEST_LOGIN_SOURCE_DIR`、`IDENTITY_TEST_POSTGRES_DSN`、`TASK_TEST_POSTGRES_DSN`，以及 `governance/dashu-governance` 外部检出；本 module 无 `internal/task-coordinator` 包，属于**阻塞／真实组件集成证据缺失，未验证**。

`internal/pgstore/password_session_http_test.go:748`
`internal/pgstore/session_exchange_test.go:348`
`internal/pgstore/worker_bearer_test.go:462`
`internal/pgstore/worker_execution_read_test.go:39`
`internal/pgstore/worker_execution_read_test.go:291`
`internal/provider/localoidc/process_test.go:105`

## 事故与未恢复项（必须显式登记）

- 反例注入验证时误用 `git checkout -- internal/pgstore/login_test.go`，把该文件回滚到 `HEAD`（Initial import of identity-api），丢失了基线时已有的约 109 行未提交测试改动，其中包含 1 处 `candidate/010_local_test_binding_scope.sql` 引用与依赖它的 PostgreSQL 测试路径。
- 已恢复本变更 2.1 的两处 `identity-api/` → `dashu-identity/` 导入前缀；`go test ./... -count=1 -skip ...` 重新通过，但**这不等价于恢复原有未提交改动**。
- 已穷尽可恢复源（git stash／游离对象、IDE 本地历史、CodeBuddy `file_change_ledger` 的 `preimage`、旧会话记录与工具结果、工作区副本、构建缓存），均只有回滚后的 HEAD 版本或编译产物；无法在不补造测试的前提下还原原文。
- 用户于 2026-12-30 裁决「按当前状态继续、不再恢复」：本变更不补造该测试，2.4 按「精确登记阻塞」路径完成；原有测试覆盖永久缺失仍按**阻塞／历史证据冲突，未验证**登记，不写成已验证或已恢复，也不解除 `GATE_PENDING`。
- 台账行号已按恢复后的文件状态重新采集（62 行、74 处）；若日后由用户侧备份恢复原始内容，须重新运行 `python3 scripts/check_fixture_boundaries.py` 并同步本台账行号。

## 并发外部文档改动（阻塞，未解除）

- 3.6 验证时 `python3 scripts/check_fixture_boundaries.py` 新增一项违规：`正式文档出现本变更改写：['01-技术方案/企业复用与网关扩展/大树审批服务技术方案 V1.0（评审稿）.md']`；此前同一脚本在 3.5 验证时违规 0 项。
- 经 `dashu-document` 仓库核对，该文件有 14 行新增／2 行删除（含新增「§7 无现成权威时的缺口收敛」与文档链接目录改写），属本变更之外的并发外部改动；本变更新增／修改文件不含 `dashu-document` 任何文件，也不改写该评审稿正文。
- 后续复核时该外部改动先扩至 6 份文件（审批／审计服务技术方案、审批／审计服务 API 详细设计、领域服务 API 公共约定、`归档索引.md`）；4.3 验证时又扩至 9 份文件，新增工作流定义、工作流引擎与控制面专项设计三份正式技术方案。
- 4.4 验证时 `dashu-document` 出现大批量并发外部改动，同一违规列表扩至 69 份文件（覆盖技术方案、约束规范、平台权威契约、服务 API 分册、部署手册、补充资料、历史归档与 `归档索引.md`）；违规项仍为同一条「正式文档出现本变更改写」，`夹具引用 62 处` 与两份 SQL/10 份评审稿的只读断言未变。本变更新增／修改文件仍不含 `dashu-document` 任何文件，不按本变更归因、不逐一改写、不把并发差异写成整改成果。
- `BASELINE_DOC_DIFF` 只登记基线时既有的两处未提交差异，本次不把新 diff 加入白名单、不降低脚本口径、不静默消除门禁失败；该违规按**阻塞**登记，需由外部改动责任域自行提交／回滚后再复验。
- 期间 `GOTOOLCHAIN=local go test ./... -count=1 -skip ...`、`go test -race ... -skip ...`、`go vet ./...` 与其余静态脚本仍通过，但不以这些结果替代该脚本的「正式文档未被本变更改写」断言。

## 8.2 联调入口外部条件（阻塞，未解除）

- 统一入口 `scripts/joint_validation_entry.py` 声明 5 个前置条件：`IDENTITY_JOINT_SCOPE_ID`、`IDENTITY_JOINT_BASE_URL`、`IDENTITY_JOINT_READY`、`IDENTITY_JOINT_POSTGRES_DSN`、`IDENTITY_JOINT_ADMIN_CREDENTIAL_REF`；只登记变量名是否就绪，不登记变量值，密钥明文不进入文档、代码、日志或测试报告。
- 条件缺失时 `--run` 以退出码 2 精确阻塞，写明所需条件、已完成步骤与收尾状态；条件占位齐备但无真实服务时，第一笔 `createLoginTransaction` 返回 `URLError`，入口登记真实回执失败环节并停止，不伪造成功响应、不直写业务表、不自动重发结果未知请求。
- 正式业务用例按 `cmd/identity-api/default_closed_test.go` 的 `Options.Operations` 缺省未装配口径返回 `503002`；装配、隔离环境服务与已声明 DSN 由测试环境责任域提供，开发线不代装配、不宣称已放行。
- 六类边界（`normal`／`unauthorized`／`revoked`／`expired`／`repeated`／`failure_boundary`）目前只有计划期望码，无实测结果；按 04 §3.1 四级口径属于**阻塞／模拟级，未验证**，不写成真实组件集成、隔离端到端或正式验收，也不解除 `GATE_PENDING`。
- 详细命令与报告口径见 `docs/evidence-baseline.md` §8.2；首份门禁交付物与签认结论仍由责任域签认方给出。

## 可复验核对

```
cd dashu-identity
python3 scripts/check_fixture_boundaries.py
GOTOOLCHAIN=local go test ./... -count=1 -run '^$'
GOTOOLCHAIN=local go test ./... -count=1 -skip 'TestUsageReportPeerWiring|TestTaskLoginOriginPeerWiring|TestWorkflowDebugHandlerAssembly'
git diff --name-only HEAD -- database/identity_auth/schema.sql database/employee_org_sync/schema.sql
python3 scripts/joint_validation_entry.py --check
python3 scripts/joint_validation_entry.py --run
```

- `scripts/check_fixture_boundaries.py` 断言每逻辑库恰一份 `schema.sql`、无 `<库名>.sql`／`identity_auth.sql` 别名、两份 SQL 无改写、10 个评审稿无本变更改写、`dashu-document` 正文无本变更改写，且本节全部引用精确到行登记。
- `openapi.platform-verification-pilot.yaml` 与本变更无关的既有未提交 diff，以及 `dashu-document` 的两处既有未提交 diff，属基线历史证据冲突，已登记于 `docs/conflict-register.md`；脚本只允许这两类基线差异，出现新 diff 即非零退出。
- 02 数据库设计规范 §1 的 `<库名>.sql` 表述与归档 `identity_auth.sql` 表述按用户裁决只登记差异，不改正文；`internal/directorycheckpoint/001_checkpoint.sql` 是迁移检查点，不参与统一入口。
- `go test -run '^$'` 只证明无夹具路径可编译；`-skip` 结果不等于完整 `go test ./... -count=1` 通过，3 例 `.pem` 沙箱阻断见 `docs/evidence-baseline.md`。
