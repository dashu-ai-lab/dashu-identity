# GATE_PENDING 台账与候选开关清单

本清单是 `dashu-identity-dev` 的开发线登记，与 `docs/conflict-register.md` 配套。所有条目状态固定为 `GATE_PENDING`、默认关闭；代码交付、静态校验、隔离测试与 `openspec validate --strict` 都不提级为联签、契约冻结、真实联验或生产放行。**移交 ≠ 解除 ≠ 启用**。

| 候选／门禁 | 登记内容 | 默认关闭行为 | 责任域 | 状态 |
|---|---|---|---|---|
| `WEB_ADMIN_1A` | 企业 Web §1A 十项（浏览器会话、CSRF、页面上下文等） | 不注册 `/api/v1/identity/web/*` 路由、不签发 Web 会话、不生成生产客户端 | Identity／企业 Web 控制面 BFF | `GATE_PENDING` |
| `WEB_CONTEXT_409003` | `X-Web-Context` 不匹配的 `409003` 候选分支 | 只登记编号与语义，不在生产路由进入该分支，登记不等于启用 | 接口负责人、错误码维护方 | `GATE_PENDING` |
| `TENANT_KIND` | `tenant_kind` 目标增量 | 不接受客户端自报租户类型，服务端按已登记租户裁决 | 契约联签方、Identity | `GATE_PENDING` |
| `MULTI_DIRECTORY_MERGE` | 多目录自动归并／别名映射 | 首期不开放，绑定只按权威目录成员键复用或原子建档 | 目录责任人、Identity | `GATE_PENDING` |
| `DIRECTORY_CANDIDATES` | 目录 4+4+3 项候选 | 候选入口不挂载、不注册，目录新鲜度超期失败关闭 | 目录责任人、契约联签方 | `GATE_PENDING` |
| `P0_BG_TARGET_V1` | `worker-claim-admissions`／`worker-execution-read-credentials` 目标评审档 | 保持 `JOINT_REVIEW_REQUIRED`，不注册路由、不签发只读凭据 | Worker／契约联签方 | `GATE_PENDING` |
| `WORKER_CLAIM_ADMISSIONS` | Worker 领取准入候选受众 | 不注册 `worker-claim-admissions`、不跨档回落旧受众 | Worker、网关、Identity | `GATE_PENDING` |
| `W1_AUDIENCE_MIGRATION` | `governance:INPUT_READ → dashu-task:INPUT_READ` 受众迁移 | 不作跨档兼容解码、不改已登记受众边界 | 契约联签方、任务中心 | `GATE_PENDING` |
| `ID_G_GATES` | `ID-G1`–`ID-G5` 数据库与验收门禁 | 不推定冻结值、不宣称已验、不以 SQL 评审稿代替结构冻结 | 数据库负责人、验收责任域 | `GATE_PENDING` |
| `ERR_01` | 消费未知选码，需新登记编号 | 不自行编号、不改义 `504001`、不为匹配编号改接口状态 | 审批域接口负责人、错误码维护方 | `GATE_PENDING` |
| `IDEM_02` | 幂等键保留期 | 不推定冻结值，原键查证不写成可查证依据 | 任务中心、成果、计量、发布及合规 | `GATE_PENDING` |
| `REV_03` | 撤权 `t0→t2` 跨域封闭生效边界 | 只承诺边界可证明与逐次在线验权，不承诺跨域原子顺序或零竞态 | Identity／权限、Engine、任务中心 | `GATE_PENDING` |
| `SSE_04` | 模型网关六项协议覆盖 | 非流式网关适配器只作隔离试点，不进 `P0-BG` 放行 | 网关／Higress、Worker、计量、验收 | `GATE_PENDING` |
| `AUD_05` | 审计意图承载 | 不新建私有审计路径、不自拟接线 | 安全／审计域与各写入域 | `GATE_PENDING` |
| `ID_Q_QUESTIONS` | `Q1`–`Q8` 待决问题 | 不代责任域取值、不以代码交付写成已回答 | 联合评审方 | `GATE_PENDING` |
| `RELEASE_ORDER` | `P0-BG / REL-05`、`P0-LOCAL` 与 `BG-J01`–`J05`／`D1`–`D18`／`BG-S*` 放行顺序 | 只登记顺序，不作为已放行批次或已冻结机器契约 | 契约联签方、发布责任域 | `GATE_PENDING` |
| `PRODUCTION_REVOKER` | 正式撤权生产授权器与任务来源登记专用证书 | 不装配、不宣称在线验权点已全量接线 | Identity、任务中心、安全责任域 | `GATE_PENDING` |

## 代码侧断言

`internal/identity/gates.go` 登记同一组候选 ID 与固定状态，`gates_test.go` 用表驱动 `t.Run` 断言：每个候选默认关闭、显式启用请求不改变状态、`CandidateRoutes()` 为空、状态恒为 `GATE_PENDING`，并核对台账与代码清单标识一致。台账与代码清单必须同步修改，任何一侧单独开启都视为越权提级。
