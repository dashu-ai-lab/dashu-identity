-- 大树身份认证服务第二逻辑库「员工组织关系同步」空库基线（评审稿，非冻结）：逻辑库与库名／Schema employee_org_sync。
-- 唯一现行口径为模块代码仓 ./database/{库名}/schema.sql（相对模块代码根），本文件即 dashu-identity/database/employee_org_sync/schema.sql；一库一目录、目录名为库名、文件名统一 schema.sql，所有环境共用同一套结构口径，环境差异只限连接、账号、凭据与授权。
-- 依据：大树总体技术方案 V3.5 §2/§2.0.1/§11（数据所有权及库表设计规范在 :1650）、身份认证服务技术方案-正式版-V1.0 §1/§6/§6.1/§6.1.1、身份认证服务 API 协议-正式版-V1 §0/§2.9/§4.1/§4.2/§5（只用于稳定标识、幂等键域、撤权目标与事件信封语义对齐）、数据库设计规范 V1.1 §1–§7、接口与事件设计规范 V1.3 §2/§4、OpenSpec 规范驱动开发约束 V1.0，以及活跃变更 openspec/changes/2026-12-29-dashu-directory-delivery-db/design.md 的精简首版表清单裁决。
-- 归属为 13 库映射「送审口径，Q3 复核」，不是责任域签认；不改 identity_auth 既有基线、不改 13 库／7 工程标识计数、不新增第 14 库。identity_auth 与 employee_org_sync 两库分别持有独立 schema.sql、独立库／所有者／连接／最小权限运行角色与本地事务。
-- 本文件不冒充正式空库初始化入口：dashu-ai-services 仓与统一 database/ 根 <库名>.sql 正式入口、13 份基线名、check_layout.py 登记与跨仓改造清单均已废弃；不设 candidate/、_review/ 或评审索引，不另写第二套基线；DBA 授权、回填、双读、角色重授与正式空库初始化均不在本文件内执行。
-- 只读事实线索：internal/directorycheckpoint/001_checkpoint.sql、runner.go、source.go、internal/pgstore/binding_sync.go、binding_management.go、internal/identity/binding_sync.go 及同域测试；仅作事实线索与差异登记，绝不反推为规范，不照抄 001_checkpoint.sql 的历史结构当目标基线。
-- 本文件只含首版 8 张表；候选（目录别名映射、漏送补偿队列、域内事务发件箱）默认关闭，不进入基线、不启用；严格不建身份凭据／令牌／一次性码、会话与委托、identity_auth 18 张表镜像、审批／权限／任务／计量／成果跨域镜像、企业目录完整副本与员工敏感全文、厂商原始报文、全局事件收件箱、逐接口命令表与第二套基线。
-- 本文件内全部对象限于 employee_org_sync 单库 Schema，不引用 identity_auth 任何表，无跨库外键、JOIN、共享写账号或分布式事务；域外标识只存稳定引用并由权威 API 在线校验，外部调用在本地事务外。
-- 每个逻辑库独立执行；独立库、所有者、连接、最小权限运行角色与迁移角色分离由 DBA 按白名单配置；仅用于结构评审，不执行历史迁移、回填或上线门禁动作。

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

CREATE SCHEMA employee_org_sync;

REVOKE ALL ON SCHEMA employee_org_sync FROM PUBLIC;

SET default_tablespace = '';
SET default_table_access_method = heap;

-- A · 员工组织关系同步检查点与发布世代 -----------------------------------------------

CREATE TABLE employee_org_sync.delivery_checkpoints (
    -- 可信租户标识，与环境和连接构成员工组织关系同步作用域；取值：1–160 字符，必填，由受信服务上下文给出，不接受报文自报租户。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用，隔离不同环境的检查点与凭据；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 已登记的目录同步连接稳定标识，一个连接一条当前水位；取值：1–160 字符，必填，由可信连接登记表校验，不是外部主体键。
    connection_id varchar(160) NOT NULL,
    -- 检查点世代，比较并推进（compare-and-advance）条件写依据，防止陈旧确认覆盖已提交进度；取值：正整数，从 1 起单调递增，0 不作世代，必填，由应用用当前世代作更新条件。
    checkpoint_generation bigint NOT NULL,
    -- 最后确认的权威日志序号（水位），权威日志位置不是按员工的来源修订；取值：正整数（单位：序号），必填，仅由确认回执推进，提交结果未知时须重新读取权威头，不重发旧确认。
    last_confirmed_position bigint NOT NULL,
    -- 当前确认头摘要，用于精确复核与漏送／跳号对账；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填，服务端按规范化字节生成，不存原始报文。
    head_digest varchar(71) NOT NULL,
    -- 检查点状态与迁移；取值：ACTIVE（可继续投放）或 BLOCKED（日志缺口／乱序／核对失败后阻断），必填，仅 ACTIVE→BLOCKED 单向，阻断后须由责任域诊断并新开世代，不在原行复活。
    state text DEFAULT 'ACTIVE' NOT NULL,
    -- 阻断理由的脱敏编码，用于告警与补偿查证；取值：文本，可空，state 为 BLOCKED 时必填且非空、为 ACTIVE 时必须为空，具体取值由目录权威契约校验，不写原始错误正文。
    block_reason text,
    -- 最后确认时点，用于新鲜度与恢复对账；取值：UTC timestamptz，必填，仅由确认回执写入，不以伪造日期代替未知。
    confirmed_at timestamptz NOT NULL,
    -- 事实登记时点，与业务时点分开；取值：UTC timestamptz，默认 now()，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_delivery_checkpoints_scope PRIMARY KEY (tenant_id, environment_ref, connection_id),
    CONSTRAINT ck_delivery_checkpoints_tenant_id CHECK (tenant_id <> ''),
    CONSTRAINT ck_delivery_checkpoints_environment_ref CHECK (environment_ref <> ''),
    CONSTRAINT ck_delivery_checkpoints_connection_id CHECK (connection_id <> ''),
    CONSTRAINT ck_delivery_checkpoints_generation CHECK (checkpoint_generation >= 1),
    CONSTRAINT ck_delivery_checkpoints_position CHECK (last_confirmed_position > 0),
    CONSTRAINT ck_delivery_checkpoints_head_digest CHECK (head_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_delivery_checkpoints_state CHECK (state IN ('ACTIVE', 'BLOCKED')),
    CONSTRAINT ck_delivery_checkpoints_block_reason CHECK (
        (state = 'ACTIVE' AND block_reason IS NULL)
        OR (state = 'BLOCKED' AND block_reason IS NOT NULL AND length(block_reason) > 0)
    )
);

COMMENT ON TABLE employee_org_sync.delivery_checkpoints IS '员工组织关系同步侧拥有的检查点／水位与世代；比较并推进条件写、缺口与乱序阻断，不存员工快照、不充当身份权威';

CREATE INDEX idx_delivery_checkpoints_state
    ON employee_org_sync.delivery_checkpoints (state, confirmed_at);

CREATE TABLE employee_org_sync.delivery_generations (
    -- 可信租户标识，与环境和连接构成作用域组合外键；取值：1–160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用，与租户和连接共同限定投放代次；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 已登记的目录同步连接稳定标识；取值：1–160 字符，必填，作用域引用 delivery_checkpoints。
    connection_id varchar(160) NOT NULL,
    -- 发布代次，权威源为每个连接单调推进，不能以到达时间替代；取值：正整数，0 不作世代，必填，与 sequence_no 联合定位一代次内的一次投放。
    generation_no bigint NOT NULL,
    -- 代次内投放序号，用于稳定排序与断点续投；取值：正整数（单位：序号），必填，同一代次内不重复，不承诺跨连接全局有序。
    sequence_no bigint NOT NULL,
    -- 本代次覆盖的权威日志起始序号（左闭）；取值：正整数（单位：序号），必填，不得大于 position_through。
    position_from bigint NOT NULL,
    -- 本代次覆盖的权威日志结束序号（右闭）；取值：正整数（单位：序号），必填，漏送或跳号须先核对权威快照，不以空串或零值补缺。
    position_through bigint NOT NULL,
    -- 目录权威来源稳定引用，用于读回与对账；取值：1–512 字符，必填，域外事实由权威 API 在线校验，不存厂商原始报文。
    source_ref varchar(512) NOT NULL,
    -- 本代次规范化输入摘要，用于同参重放与证据复核；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    source_digest varchar(71) NOT NULL,
    -- 发布状态与迁移；取值：OPEN（已发布待确认）、CONFIRMED（确认完成）、ABANDONED（核对失败放弃），默认 OPEN，必填，仅 OPEN→CONFIRMED／ABANDONED 一次性迁移，终态不改写、不重激活。
    state text DEFAULT 'OPEN' NOT NULL,
    -- 发布时点，用于有效期与新鲜度判定；取值：UTC timestamptz，必填，由服务端权威时钟写入。
    published_at timestamptz NOT NULL,
    -- 有效期截止，超过后受影响敏感操作失败关闭；取值：UTC timestamptz，必填，须大于 published_at，最大允许延迟／窗口由目录权威契约按逐连接定版，DDL 不冻结数值。
    expires_at timestamptz NOT NULL,
    -- 确认或放弃时点；取值：UTC timestamptz，可空，state 为 CONFIRMED／ABANDONED 时必填，为 OPEN 时必须为空，由业务契约校验。
    confirmed_at timestamptz,
    -- 事实登记时点，用于稳定排序；取值：UTC timestamptz，默认 now()，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_delivery_generations_scope PRIMARY KEY (tenant_id, environment_ref, connection_id, generation_no, sequence_no),
    CONSTRAINT uk_delivery_generations_source UNIQUE (tenant_id, environment_ref, connection_id, source_ref),
    CONSTRAINT ck_delivery_generations_scope_ids CHECK (tenant_id <> '' AND environment_ref <> '' AND connection_id <> ''),
    CONSTRAINT ck_delivery_generations_generation CHECK (generation_no >= 1),
    CONSTRAINT ck_delivery_generations_sequence CHECK (sequence_no >= 1),
    CONSTRAINT ck_delivery_generations_interval CHECK (position_from > 0 AND position_through >= position_from),
    CONSTRAINT ck_delivery_generations_source_ref CHECK (source_ref <> ''),
    CONSTRAINT ck_delivery_generations_digest CHECK (source_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_delivery_generations_state CHECK (state IN ('OPEN', 'CONFIRMED', 'ABANDONED')),
    CONSTRAINT ck_delivery_generations_expires CHECK (expires_at > published_at),
    CONSTRAINT ck_delivery_generations_confirmed CHECK (
        (state = 'OPEN' AND confirmed_at IS NULL)
        OR (state IN ('CONFIRMED', 'ABANDONED') AND confirmed_at IS NOT NULL)
    ),
    -- 作用域组合外键兜底：一代次必须绑定同租户、同环境、同连接的现有检查点。
    CONSTRAINT fk_delivery_generations_checkpoint FOREIGN KEY (tenant_id, environment_ref, connection_id)
        REFERENCES employee_org_sync.delivery_checkpoints (tenant_id, environment_ref, connection_id)
);

COMMENT ON TABLE employee_org_sync.delivery_generations IS '员工组织关系同步侧拥有的发布代次与序号覆盖；OPEN/CONFIRMED/ABANDONED 一次性迁移、有效期与权威来源引用，不承诺全局顺序';

CREATE INDEX idx_delivery_generations_open
    ON employee_org_sync.delivery_generations (tenant_id, environment_ref, state, expires_at)
    WHERE state = 'OPEN';

-- B · 员工与组织绑定同步事实（最小投影，不替代权威） ---------------------------

CREATE TABLE employee_org_sync.employee_binding_anchors (
    -- 可信租户标识，与环境和连接构成作用域；取值：1–160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 已登记的目录同步连接稳定标识；取值：1–160 字符，必填，作用域引用 delivery_checkpoints。
    connection_id varchar(160) NOT NULL,
    -- 外部身份主体标识（来源键，不是员工键），同一映射不能指向两个员工；取值：1–160 字符，必填，禁止按姓名、邮箱、手机号合并。
    provider_subject_id varchar(160) NOT NULL,
    -- 权威目录稳定成员键引用，跨应用并发首次建档只产生一个主体；取值：1–512 字符，必填，只存稳定引用并由权威 API 在线校验，不存目录正文。
    directory_member_ref varchar(512) NOT NULL,
    -- 稳定内部员工标识引用，只作一致性断言与稳定引用；取值：1–160 字符，必填，锚点一经登记不可随纠正改写、目录同步不得自动换绑，恢复须由单独授权命令建立新有效事实。
    employee_id varchar(160) NOT NULL,
    -- 登记锚点时的权威来源修订，用于与同步事实一致校验；取值：正整数，必填，0 不作有效修订。
    source_revision bigint NOT NULL,
    -- 锚点登记时点；取值：UTC timestamptz，默认 now()，必填，不随快照重放改写。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_employee_binding_anchors_scope PRIMARY KEY (tenant_id, environment_ref, connection_id, provider_subject_id),
    CONSTRAINT uk_employee_binding_anchors_member UNIQUE (tenant_id, environment_ref, connection_id, directory_member_ref),
    CONSTRAINT uk_employee_binding_anchors_subject_employee UNIQUE (tenant_id, environment_ref, connection_id, provider_subject_id, employee_id),
    CONSTRAINT ck_employee_binding_anchors_scope_ids CHECK (tenant_id <> '' AND environment_ref <> '' AND connection_id <> ''),
    CONSTRAINT ck_employee_binding_anchors_refs CHECK (provider_subject_id <> '' AND directory_member_ref <> '' AND employee_id <> ''),
    CONSTRAINT ck_employee_binding_anchors_revision CHECK (source_revision >= 1),
    -- 作用域组合外键兜底：锚点必须落在同租户、同环境、同连接的现有检查点内。
    CONSTRAINT fk_employee_binding_anchors_checkpoint FOREIGN KEY (tenant_id, environment_ref, connection_id)
        REFERENCES employee_org_sync.delivery_checkpoints (tenant_id, environment_ref, connection_id)
);

COMMENT ON TABLE employee_org_sync.employee_binding_anchors IS '员工组织关系同步侧拥有的稳定来源键到内部员工的不可变锚点；一来源键一员工、一成员键一主体，不建 identity_auth 跨库外键、不存员工敏感全文';

CREATE TABLE employee_org_sync.employee_binding_facts (
    -- 可信租户标识，与环境和连接构成作用域；取值：1–160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 已登记的目录同步连接稳定标识，租户／环境／提供方／应用由可信连接确定；取值：1–160 字符，必填。
    connection_id varchar(160) NOT NULL,
    -- 外部身份主体标识（来源键，不是员工键），禁止按姓名、邮箱、手机号合并；取值：1–160 字符，必填，由目录权威契约校验。
    provider_subject_id varchar(160) NOT NULL,
    -- 权威目录稳定成员键引用，企业请求的目标增量口径；取值：1–512 字符，必填，只存稳定引用、由权威 API 在线校验，不存组织目录正文。
    directory_member_ref varchar(512) NOT NULL,
    -- 稳定内部员工标识引用，跨域归因唯一口径；取值：1–160 字符，必填，仅作一致性断言与稳定引用，不建 identity_auth 跨库外键、不写身份主库、不自动换绑。
    employee_id varchar(160) NOT NULL,
    -- 所属发布代次；取值：正整数，必填，作用域引用 delivery_generations，0 不作世代。
    generation_no bigint NOT NULL,
    -- 所属代次内序号；取值：正整数（单位：序号），必填，与代次共同绑定权威日志位置。
    sequence_no bigint NOT NULL,
    -- 权威源为每个绑定单调推进的来源修订，是排序与去重坐标不是客户端编辑前置条件；取值：正整数，必填，旧版本拒绝、同版本异参拒绝，不延长核验时限。
    source_revision bigint NOT NULL,
    -- 当前连接的绑定是否有效，只表示本连接绑定状态，不是员工状态写接口；取值：true 或 false，必填，布尔不用于表达「未知」，状态未知失败关闭且不以旧正向权限放行。
    active boolean NOT NULL,
    -- 核验有效期截止（UTC 时点）；取值：UTC timestamptz，必填，须大于 occurred_at，试点最多 15 分钟且窗口按逐连接定版，由目录同步契约校验，到期须更新在线拒绝事实。
    verified_until timestamptz NOT NULL,
    -- 规范化快照摘要，用于同键同参回原事实与证据复核；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填，服务端秘密保护的规范化摘要，不保存可离线猜测的裸摘要或厂商原文。
    snapshot_digest varchar(71) NOT NULL,
    -- 同步状态与迁移；取值：OBSERVED（已观察待应用）、APPLIED（回执匹配已应用）、REJECTED（映射冲突或版本冲突被拒），默认 OBSERVED，必填，仅 OBSERVED→APPLIED／REJECTED 一次性，结果未知不写终态、按原坐标查证。
    sync_state text DEFAULT 'OBSERVED' NOT NULL,
    -- 来源稳定引用，用于来源与版本一致校验；取值：1–512 字符，必填，域外事实由权威 API 在线校验。
    source_ref varchar(512) NOT NULL,
    -- 源事件业务发生时点；取值：UTC timestamptz，必填，按权威源时点记录，不以到达时间替代。
    occurred_at timestamptz NOT NULL,
    -- 事实登记时点，与业务时点分开；取值：UTC timestamptz，默认 now()，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_employee_binding_facts_scope PRIMARY KEY (tenant_id, environment_ref, connection_id, provider_subject_id, source_revision),
    CONSTRAINT uk_employee_binding_facts_subject_employee UNIQUE (tenant_id, environment_ref, connection_id, provider_subject_id, employee_id),
    CONSTRAINT uk_employee_binding_facts_generation UNIQUE (tenant_id, environment_ref, connection_id, generation_no, sequence_no, provider_subject_id),
    CONSTRAINT ck_employee_binding_facts_scope_ids CHECK (tenant_id <> '' AND environment_ref <> '' AND connection_id <> ''),
    CONSTRAINT ck_employee_binding_facts_subject CHECK (provider_subject_id <> ''),
    CONSTRAINT ck_employee_binding_facts_member_ref CHECK (directory_member_ref <> ''),
    CONSTRAINT ck_employee_binding_facts_employee CHECK (employee_id <> ''),
    CONSTRAINT ck_employee_binding_facts_revision CHECK (source_revision >= 1),
    CONSTRAINT ck_employee_binding_facts_generation CHECK (generation_no >= 1 AND sequence_no >= 1),
    CONSTRAINT ck_employee_binding_facts_verified_until CHECK (verified_until > occurred_at),
    CONSTRAINT ck_employee_binding_facts_digest CHECK (snapshot_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_employee_binding_facts_state CHECK (sync_state IN ('OBSERVED', 'APPLIED', 'REJECTED')),
    CONSTRAINT ck_employee_binding_facts_source_ref CHECK (source_ref <> ''),
    -- 作用域组合外键兜底：绑定事实必须落在同租户、同环境、同连接的已发布代次内。
    CONSTRAINT fk_employee_binding_facts_generation FOREIGN KEY (tenant_id, environment_ref, connection_id, generation_no, sequence_no)
        REFERENCES employee_org_sync.delivery_generations (tenant_id, environment_ref, connection_id, generation_no, sequence_no),
    -- 作用域组合外键兜底：同一来源键的同步事实不得指向锚点之外的员工，防止快照重放换绑。
    CONSTRAINT fk_employee_binding_facts_anchor FOREIGN KEY (tenant_id, environment_ref, connection_id, provider_subject_id, employee_id)
        REFERENCES employee_org_sync.employee_binding_anchors (tenant_id, environment_ref, connection_id, provider_subject_id, employee_id)
);

COMMENT ON TABLE employee_org_sync.employee_binding_facts IS '员工组织关系同步侧拥有的员工绑定同步最小投影；只存稳定引用、来源修订、有效期与摘要，不存员工敏感全文，不替代 identity_auth 权威且不用于实时验权';

CREATE INDEX idx_employee_binding_facts_pending
    ON employee_org_sync.employee_binding_facts (tenant_id, environment_ref, sync_state, occurred_at);

CREATE TABLE employee_org_sync.organization_relation_facts (
    -- 可信租户标识，与环境和连接构成作用域；取值：1–160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 已登记的目录同步连接稳定标识；取值：1–160 字符，必填。
    connection_id varchar(160) NOT NULL,
    -- 权威目录稳定成员键引用，组织关系的最小投影锚点；取值：1–512 字符，必填，只存稳定引用并由权威 API 在线校验，不存部门权限或源目录正文。
    directory_member_ref varchar(512) NOT NULL,
    -- 权威组织单元稳定引用，调岗由权限域基于当前目录重新判定；取值：1–512 字符，必填，不复制企业目录完整副本。
    org_unit_ref varchar(512) NOT NULL,
    -- 成员关系类型，仅用于关系与撤权传播判定；取值：MEMBER_OF 或 MANAGER_OF，必填，不承载角色、业务授权或权限变更事实。
    relation_kind text NOT NULL,
    -- 所属发布代次；取值：正整数，必填，0 不作世代。
    generation_no bigint NOT NULL,
    -- 所属代次内序号；取值：正整数（单位：序号），必填，与代次共同绑定权威日志位置。
    sequence_no bigint NOT NULL,
    -- 权威源单调推进的来源修订；取值：正整数，必填，漏送／跳号须先核对权威快照，不得自动归并多目录。
    source_revision bigint NOT NULL,
    -- 当前关系是否有效；取值：true 或 false，必填，布尔不用于表达「未知」，目录不可核验时失败关闭。
    active boolean NOT NULL,
    -- 规范化关系摘要，用于同参重放与证据复核；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填。
    relation_digest varchar(71) NOT NULL,
    -- 关系状态与迁移；取值：OBSERVED、APPLIED、RETRACTED（撤回传播完成），默认 OBSERVED，必填，仅 OBSERVED→APPLIED／RETRACTED 一次性，重复或迟到事件不回退权威终态。
    relation_state text DEFAULT 'OBSERVED' NOT NULL,
    -- 源事件业务发生时点；取值：UTC timestamptz，必填，按权威源时点记录。
    occurred_at timestamptz NOT NULL,
    -- 事实登记时点，与业务时点分开；取值：UTC timestamptz，默认 now()，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_organization_relation_facts_scope PRIMARY KEY (tenant_id, environment_ref, connection_id, directory_member_ref, org_unit_ref, source_revision),
    CONSTRAINT uk_organization_relation_facts_generation UNIQUE (tenant_id, environment_ref, connection_id, generation_no, sequence_no, directory_member_ref, org_unit_ref),
    CONSTRAINT ck_organization_relation_facts_scope_ids CHECK (tenant_id <> '' AND environment_ref <> '' AND connection_id <> ''),
    CONSTRAINT ck_organization_relation_facts_refs CHECK (directory_member_ref <> '' AND org_unit_ref <> ''),
    CONSTRAINT ck_organization_relation_facts_kind CHECK (relation_kind IN ('MEMBER_OF', 'MANAGER_OF')),
    CONSTRAINT ck_organization_relation_facts_generation CHECK (generation_no >= 1 AND sequence_no >= 1),
    CONSTRAINT ck_organization_relation_facts_revision CHECK (source_revision >= 1),
    CONSTRAINT ck_organization_relation_facts_digest CHECK (relation_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_organization_relation_facts_state CHECK (relation_state IN ('OBSERVED', 'APPLIED', 'RETRACTED')),
    -- 作用域组合外键兜底：组织关系事实必须落在同作用域的已发布代次内。
    CONSTRAINT fk_organization_relation_facts_generation FOREIGN KEY (tenant_id, environment_ref, connection_id, generation_no, sequence_no)
        REFERENCES employee_org_sync.delivery_generations (tenant_id, environment_ref, connection_id, generation_no, sequence_no)
);

COMMENT ON TABLE employee_org_sync.organization_relation_facts IS '员工组织关系同步侧拥有的组织成员关系最小投影；只存稳定引用、关系类型与修订，用于撤权／调岗传播对账，不建企业目录副本或部门权限镜像';

CREATE INDEX idx_organization_relation_facts_member
    ON employee_org_sync.organization_relation_facts (tenant_id, environment_ref, directory_member_ref, source_revision);

-- C · 稳定命令去重与持久回执 -------------------------------------------------

CREATE TABLE employee_org_sync.delivery_command_receipts (
    -- 可信租户标识，与环境和操作构成幂等作用域；取值：1–160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用，幂等键不跨环境复用；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 稳定操作名，用于隔离不同命令的幂等键域；取值：1–128 字符，必填，由业务契约校验（如目录快照同步、撤权传播），不按接口数量扩表、不新增自造操作码。
    operation varchar(128) NOT NULL,
    -- 稳定操作 ID／幂等键，绑定租户、环境、调用方、操作及规范化业务参数；取值：1–160 字符，必填，同键同参返原回执、同键异参拒绝、未知按原键查证，不换键重做。
    operation_id varchar(160) NOT NULL,
    -- 规范化请求摘要，服务端秘密保护；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填，由服务端按规范化字节生成，不保存口令或原始报文裸摘要。
    request_digest varchar(71) NOT NULL,
    -- 回执状态与迁移；取值：ACCEPTED（已受理待终局）、APPLIED（已应用）、REJECTED（同键异参或作用域冲突）、UNKNOWN（提交结果未知待查证），默认 ACCEPTED，必填，仅 ACCEPTED→APPLIED／REJECTED／UNKNOWN 一次性，UNKNOWN 须按原键查证，不改写终态。
    receipt_state text DEFAULT 'ACCEPTED' NOT NULL,
    -- 脱敏结论编码，用于排障且不泄露对象存在；取值：文本，可空，APPLIED／REJECTED 时必填且非空、ACCEPTED／UNKNOWN 时必须为空，具体码值由平台统一错误码规范与业务契约校验。
    response_code text,
    -- 持久回执稳定引用，用于重放返回原结果；取值：1–512 字符，可空，APPLIED／REJECTED 时必填且非空、ACCEPTED／UNKNOWN 时必须为空，由业务契约校验，回执不延长任何凭证有效期。
    receipt_ref varchar(512),
    -- 该命令对应的权威来源修订，用于回执与快照一致校验；取值：正整数，必填，0 不作有效修订。
    source_revision bigint NOT NULL,
    -- 命令业务发生时点；取值：UTC timestamptz，必填，按权威源时点记录。
    occurred_at timestamptz NOT NULL,
    -- 回执登记时点；取值：UTC timestamptz，默认 now()，必填，重复重放不改写。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    -- 幂等记录有效期／保留窗口截止；取值：UTC timestamptz，必填，须大于 recorded_at 且覆盖最长重试窗口，具体时长为「建议／待签认」由业务契约定版，DDL 不冻结数值；清理前不得删除仍会使历史写重新取得准入的去重围栏。
    expires_at timestamptz NOT NULL,
    CONSTRAINT pk_delivery_command_receipts_scope PRIMARY KEY (tenant_id, environment_ref, operation, operation_id),
    CONSTRAINT ck_delivery_command_receipts_scope_ids CHECK (tenant_id <> '' AND environment_ref <> ''),
    CONSTRAINT ck_delivery_command_receipts_operation CHECK (operation <> ''),
    CONSTRAINT ck_delivery_command_receipts_operation_id CHECK (operation_id <> ''),
    CONSTRAINT ck_delivery_command_receipts_digest CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_delivery_command_receipts_state CHECK (receipt_state IN ('ACCEPTED', 'APPLIED', 'REJECTED', 'UNKNOWN')),
    CONSTRAINT ck_delivery_command_receipts_terminal CHECK (
        (receipt_state IN ('ACCEPTED', 'UNKNOWN') AND response_code IS NULL AND receipt_ref IS NULL)
        OR (receipt_state IN ('APPLIED', 'REJECTED') AND response_code IS NOT NULL AND receipt_ref IS NOT NULL
            AND length(response_code) > 0 AND length(receipt_ref) > 0)
    ),
    CONSTRAINT ck_delivery_command_receipts_revision CHECK (source_revision >= 1),
    CONSTRAINT ck_delivery_command_receipts_expires CHECK (expires_at > recorded_at)
);

COMMENT ON TABLE employee_org_sync.delivery_command_receipts IS '员工组织关系同步侧拥有的稳定命令去重与持久回执；同键同参返原回执、同键异参拒绝、未知按原键查证，不存凭据、令牌或厂商原文';

CREATE INDEX idx_delivery_command_receipts_expires
    ON employee_org_sync.delivery_command_receipts (expires_at, recorded_at);

-- D · 撤权／传播水位与来源引用时点 -------------------------------------------

CREATE TABLE employee_org_sync.revocation_propagation (
    -- 可信租户标识，与环境和撤权引用构成作用域；取值：1–160 字符，必填，由受信服务上下文给出，跨租户不可披露。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 身份域权威撤权事实的稳定引用，权威提交在 identity_auth、在线生效证明不由本表替代；取值：1–512 字符，必填，域外事实由权威 API 在线校验，不建跨库外键。
    revocation_ref varchar(512) NOT NULL,
    -- 撤权目标类型，与身份 API §4.1 目标枚举对齐；取值：binding、session、employee 或 delegation，必填，不得仅凭租户级许可撤销任意目标。
    target_kind text NOT NULL,
    -- 撤权目标稳定标识，须与目标类型、原因和证据引用的作用域同时匹配；取值：1–160 字符，必填。
    target_id varchar(160) NOT NULL,
    -- 撤权原因枚举，与身份 API §4.1 对齐；取值：source_unlinked、employee_disabled、device_unmanaged、manual_security 或 delegation_invalidated，必填。
    reason text NOT NULL,
    -- 权威事项／事件／审计证据引用，不能是未校验的源 payload；取值：1–512 字符，必填，由专用授权器与权威 API 校验。
    evidence_ref varchar(512) NOT NULL,
    -- 触发本传播的权威来源修订；取值：正整数，必填，0 不作有效修订，旧事实不覆盖新代次。
    source_revision bigint NOT NULL,
    -- 传播序号，用于水位与乱序对账，不承诺全局顺序；取值：正整数（单位：序号），必填。
    sequence_no bigint NOT NULL,
    -- 传播状态与迁移；取值：PENDING（待传播）、CONFIRMED（权威读回已确认）、FAILED（明确失败）、UNKNOWN（结果未知待查证），默认 PENDING，必填，仅 PENDING→CONFIRMED／FAILED／UNKNOWN 一次性，UNKNOWN 按原引用查证且不与已确认撤权混记。
    propagation_state text DEFAULT 'PENDING' NOT NULL,
    -- 最后确认的传播水位；取值：正整数（单位：序号），可空，仅 CONFIRMED 时必填，其余状态必须为空，不以零值代替未知水位。
    last_confirmed_position bigint,
    -- 权威撤权提交时点，用于「源变化发现时延」与「平台提交后生效」两条独立指标取证；取值：UTC timestamptz，必填。
    committed_at timestamptz NOT NULL,
    -- 传播确认时点；取值：UTC timestamptz，可空，仅 CONFIRMED 时必填，其余状态必须为空，由业务契约校验。
    confirmed_at timestamptz,
    -- 传播新鲜度有效期截止，过期且不可核验时受影响敏感操作拒绝放行；取值：UTC timestamptz，必填，须大于 committed_at，窗口按逐连接定版，DDL 不冻结数值。
    expires_at timestamptz NOT NULL,
    -- 事实登记时点；取值：UTC timestamptz，默认 now()，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_revocation_propagation_scope PRIMARY KEY (tenant_id, environment_ref, revocation_ref),
    CONSTRAINT uk_revocation_propagation_sequence UNIQUE (tenant_id, environment_ref, target_kind, target_id, sequence_no),
    CONSTRAINT ck_revocation_propagation_scope_ids CHECK (tenant_id <> '' AND environment_ref <> ''),
    CONSTRAINT ck_revocation_propagation_refs CHECK (revocation_ref <> '' AND target_id <> '' AND evidence_ref <> ''),
    CONSTRAINT ck_revocation_propagation_target_kind CHECK (target_kind IN ('binding', 'session', 'employee', 'delegation')),
    CONSTRAINT ck_revocation_propagation_reason CHECK (reason IN ('source_unlinked', 'employee_disabled', 'device_unmanaged', 'manual_security', 'delegation_invalidated')),
    CONSTRAINT ck_revocation_propagation_revision CHECK (source_revision >= 1 AND sequence_no >= 1),
    CONSTRAINT ck_revocation_propagation_state CHECK (propagation_state IN ('PENDING', 'CONFIRMED', 'FAILED', 'UNKNOWN')),
    CONSTRAINT ck_revocation_propagation_watermark CHECK (
        (propagation_state = 'CONFIRMED' AND last_confirmed_position IS NOT NULL AND last_confirmed_position > 0 AND confirmed_at IS NOT NULL)
        OR (propagation_state <> 'CONFIRMED' AND last_confirmed_position IS NULL AND confirmed_at IS NULL)
    ),
    CONSTRAINT ck_revocation_propagation_expires CHECK (expires_at > committed_at)
);

COMMENT ON TABLE employee_org_sync.revocation_propagation IS '员工组织关系同步侧拥有的撤权传播水位与在线拒绝事实对账；权威撤权事实属 identity_auth，异步通知只用于在途取消、对账和审计';

CREATE INDEX idx_revocation_propagation_pending
    ON employee_org_sync.revocation_propagation (tenant_id, environment_ref, propagation_state, committed_at);

CREATE TABLE employee_org_sync.delivery_source_refs (
    -- 可信租户标识，与环境和连接构成作用域；取值：1–160 字符，必填，由受信服务上下文给出。
    tenant_id varchar(160) NOT NULL,
    -- 可信部署环境引用；取值：1–256 字符，必填，由受信服务上下文给出。
    environment_ref varchar(256) NOT NULL,
    -- 已登记的目录同步连接稳定标识；取值：1–160 字符，必填，作用域引用 delivery_checkpoints 与 delivery_generations。
    connection_id varchar(160) NOT NULL,
    -- 目录权威来源稳定引用，用于来源与版本一致校验及重建；取值：1–512 字符，必填，域外事实由权威 API 在线校验，不存厂商原始报文或验签原始字节。
    source_ref varchar(512) NOT NULL,
    -- 来源类型，用于区分权威快照、权威日志与权威读回；取值：DIRECTORY_SNAPSHOT、DIRECTORY_JOURNAL 或 AUTHORITY_READBACK，必填，不新增自造事件类型。
    source_kind text NOT NULL,
    -- 规范化来源摘要，用于证据复核与重建；取值：sha256: 加 64 位小写十六进制，共 71 字符，必填，与内容摘要不互代。
    source_digest varchar(71) NOT NULL,
    -- 所属发布代次；取值：正整数，必填，0 不作世代，作用域引用 delivery_generations。
    generation_no bigint NOT NULL,
    -- 来源序号，由权威源单调推进，不能以到达时间替代；取值：正整数（单位：序号），必填，漏送、跳号或来源切换须先核对权威快照。
    sequence_no bigint NOT NULL,
    -- 源事件业务发生时点，接口统一 UTC；取值：UTC timestamptz，必填，异步另开 Trace 时按 Span Link 关联，不用它授权。
    occurred_at timestamptz NOT NULL,
    -- 核验新鲜度有效期截止；取值：UTC timestamptz，必填，须大于 occurred_at，最大允许延迟由目录权威契约按逐连接定版，DDL 不冻结数值。
    verified_until timestamptz NOT NULL,
    -- 新鲜度状态与迁移；取值：FRESH（可核验）、STALE（超期不可核验）、UNKNOWN（依赖不可核验失败关闭），默认 FRESH，必填，仅 FRESH→STALE 单向，UNKNOWN 不与 FRESH／STALE 混记，不以本地冗余副本冒充真相。
    freshness_state text DEFAULT 'FRESH' NOT NULL,
    -- 事实登记时点，与业务时点分开；取值：UTC timestamptz，默认 now()，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_delivery_source_refs_scope PRIMARY KEY (tenant_id, environment_ref, connection_id, source_ref),
    CONSTRAINT uk_delivery_source_refs_sequence UNIQUE (tenant_id, environment_ref, connection_id, generation_no, sequence_no),
    CONSTRAINT ck_delivery_source_refs_scope_ids CHECK (tenant_id <> '' AND environment_ref <> '' AND connection_id <> ''),
    CONSTRAINT ck_delivery_source_refs_source_ref CHECK (source_ref <> ''),
    CONSTRAINT ck_delivery_source_refs_kind CHECK (source_kind IN ('DIRECTORY_SNAPSHOT', 'DIRECTORY_JOURNAL', 'AUTHORITY_READBACK')),
    CONSTRAINT ck_delivery_source_refs_digest CHECK (source_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT ck_delivery_source_refs_generation CHECK (generation_no >= 1 AND sequence_no >= 1),
    CONSTRAINT ck_delivery_source_refs_verified_until CHECK (verified_until > occurred_at),
    CONSTRAINT ck_delivery_source_refs_freshness CHECK (freshness_state IN ('FRESH', 'STALE', 'UNKNOWN')),
    -- 作用域组合外键兜底：来源引用必须落在同租户、同环境、同连接的已发布代次与检查点内。
    CONSTRAINT fk_delivery_source_refs_generation FOREIGN KEY (tenant_id, environment_ref, connection_id, generation_no, sequence_no)
        REFERENCES employee_org_sync.delivery_generations (tenant_id, environment_ref, connection_id, generation_no, sequence_no),
    CONSTRAINT fk_delivery_source_refs_checkpoint FOREIGN KEY (tenant_id, environment_ref, connection_id)
        REFERENCES employee_org_sync.delivery_checkpoints (tenant_id, environment_ref, connection_id)
);

COMMENT ON TABLE employee_org_sync.delivery_source_refs IS '员工组织关系同步侧拥有的权威来源引用、序号与 UTC 时点／有效期；登记来源、同步水位、最大允许延迟与重建依据，不存全局事件收件箱或原始报文';

CREATE INDEX idx_delivery_source_refs_freshness
    ON employee_org_sync.delivery_source_refs (tenant_id, environment_ref, freshness_state, verified_until);
