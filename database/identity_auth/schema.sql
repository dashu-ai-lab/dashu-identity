-- 大树身份逻辑库空库基线（评审稿，非冻结）：逻辑库 identity / 库名与 Schema identity_auth。
-- 文件名统一为 schema.sql；代码目录按库名 identity_auth/ 隔离，正式空库基线为 database/dashu-identity/identity/identity_auth.sql。
-- 依据：大树总体技术方案 V3.5 §2/§4.1–4.3/§11、身份认证服务技术方案 V1.0 §2/§3/§5/§6/§6.1、数据库设计规范 V1.1，以及 openspec/changes/identity-db/design.md 的 5 组 18 张目标表裁决。
-- 本文件只含首版空库基线 16 张表；候选 web_sessions、task_login_origins 默认关闭，不进入基线。
-- 每个逻辑库独立执行；角色授权由 grants/ 按需配置。仅用于全新空库，不执行历史迁移、不回填、不启用候选。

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

CREATE SCHEMA identity_auth;

SET default_tablespace = '';
SET default_table_access_method = heap;

-- A · 租户与准入 -------------------------------------------------------------

CREATE TABLE identity_auth.identity_tenants (
    -- 可信部署环境引用，用于环境隔离与作用域组合键；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，用于划分数据与授权边界；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 租户类型，决定认证策略与目录锚点适用范围；取值：personal（默认个人租户）或 enterprise（独立企业租户），必填。
    tenant_kind text NOT NULL,
    -- 租户是否启用，用于准入判定；取值：true 或 false，默认 true，必填。
    enabled boolean DEFAULT true NOT NULL,
    -- 认证策略当前修订，用于事务一致性绑定；取值：正整数，默认 1，必填。
    policy_revision bigint DEFAULT 1 NOT NULL,
    -- 企业租户唯一权威目录命名空间引用，用于稳定成员键解析；取值：不透明字符串，企业租户必填、个人租户必须为空，由准入契约校验。
    directory_namespace text,
    -- 租户开通审核证据引用，用于授权与审计回溯；取值：不透明字符串，可空，由准入契约校验。
    admission_evidence_ref text,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点，列的默认值不负责更新；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_tenants PRIMARY KEY (environment_ref, tenant_id),
    CONSTRAINT ck_identity_tenants_kind CHECK (tenant_kind IN ('personal', 'enterprise')),
    CONSTRAINT ck_identity_tenants_namespace CHECK (
        (tenant_kind = 'enterprise' AND directory_namespace IS NOT NULL)
        OR (tenant_kind = 'personal' AND directory_namespace IS NULL)
    ),
    CONSTRAINT ck_identity_tenants_policy_revision CHECK (policy_revision >= 1)
);

COMMENT ON TABLE identity_auth.identity_tenants IS '身份域拥有的租户与环境准入登记；部署就绪恰有一个启用的默认个人租户由空库初始化核验，不由 DDL 强制存在';

-- 一环境至多一个启用的个人租户；恰一个由初始化证据核验。
CREATE UNIQUE INDEX uk_identity_tenants_personal_enabled
    ON identity_auth.identity_tenants (environment_ref)
    WHERE tenant_kind = 'personal' AND enabled;

CREATE TABLE identity_auth.identity_connections (
    -- 可信部署环境引用，与租户共同构成作用域；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与连接构成作用域；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 连接标识，用于逐连接核验与登录事务绑定；取值：最多 160 字符，必填。
    connection_id varchar(160) NOT NULL,
    -- 身份提供方标识，用于选择适配器；取值：不透明字符串，DDL 未限定枚举，由逐连接准入契约校验，必填。
    provider text NOT NULL,
    -- 提供方侧租户标识，用于外部身份四元组定位；取值：不透明字符串，必填。
    provider_tenant_id text NOT NULL,
    -- 提供方侧应用标识，同企业同提供方多应用各自成行；取值：不透明字符串，必填。
    provider_app_id text NOT NULL,
    -- 已核验的受控回调目的地，桌面仅本机回环、Web 仅精确登记 HTTPS 回调；取值：不透明引用，由逐连接准入契约校验，必填。
    callback_uri_ref text NOT NULL,
    -- 已核验的上游目的地，用于换码路由；取值：不透明引用，由逐连接准入契约校验，必填。
    upstream_endpoint_ref text NOT NULL,
    -- 厂商应用密钥在服务端密钥系统中的引用，不存明文；取值：不透明字符串，必填。
    secret_ref text NOT NULL,
    -- 目录命名空间引用，用于稳定成员键解析；取值：不透明字符串，企业租户必填、个人租户必须为空，由准入契约校验，可空。
    directory_namespace text,
    -- 稳定成员键解析规则引用，不存组织目录正文；取值：不透明字符串，由目录准入契约校验，可空。
    member_key_rule_ref text,
    -- 连接策略当前修订，用于事务一致性绑定；取值：正整数，默认 1，必填。
    policy_revision bigint DEFAULT 1 NOT NULL,
    -- 连接是否启用，停用使原登录事务失效；取值：true 或 false，默认 true，必填。
    enabled boolean DEFAULT true NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_connections PRIMARY KEY (environment_ref, tenant_id, connection_id),
    CONSTRAINT uk_identity_connections_provider_app UNIQUE (environment_ref, tenant_id, provider, provider_tenant_id, provider_app_id),
    CONSTRAINT ck_identity_connections_policy_revision CHECK (policy_revision >= 1),
    CONSTRAINT ck_identity_connections_namespace CHECK (
        (directory_namespace IS NULL AND member_key_rule_ref IS NULL)
        OR (directory_namespace IS NOT NULL AND member_key_rule_ref IS NOT NULL)
    ),
    -- 主键前缀已覆盖引用侧组合键，不重复创建外键引用侧索引。
    CONSTRAINT fk_identity_connections_tenant FOREIGN KEY (environment_ref, tenant_id)
        REFERENCES identity_auth.identity_tenants (environment_ref, tenant_id)
);

COMMENT ON TABLE identity_auth.identity_connections IS '身份域拥有的逐连接准入登记；配置变更授权、版本化、可审计，不按登录方式去重';

-- B · 主体、凭据与绑定 -------------------------------------------------------

CREATE TABLE identity_auth.identity_employees (
    -- 可信部署环境引用，与租户、员工构成稳定主体作用域；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，与员工构成稳定主体作用域；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 稳定内部员工标识，员工统计与跨域归因唯一口径，既有主体不换 ID；取值：最多 160 字符，必填。
    employee_id varchar(160) NOT NULL,
    -- 租户级员工状态，停用撤销已签发内部会话；取值：active 或 suspended，必填。
    employment_state text NOT NULL,
    -- 员工状态单调修订，用于条件写与并发裁决；取值：正整数，默认 1，必填。
    status_revision bigint DEFAULT 1 NOT NULL,
    -- 企业租户权威目录命名空间；取值：不透明字符串，与成员键成对必填或成对为空，个人租户不适用，可空。
    directory_namespace text,
    -- 权威目录稳定成员键，禁止按姓名/邮箱/手机号兜底；取值：不透明字符串，与命名空间成对必填或成对为空，可空。
    directory_member_key text,
    -- 状态变更理由，用于审计回溯；取值：文本，可空，由账号管理契约校验。
    change_reason text,
    -- 状态变更证据引用，用于授权与对账；取值：不透明字符串，可空，由目录核验契约校验。
    evidence_ref text,
    -- 变更操作者引用，由专用授权器返回；取值：不透明字符串，可空，由账号管理契约校验。
    operator_ref text,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_employees PRIMARY KEY (environment_ref, tenant_id, employee_id),
    CONSTRAINT ck_identity_employees_state CHECK (employment_state IN ('active', 'suspended')),
    CONSTRAINT ck_identity_employees_status_revision CHECK (status_revision >= 1),
    -- 禁止半空目录锚点；企业租户必填口径由准入契约与绑定锚点校验，不写成跨表 CHECK。
    CONSTRAINT ck_identity_employees_directory_anchor CHECK (
        (directory_namespace IS NULL AND directory_member_key IS NULL)
        OR (directory_namespace IS NOT NULL AND directory_member_key IS NOT NULL)
    ),
    CONSTRAINT fk_identity_employees_tenant FOREIGN KEY (environment_ref, tenant_id)
        REFERENCES identity_auth.identity_tenants (environment_ref, tenant_id)
);

COMMENT ON TABLE identity_auth.identity_employees IS '身份域拥有的稳定内部员工主体与在职/启用事实；不存部门权限、业务角色或源目录正文';

CREATE UNIQUE INDEX uk_identity_employees_directory_member
    ON identity_auth.identity_employees (environment_ref, tenant_id, directory_namespace, directory_member_key)
    WHERE directory_namespace IS NOT NULL AND directory_member_key IS NOT NULL;

CREATE INDEX idx_identity_employees_tenant
    ON identity_auth.identity_employees (environment_ref, tenant_id);

CREATE TABLE identity_auth.identity_accounts (
    -- 可信部署环境引用，作用域组合外键组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，作用域组合外键组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 稳定内部员工标识，账号归属主体；取值：最多 160 字符，必填。
    employee_id varchar(160) NOT NULL,
    -- 租户内规范化账号标识，用于密码认证定位；取值：文本，DDL 未限定格式，由账号管理契约校验，必填。
    account_name text NOT NULL,
    -- 账号状态，临时登录锁只阻止新认证、不撤销已签发会话；取值：active、locked 或 disabled，必填。
    account_state text NOT NULL,
    -- 权威失败计数，账号行锁串行更新；取值：非负整数，默认 0，必填。
    failed_attempts integer DEFAULT 0 NOT NULL,
    -- 锁定截止时点，接口统一 UTC；取值：timestamptz，未锁定时为空，可空。
    locked_until timestamptz,
    -- 密码代次，用于条件写与并发复核；取值：正整数，默认 1，必填。
    password_generation bigint DEFAULT 1 NOT NULL,
    -- 账号绑定策略修订，用于一致性校验；取值：正整数，默认 1，必填。
    policy_revision bigint DEFAULT 1 NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_accounts PRIMARY KEY (environment_ref, tenant_id, employee_id),
    CONSTRAINT uk_identity_accounts_name UNIQUE (environment_ref, tenant_id, account_name),
    CONSTRAINT ck_identity_accounts_state CHECK (account_state IN ('active', 'locked', 'disabled')),
    CONSTRAINT ck_identity_accounts_failed_attempts CHECK (failed_attempts >= 0),
    CONSTRAINT ck_identity_accounts_password_generation CHECK (password_generation >= 1),
    CONSTRAINT ck_identity_accounts_policy_revision CHECK (policy_revision >= 1),
    -- 主键即引用侧组合键，不重复创建外键引用侧索引。
    CONSTRAINT fk_identity_accounts_employee FOREIGN KEY (environment_ref, tenant_id, employee_id)
        REFERENCES identity_auth.identity_employees (environment_ref, tenant_id, employee_id)
);

COMMENT ON TABLE identity_auth.identity_accounts IS '身份域拥有的内部账号行；权威失败计数与锁定截止留在本表，缓存仅辅助限流';

CREATE TABLE identity_auth.identity_password_credentials (
    -- 可信部署环境引用，作用域组合外键组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，作用域组合外键组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 稳定内部员工标识，凭据归属主体；取值：最多 160 字符，必填。
    employee_id varchar(160) NOT NULL,
    -- 密码代次，旧代次不能恢复；取值：正整数，必填。
    password_generation bigint NOT NULL,
    -- 不可逆密码校验材料，不存明文与可逆密钥；取值：不透明字符串，必填。
    verifier_material text NOT NULL,
    -- 校验算法标识，服务端拒绝未知或非规范值；取值：不透明字符串，DDL 未限定枚举，由密码算法契约校验，必填。
    algorithm_id text NOT NULL,
    -- 校验算法参数快照，边界清晰且有版本；取值：jsonb 对象，大小上限由密码算法契约校验，必填。
    algorithm_params jsonb NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_password_credentials PRIMARY KEY (environment_ref, tenant_id, employee_id, password_generation),
    CONSTRAINT ck_identity_password_credentials_generation CHECK (password_generation >= 1),
    CONSTRAINT ck_identity_password_credentials_algorithm_id CHECK (length(algorithm_id) > 0),
    CONSTRAINT ck_identity_password_credentials_verifier CHECK (length(verifier_material) > 0),
    CONSTRAINT ck_identity_password_credentials_params CHECK (jsonb_typeof(algorithm_params) = 'object'),
    -- 主键即引用侧组合键，不重复创建外键引用侧索引。
    CONSTRAINT fk_identity_password_credentials_account FOREIGN KEY (environment_ref, tenant_id, employee_id)
        REFERENCES identity_auth.identity_accounts (environment_ref, tenant_id, employee_id)
);

COMMENT ON TABLE identity_auth.identity_password_credentials IS '身份域拥有的不可逆密码校验材料与算法参数，按密码代次独立最小权限写入';

CREATE TABLE identity_auth.identity_bindings (
    -- 可信部署环境引用，作用域组合外键组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，作用域组合外键组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 绑定标识，用于解绑与撤权定位；取值：最多 160 字符，必填。
    binding_id varchar(160) NOT NULL,
    -- 稳定内部员工标识，一个员工可有多条来源绑定；取值：最多 160 字符，必填。
    employee_id varchar(160) NOT NULL,
    -- 连接标识，外部身份来源；取值：最多 160 字符，必填。
    connection_id varchar(160) NOT NULL,
    -- 身份提供方标识，外部身份四元组之一；取值：不透明字符串，必填。
    provider text NOT NULL,
    -- 提供方侧租户标识，外部身份四元组之一；取值：不透明字符串，必填。
    provider_tenant_id text NOT NULL,
    -- 提供方侧应用标识，外部身份四元组之一；取值：不透明字符串，必填。
    provider_app_id text NOT NULL,
    -- 提供方侧稳定主体标识，外部身份四元组之一，只作来源键；取值：不透明字符串，必填。
    provider_subject_id text NOT NULL,
    -- 绑定状态，终态不复活；取值：active、suspended 或 unbound，必填。
    binding_state text NOT NULL,
    -- 绑定单调修订，用于条件写与版本竞争；取值：正整数，默认 1，必填。
    binding_revision bigint DEFAULT 1 NOT NULL,
    -- 企业租户目录命名空间锚点；取值：不透明字符串，与成员键成对必填或成对为空，个人租户不适用，可空。
    directory_namespace text,
    -- 权威目录稳定成员键锚点，无稳定锚点时禁止半空值；取值：不透明字符串，与命名空间成对必填或成对为空，可空。
    directory_member_key text,
    -- 绑定审核证据引用，用于授权与对账；取值：不透明字符串，可空，由目录核验契约校验。
    evidence_ref text,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_bindings PRIMARY KEY (environment_ref, tenant_id, binding_id),
    CONSTRAINT uk_identity_bindings_external_quadruple UNIQUE
        (environment_ref, tenant_id, connection_id, provider, provider_tenant_id, provider_app_id, provider_subject_id),
    CONSTRAINT ck_identity_bindings_state CHECK (binding_state IN ('active', 'suspended', 'unbound')),
    CONSTRAINT ck_identity_bindings_revision CHECK (binding_revision >= 1),
    CONSTRAINT ck_identity_bindings_directory_anchor CHECK (
        (directory_namespace IS NULL AND directory_member_key IS NULL)
        OR (directory_namespace IS NOT NULL AND directory_member_key IS NOT NULL)
    ),
    CONSTRAINT fk_identity_bindings_employee FOREIGN KEY (environment_ref, tenant_id, employee_id)
        REFERENCES identity_auth.identity_employees (environment_ref, tenant_id, employee_id),
    CONSTRAINT fk_identity_bindings_connection FOREIGN KEY (environment_ref, tenant_id, connection_id)
        REFERENCES identity_auth.identity_connections (environment_ref, tenant_id, connection_id)
);

COMMENT ON TABLE identity_auth.identity_bindings IS '身份域拥有的外部身份四元组到稳定内部员工的绑定；并发首次登录不创建多份主体、不覆盖旧绑定';

-- 同一外部主体在同一连接下只有一条生效绑定，避免映射指向两个员工。
CREATE UNIQUE INDEX uk_identity_bindings_active_subject
    ON identity_auth.identity_bindings (environment_ref, tenant_id, connection_id, provider_subject_id)
    WHERE binding_state = 'active';

CREATE INDEX idx_identity_bindings_employee
    ON identity_auth.identity_bindings (environment_ref, tenant_id, employee_id, binding_state);

CREATE INDEX idx_identity_bindings_connection
    ON identity_auth.identity_bindings (environment_ref, tenant_id, connection_id, binding_state);

-- C · 登录事务、会话与刷新 ---------------------------------------------------

CREATE TABLE identity_auth.login_transactions (
    -- 登录事务标识，事务到会话唯一依据；取值：UUID，默认生成，必填。
    login_transaction_id uuid DEFAULT gen_random_uuid() NOT NULL,
    -- 可信部署环境引用，作用域组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，作用域组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 连接标识，外部来源登录必填、内部账号登录为空；取值：最多 160 字符，可空，由登录契约校验。
    connection_id varchar(160),
    -- 客户端种类，决定互斥字段集与回调约束；取值：desktop 或 web，必填。
    client_kind text NOT NULL,
    -- 事务状态机状态，按当前状态条件推进；取值：created、callback_processing、ready、exchanged、failed 或 expired，必填。
    transaction_state text NOT NULL,
    -- 认证策略修订或等价一致性标识，用于失效判定；取值：正整数，必填。
    policy_revision bigint NOT NULL,
    -- state 摘要，桌面互斥字段集要求；取值：不透明字符串，desktop 必填、web 必须为空，可空。
    state_digest text,
    -- nonce 摘要，桌面互斥字段集要求；取值：不透明字符串，desktop 必填、web 必须为空，可空。
    nonce_digest text,
    -- PKCE challenge 摘要，桌面互斥字段集要求；取值：不透明字符串，desktop 必填、web 必须为空，可空。
    pkce_challenge_digest text,
    -- 本机回环端口登记，桌面回环约束；取值：1–65535，desktop 必填、web 必须为空，可空。
    loopback_port integer,
    -- Web 事务 Cookie 或原生密钥指纹，Web 互斥字段集要求；取值：不透明字符串，web 必填、desktop 必须为空，可空。
    web_transaction_fingerprint text,
    -- 来源引用，用于排障索引；取值：不透明字符串，可空，由登录契约校验。
    origin_ref text,
    -- 事务过期时点，接口统一 UTC；取值：timestamptz，必填，时长为评审候选值由登录契约校验。
    expires_at timestamptz NOT NULL,
    -- 业务发生时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    occurred_at timestamptz DEFAULT now() NOT NULL,
    -- 事实登记时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_login_transactions PRIMARY KEY (login_transaction_id),
    CONSTRAINT ck_login_transactions_client_kind CHECK (client_kind IN ('desktop', 'web')),
    CONSTRAINT ck_login_transactions_state CHECK
        (transaction_state IN ('created', 'callback_processing', 'ready', 'exchanged', 'failed', 'expired')),
    CONSTRAINT ck_login_transactions_policy_revision CHECK (policy_revision >= 1),
    CONSTRAINT ck_login_transactions_loopback_port CHECK (loopback_port IS NULL OR (loopback_port BETWEEN 1 AND 65535)),
    -- 两种客户端互斥字段集：桌面 state/nonce/PKCE/回环，Web 事务 Cookie 指纹。
    CONSTRAINT ck_login_transactions_client_fields CHECK (
        (client_kind = 'desktop' AND state_digest IS NOT NULL AND nonce_digest IS NOT NULL
            AND pkce_challenge_digest IS NOT NULL AND loopback_port IS NOT NULL
            AND web_transaction_fingerprint IS NULL)
        OR (client_kind = 'web' AND web_transaction_fingerprint IS NOT NULL
            AND state_digest IS NULL AND nonce_digest IS NULL
            AND pkce_challenge_digest IS NULL AND loopback_port IS NULL)
    ),
    CONSTRAINT fk_login_transactions_connection FOREIGN KEY (environment_ref, tenant_id, connection_id)
        REFERENCES identity_auth.identity_connections (environment_ref, tenant_id, connection_id)
);

COMMENT ON TABLE identity_auth.login_transactions IS '身份域拥有的登录事务状态机；桌面与 Web 按 client_kind 共表，重复回调不二次换码或签发';

CREATE INDEX idx_login_transactions_scope
    ON identity_auth.login_transactions (environment_ref, tenant_id, connection_id, transaction_state, expires_at);

CREATE TABLE identity_auth.platform_sessions (
    -- 会话标识，用于续期、退出、清理与委托；取值：UUID，默认生成，必填。
    session_id uuid DEFAULT gen_random_uuid() NOT NULL,
    -- 可信部署环境引用，作用域组合外键组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，作用域组合外键组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 稳定内部员工标识，会话归属主体；取值：最多 160 字符，必填。
    employee_id varchar(160) NOT NULL,
    -- 认证来源种类，决定互斥来源字段；取值：external（外部事务＋连接）或 internal（内部账号＋密码代次），必填。
    auth_source_kind text NOT NULL,
    -- 外部登录事务标识，事务到会话唯一；取值：UUID，external 必填、internal 必须为空，可空。
    login_transaction_id uuid,
    -- 外部连接标识，与登录事务共同表达外部来源；取值：最多 160 字符，external 必填、internal 必须为空，可空。
    connection_id varchar(160),
    -- 内部账号密码代次，只允许指向同租户同员工真实凭据；取值：正整数，internal 必填、external 必须为空，可空。
    password_generation bigint,
    -- 会话代次，用于条件写与轮换；取值：正整数，默认 1，必填。
    session_generation bigint DEFAULT 1 NOT NULL,
    -- 当前截止时点，续期不延长绝对截止；取值：timestamptz，必填，时长为评审候选值由会话契约校验。
    current_deadline timestamptz NOT NULL,
    -- 绝对截止时点，接口统一 UTC；取值：timestamptz，必填，时长为评审候选值由会话契约校验。
    absolute_deadline timestamptz NOT NULL,
    -- 会话状态，终态不恢复；取值：active、revoked 或 expired，必填。
    session_state text NOT NULL,
    -- 设备绑定指纹，用于设备绑定校验；取值：不透明字符串，必填。
    device_fingerprint text NOT NULL,
    -- 密钥指纹，不存令牌正文；取值：不透明字符串，必填。
    key_fingerprint text NOT NULL,
    -- 会话绑定策略修订，用于一致性校验；取值：正整数，必填。
    policy_revision bigint NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_platform_sessions PRIMARY KEY (session_id),
    CONSTRAINT ck_platform_sessions_auth_source_kind CHECK (auth_source_kind IN ('external', 'internal')),
    CONSTRAINT ck_platform_sessions_state CHECK (session_state IN ('active', 'revoked', 'expired')),
    CONSTRAINT ck_platform_sessions_generation CHECK (session_generation >= 1),
    CONSTRAINT ck_platform_sessions_policy_revision CHECK (policy_revision >= 1),
    CONSTRAINT ck_platform_sessions_deadlines CHECK (current_deadline <= absolute_deadline),
    -- 来源互斥：外部事务＋连接，或内部账号＋密码代次；认证来源不可改写。
    CONSTRAINT ck_platform_sessions_source_mutex CHECK (
        (auth_source_kind = 'external' AND login_transaction_id IS NOT NULL AND connection_id IS NOT NULL
            AND password_generation IS NULL)
        OR (auth_source_kind = 'internal' AND password_generation IS NOT NULL
            AND login_transaction_id IS NULL AND connection_id IS NULL)
    ),
    CONSTRAINT fk_platform_sessions_employee FOREIGN KEY (environment_ref, tenant_id, employee_id)
        REFERENCES identity_auth.identity_employees (environment_ref, tenant_id, employee_id),
    CONSTRAINT fk_platform_sessions_login_transaction FOREIGN KEY (login_transaction_id)
        REFERENCES identity_auth.login_transactions (login_transaction_id),
    CONSTRAINT fk_platform_sessions_connection FOREIGN KEY (environment_ref, tenant_id, connection_id)
        REFERENCES identity_auth.identity_connections (environment_ref, tenant_id, connection_id),
    -- 内部来源只允许指向同租户同员工真实账号的密码代次。
    CONSTRAINT fk_platform_sessions_password_credential FOREIGN KEY
        (environment_ref, tenant_id, employee_id, password_generation)
        REFERENCES identity_auth.identity_password_credentials
        (environment_ref, tenant_id, employee_id, password_generation)
);

COMMENT ON TABLE identity_auth.platform_sessions IS '身份域拥有的桌面/控制面平台会话；两种来源互斥，续期、退出、清理、委托与凭据恢复覆盖两条路径';

-- 事务到会话唯一；仅外部来源参与，空值不进入唯一索引。
CREATE UNIQUE INDEX uk_platform_sessions_login_transaction
    ON identity_auth.platform_sessions (login_transaction_id)
    WHERE login_transaction_id IS NOT NULL;

CREATE INDEX idx_platform_sessions_employee
    ON identity_auth.platform_sessions (environment_ref, tenant_id, employee_id, session_state, current_deadline);

CREATE INDEX idx_platform_sessions_internal_credential
    ON identity_auth.platform_sessions (environment_ref, tenant_id, employee_id, password_generation)
    WHERE password_generation IS NOT NULL;

CREATE TABLE identity_auth.refresh_families (
    -- 刷新凭证族标识，每次正式登录独立成族；取值：UUID，必填。
    refresh_family_id uuid NOT NULL,
    -- 凭证族代次，单次原子轮换；取值：正整数，必填。
    generation bigint NOT NULL,
    -- 会话标识，绑定确切会话；取值：UUID，必填。
    session_id uuid NOT NULL,
    -- 仅令牌校验材料，不存令牌正文；取值：不透明字符串，必填。
    token_digest text NOT NULL,
    -- 短窗加密恢复结果，与权威状态分离、过窗清除；取值：不透明字符串，可空，窗口为评审候选值由会话契约校验。
    recovery_envelope text,
    -- 绝对截止时点，重复轮换不延长；取值：timestamptz，必填，时长为评审候选值由会话契约校验。
    absolute_deadline timestamptz NOT NULL,
    -- 凭证族状态，异常复用撤销整族；取值：active、rotated 或 revoked，必填。
    family_state text NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_refresh_families PRIMARY KEY (refresh_family_id, generation),
    CONSTRAINT ck_refresh_families_generation CHECK (generation >= 1),
    CONSTRAINT ck_refresh_families_state CHECK (family_state IN ('active', 'rotated', 'revoked')),
    CONSTRAINT ck_refresh_families_token_digest CHECK (length(token_digest) > 0),
    CONSTRAINT fk_refresh_families_session FOREIGN KEY (session_id)
        REFERENCES identity_auth.platform_sessions (session_id)
);

COMMENT ON TABLE identity_auth.refresh_families IS '身份域拥有的刷新凭证族与代次；原子比较与更新，重复不延长截止，异常复用撤凭证族';

-- 每族仅一个生效代次，保证同族串行轮换。
CREATE UNIQUE INDEX uk_refresh_families_active_generation
    ON identity_auth.refresh_families (refresh_family_id)
    WHERE family_state = 'active';

CREATE INDEX idx_refresh_families_session
    ON identity_auth.refresh_families (session_id, family_state, absolute_deadline);

-- D · 委托、凭证与任务来源 ---------------------------------------------------

CREATE TABLE identity_auth.runtime_delegations (
    -- 委托引用，不透明稳定标识；取值：文本，必填。
    delegation_ref text NOT NULL,
    -- 可信部署环境引用，作用域组合外键组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，作用域组合外键组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 稳定内部员工标识，委托归属主体；取值：最多 160 字符，必填。
    employee_id varchar(160) NOT NULL,
    -- 授权修订引用，写时重验与在线再验证依据；取值：不透明字符串，必填，由委托契约校验。
    authorization_ref text NOT NULL,
    -- 运行配置修订引用，不得扩大版本范围；取值：不透明字符串，必填，由委托契约校验。
    runtime_config_ref text NOT NULL,
    -- 策略修订，用于一致性绑定；取值：正整数，必填。
    policy_revision bigint NOT NULL,
    -- 设备或工作负载标识，由可信装配提供；取值：不透明字符串，必填，由委托契约校验。
    workload_ref text NOT NULL,
    -- 凭证受众，不得自报；取值：不透明字符串，必填，由委托契约校验。
    audience text NOT NULL,
    -- 目标种类，决定资源与工具子集；取值：model 或 mcp，必填。
    target_kind text NOT NULL,
    -- 确切资源版本引用，不得扩大版本范围；取值：不透明字符串，必填，由委托契约校验。
    resource_version_ref text NOT NULL,
    -- 工具子集快照，边界清晰且有版本；取值：jsonb 数组，大小上限由委托契约校验，必填。
    tool_scope jsonb NOT NULL,
    -- 原任务标识，任务证明四元组之一；取值：不透明字符串，可空，由任务契约校验。
    task_id text,
    -- 任务尝试标识，任务证明四元组之一；取值：不透明字符串，可空，由任务契约校验。
    attempt_id text,
    -- 租约声明标识，任务证明四元组之一；取值：不透明字符串，可空，由任务契约校验。
    claim_id text,
    -- 任务代次，任务证明四元组之一；取值：正整数，可空，由任务契约校验。
    task_epoch bigint,
    -- 已登记服务调用方标识，证书轮换后保持稳定；取值：不透明字符串，必填，由专用授权器校验。
    issuing_caller_ref text NOT NULL,
    -- 调用方幂等键，同键同参返原引用与原截止；取值：不透明字符串，必填。
    idempotency_key text NOT NULL,
    -- 原截止时点，取委托/会话/租约/配置上界最早值；取值：timestamptz，必填。
    original_deadline timestamptz NOT NULL,
    -- 委托状态，终态不恢复；取值：active、revoked 或 expired，必填。
    delegation_state text NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_runtime_delegations PRIMARY KEY (delegation_ref),
    CONSTRAINT uk_runtime_delegations_caller_idempotency UNIQUE
        (environment_ref, tenant_id, issuing_caller_ref, idempotency_key),
    CONSTRAINT ck_runtime_delegations_target_kind CHECK (target_kind IN ('model', 'mcp')),
    CONSTRAINT ck_runtime_delegations_state CHECK (delegation_state IN ('active', 'revoked', 'expired')),
    CONSTRAINT ck_runtime_delegations_policy_revision CHECK (policy_revision >= 1),
    CONSTRAINT ck_runtime_delegations_task_epoch CHECK (task_epoch IS NULL OR task_epoch >= 0),
    CONSTRAINT ck_runtime_delegations_tool_scope CHECK (jsonb_typeof(tool_scope) = 'array'),
    -- 任务证明四元组要么完整，要么全部为空，由委托契约校验语义边界。
    CONSTRAINT ck_runtime_delegations_task_proof CHECK (
        (task_id IS NULL AND attempt_id IS NULL AND claim_id IS NULL AND task_epoch IS NULL)
        OR (task_id IS NOT NULL AND attempt_id IS NOT NULL AND claim_id IS NOT NULL AND task_epoch IS NOT NULL)
    ),
    CONSTRAINT fk_runtime_delegations_employee FOREIGN KEY (environment_ref, tenant_id, employee_id)
        REFERENCES identity_auth.identity_employees (environment_ref, tenant_id, employee_id)
);

COMMENT ON TABLE identity_auth.runtime_delegations IS '身份域拥有的运行委托事实；写时重验与在线再验证，独立授权不被无关会话退出误撤';

CREATE INDEX idx_runtime_delegations_employee
    ON identity_auth.runtime_delegations (environment_ref, tenant_id, employee_id, delegation_state, original_deadline);

CREATE TABLE identity_auth.token_grants (
    -- 签发号，平台内部唯一；取值：UUID，默认生成，必填。
    grant_id uuid DEFAULT gen_random_uuid() NOT NULL,
    -- 委托引用，签发归属委托；取值：文本，必填。
    delegation_ref text NOT NULL,
    -- 凭证受众，与委托一致；取值：不透明字符串，必填，由委托契约校验。
    audience text NOT NULL,
    -- 调用方幂等键，同键同参短窗恢复原结果；取值：不透明字符串，必填。
    caller_idempotency_key text NOT NULL,
    -- 仅令牌校验材料，不保存令牌正文；取值：不透明字符串，必填。
    token_digest text NOT NULL,
    -- 凭证上界时点，取所有上界最早值，重复不延长；取值：timestamptz，必填。
    upper_bound_at timestamptz NOT NULL,
    -- 短窗加密恢复结果，与权威状态分离、过窗清除；取值：不透明字符串，可空，窗口为评审候选值由签发契约校验。
    recovery_envelope text,
    -- 签发状态，终态不恢复；取值：active、revoked 或 expired，必填。
    grant_state text NOT NULL,
    -- 记录创建时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    created_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随有效变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_token_grants PRIMARY KEY (grant_id),
    CONSTRAINT uk_token_grants_caller_idempotency UNIQUE (delegation_ref, audience, caller_idempotency_key),
    CONSTRAINT ck_token_grants_state CHECK (grant_state IN ('active', 'revoked', 'expired')),
    CONSTRAINT ck_token_grants_token_digest CHECK (length(token_digest) > 0),
    CONSTRAINT fk_token_grants_delegation FOREIGN KEY (delegation_ref)
        REFERENCES identity_auth.runtime_delegations (delegation_ref)
);

COMMENT ON TABLE identity_auth.token_grants IS '身份域拥有的短期凭证签发事实；同键同参不续期，短窗加密结果与权威状态分离';

CREATE INDEX idx_token_grants_deadline
    ON identity_auth.token_grants (delegation_ref, grant_state, upper_bound_at);

-- E · 撤权、幂等、事件与审计 -------------------------------------------------

CREATE TABLE identity_auth.identity_revocations (
    -- 撤权事实标识，唯一在线可读准入依据；取值：UUID，默认生成，必填。
    revocation_id uuid DEFAULT gen_random_uuid() NOT NULL,
    -- 可信部署环境引用，撤权幂等作用域组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，撤权幂等作用域组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 撤权目标类型，区分四种作用域；取值：binding、session、employee 或 delegation，必填。
    target_kind text NOT NULL,
    -- 撤权目标标识，与操作者授权同时核验；取值：文本，必填。
    target_id text NOT NULL,
    -- 撤权原因，写入前核验；取值：文本，DDL 未限定枚举，由撤权契约校验，必填。
    reason text NOT NULL,
    -- 权威证据引用，写入前核验；取值：不透明字符串，必填，由撤权契约校验。
    evidence_ref text NOT NULL,
    -- 单调修订，新事件不覆盖终态；取值：正整数，必填。
    authority_revision bigint NOT NULL,
    -- 权威拒绝标记，在线验权点直接读取；取值：true 或 false，默认 true，必填。
    authority_refusal boolean DEFAULT true NOT NULL,
    -- 撤权业务时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    revoked_at timestamptz DEFAULT now() NOT NULL,
    -- 已登记服务调用方标识，由专用授权器返回；取值：不透明字符串，必填。
    caller_ref text NOT NULL,
    -- 可信审计主体，由专用授权器返回；取值：不透明字符串，必填。
    audit_subject_ref text NOT NULL,
    -- 撤权操作标识，幂等作用域组成部分；取值：不透明字符串，必填，由撤权契约校验。
    operation_key text NOT NULL,
    -- 原幂等键，含同键重放时先核验再返回原回执；取值：不透明字符串，必填。
    source_idempotency_key text NOT NULL,
    -- 事实登记时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_revocations PRIMARY KEY (revocation_id),
    CONSTRAINT uk_identity_revocations_idempotency UNIQUE
        (environment_ref, tenant_id, caller_ref, audit_subject_ref, operation_key, source_idempotency_key),
    CONSTRAINT ck_identity_revocations_target_kind CHECK
        (target_kind IN ('binding', 'session', 'employee', 'delegation')),
    CONSTRAINT ck_identity_revocations_authority_revision CHECK (authority_revision >= 1),
    CONSTRAINT ck_identity_revocations_target_id CHECK (length(target_id) > 0),
    CONSTRAINT ck_identity_revocations_reason CHECK (length(reason) > 0),
    CONSTRAINT ck_identity_revocations_evidence CHECK (length(evidence_ref) > 0)
);

COMMENT ON TABLE identity_auth.identity_revocations IS '身份域拥有的在线可读撤权权威；与发件箱条目、审计留痕在同一事务原子提交';

CREATE INDEX idx_identity_revocations_target
    ON identity_auth.identity_revocations (environment_ref, tenant_id, target_kind, target_id, authority_revision);

CREATE TABLE identity_auth.idempotency_receipts (
    -- 操作标识，幂等作用域组成部分；取值：不透明字符串，必填，由写操作契约校验。
    operation_key text NOT NULL,
    -- 可信部署环境引用，幂等作用域组成部分；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，幂等作用域组成部分；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 主体引用，幂等作用域组成部分；取值：最多 160 字符，必填。
    subject_ref varchar(160) NOT NULL,
    -- 调用方幂等键，同键异参拒绝、未知按原键查证；取值：文本，必填。
    idempotency_key text NOT NULL,
    -- 服务端秘密保护的规范化请求摘要，同键同参判定依据；取值：不透明字符串，必填。
    request_digest text NOT NULL,
    -- 持久回执快照，边界清晰且有版本；取值：jsonb 对象，大小上限由写操作契约校验，必填。
    receipt jsonb NOT NULL,
    -- 短窗加密结果，与权威状态分离、过窗清除；取值：不透明字符串，可空，窗口为评审候选值由幂等契约校验。
    recovery_envelope text,
    -- 保留窗口截止时点，建议值待签认；取值：timestamptz，冻结前由幂等契约公布窗口，可空。
    retention_until timestamptz,
    -- 事实登记时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_idempotency_receipts PRIMARY KEY
        (operation_key, environment_ref, tenant_id, subject_ref, idempotency_key),
    CONSTRAINT ck_idempotency_receipts_request_digest CHECK (length(request_digest) > 0),
    CONSTRAINT ck_idempotency_receipts_receipt CHECK (jsonb_typeof(receipt) = 'object')
);

COMMENT ON TABLE identity_auth.idempotency_receipts IS '身份域拥有的幂等回执；同键同参返原回执、异参拒绝、提交未知按原键查证且不延长截止';

CREATE INDEX idx_idempotency_receipts_retention
    ON identity_auth.idempotency_receipts (retention_until, recorded_at);

CREATE TABLE identity_auth.identity_event_inbox (
    -- 事件来源作用域，与事件号共同去重；取值：不透明字符串，必填，由厂商适配契约校验。
    source_scope text NOT NULL,
    -- 厂商事件号，重复/迟到事件不回退权威终态；取值：文本，必填，无稳定 ID 的策略待 Q8 裁决。
    event_id text NOT NULL,
    -- 连接标识，先验来源与连接归属；取值：最多 160 字符，可空，由厂商适配契约校验。
    connection_id varchar(160),
    -- 验真必需的原始字节，受控最短留存且不存秘密；取值：bytea，可空，大小上限与留存由厂商适配契约校验。
    raw_payload bytea,
    -- 原始字节摘要，用于对账而不复制正文；取值：不透明字符串，必填。
    payload_digest text NOT NULL,
    -- 接受回执时点，持久接收后才按厂商协议确认；取值：timestamptz，默认当前时点，必填。
    accepted_at timestamptz DEFAULT now() NOT NULL,
    -- 接收水位，用于漏送/迟到对账；取值：非负整数，必填。
    watermark bigint NOT NULL,
    -- 权威版本，用于权威读回与防乱序；取值：正整数，可空，由厂商适配契约校验。
    authority_revision bigint,
    -- 主体范围引用，用于受影响敏感操作复核；取值：不透明字符串，可空，由厂商适配契约校验。
    subject_scope_ref text,
    -- 关联标识，用于追踪与审计索引对齐；取值：不透明字符串，可空，由事件契约校验。
    correlation_id text,
    CONSTRAINT pk_identity_event_inbox PRIMARY KEY (source_scope, event_id),
    CONSTRAINT ck_identity_event_inbox_event_id CHECK (length(event_id) > 0),
    CONSTRAINT ck_identity_event_inbox_watermark CHECK (watermark >= 0),
    CONSTRAINT ck_identity_event_inbox_authority_revision CHECK (authority_revision IS NULL OR authority_revision >= 1)
);

COMMENT ON TABLE identity_auth.identity_event_inbox IS '身份域拥有的厂商事件收件箱；验真并可靠持久接收后才确认，重复/迟到事件不回退权威终态';

CREATE INDEX idx_identity_event_inbox_watermark
    ON identity_auth.identity_event_inbox (source_scope, watermark, accepted_at);

CREATE TABLE identity_auth.identity_outbox (
    -- 平台内部事件标识，消费端按 source + event_id 去重；取值：UUID，默认生成，必填。
    event_id uuid DEFAULT gen_random_uuid() NOT NULL,
    -- 事件类型，只用已登记信封且不新增事件类型；取值：不透明字符串，DDL 未限定枚举，以身份认证服务 API 协议 §5 信封为准，必填。
    event_type text NOT NULL,
    -- 信封模式版本，用于消费端兼容；取值：不透明字符串，以 API 协议 §5 为准，必填。
    schema_version text NOT NULL,
    -- 事件来源标识，消费端去重组成部分；取值：不透明字符串，以 API 协议 §5 为准，必填。
    source text NOT NULL,
    -- 可信部署环境引用，信封字段之一；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，信封字段之一；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 聚合标识，指向撤权等权威事实；取值：文本，必填。
    aggregate_id text NOT NULL,
    -- 业务发生时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    occurred_at timestamptz DEFAULT now() NOT NULL,
    -- 关联标识，用于追踪与异步 Span Link；取值：不透明字符串，可空，由事件契约校验。
    correlation_id text,
    -- 事件载荷快照，不带秘密且不承诺全局顺序；取值：jsonb 对象，大小上限与字段以 API 协议 §5 为准，必填。
    payload jsonb NOT NULL,
    -- 投递状态，至少一次投递且消费端去重；取值：pending、delivered 或 failed，必填。
    delivery_state text NOT NULL,
    -- 事实登记时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    -- 有效变更更新时点；取值：timestamptz，默认当前时点，必填，由写入方随投递状态变更更新。
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_outbox PRIMARY KEY (event_id),
    CONSTRAINT ck_identity_outbox_delivery_state CHECK (delivery_state IN ('pending', 'delivered', 'failed')),
    CONSTRAINT ck_identity_outbox_event_type CHECK (length(event_type) > 0),
    CONSTRAINT ck_identity_outbox_payload CHECK (jsonb_typeof(payload) = 'object')
);

COMMENT ON TABLE identity_auth.identity_outbox IS '身份域拥有的事务发件箱；与业务状态/撤权事实同事务写入，至少一次投递、不承诺全局顺序';

CREATE INDEX idx_identity_outbox_pending
    ON identity_auth.identity_outbox (delivery_state, recorded_at);

CREATE TABLE identity_auth.identity_audit_index (
    -- 审计索引行标识，稳定主键；取值：bigint 自增生成，必填。
    audit_id bigint GENERATED BY DEFAULT AS IDENTITY NOT NULL,
    -- 请求号，不采样时仍可据此找到权威结论；取值：文本，必填。
    request_id text NOT NULL,
    -- 可信部署环境引用，按岗位最小授权查询范围；取值：最多 256 字符，必填。
    environment_ref varchar(256) NOT NULL,
    -- 可信租户标识，按岗位最小授权查询范围；取值：最多 160 字符，必填。
    tenant_id varchar(160) NOT NULL,
    -- 技术追踪标识，不记录秘密；取值：不透明字符串，可空，由可观察性契约校验。
    trace_id text,
    -- 追踪片段标识，不记录秘密；取值：不透明字符串，可空，由可观察性契约校验。
    span_id text,
    -- 登录事务标识，业务与技术关联；取值：UUID，可空。
    login_transaction_id uuid,
    -- 会话标识，业务与技术关联；取值：UUID，可空。
    session_id uuid,
    -- 委托引用，业务与技术关联；取值：文本，可空。
    delegation_ref text,
    -- 尝试标识，业务与技术关联；取值：不透明字符串，可空，由任务契约校验。
    attempt_id text,
    -- 撤权标识，业务与技术关联；取值：UUID，可空。
    revocation_id uuid,
    -- 脱敏结论编码，不记录明文口令、原始令牌或证明原文；取值：不透明字符串，DDL 未限定枚举，由平台统一错误码规范校验，必填。
    outcome_code text NOT NULL,
    -- 业务发生时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    occurred_at timestamptz DEFAULT now() NOT NULL,
    -- 事实登记时点，接口统一 UTC；取值：timestamptz，默认当前时点，必填。
    recorded_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_identity_audit_index PRIMARY KEY (audit_id),
    CONSTRAINT ck_identity_audit_index_request_id CHECK (length(request_id) > 0),
    CONSTRAINT ck_identity_audit_index_outcome_code CHECK (length(outcome_code) > 0),
    CONSTRAINT fk_identity_audit_index_login_transaction FOREIGN KEY (login_transaction_id)
        REFERENCES identity_auth.login_transactions (login_transaction_id),
    CONSTRAINT fk_identity_audit_index_session FOREIGN KEY (session_id)
        REFERENCES identity_auth.platform_sessions (session_id),
    CONSTRAINT fk_identity_audit_index_delegation FOREIGN KEY (delegation_ref)
        REFERENCES identity_auth.runtime_delegations (delegation_ref),
    CONSTRAINT fk_identity_audit_index_revocation FOREIGN KEY (revocation_id)
        REFERENCES identity_auth.identity_revocations (revocation_id)
);

COMMENT ON TABLE identity_auth.identity_audit_index IS '身份域拥有的脱敏诊断与业务安全审计索引；访问按岗位最小授权并记录查询行为';

CREATE INDEX idx_identity_audit_index_request
    ON identity_auth.identity_audit_index (environment_ref, tenant_id, request_id, occurred_at);
