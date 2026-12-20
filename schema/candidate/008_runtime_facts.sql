-- Candidate only: apply explicitly after the 001–007 identity pilot chain in an isolated evaluation database.
-- Do not include this file in pilot deployment. Internal facts only; not an API rollout or an authorization cache.
BEGIN;
CREATE TABLE identity_auth.runtime_delegation (
 tenant_id text NOT NULL, environment_ref text NOT NULL, delegation_ref text NOT NULL,
 execution_subject_ref text NOT NULL, holder_ref text NOT NULL, employee_id text,
 context_kind text NOT NULL CHECK (context_kind IN ('TASK','INTERACTIVE','DIFY_NODE','DIFY_APP_NODE')),
 execution_context jsonb NOT NULL, effective_runtime_config_ref jsonb NOT NULL,
 audience text NOT NULL, target_kind text NOT NULL CHECK (target_kind IN ('MODEL_GATEWAY','MCP_GATEWAY')),
 target_scope jsonb NOT NULL, policy_revision text NOT NULL,
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 PRIMARY KEY (tenant_id,environment_ref,delegation_ref),
 CHECK (tenant_id<>'' AND environment_ref<>'' AND delegation_ref<>'' AND execution_subject_ref<>'' AND holder_ref<>'' AND audience<>'' AND policy_revision<>''),
 CHECK ((employee_id IS NULL) = (context_kind='DIFY_APP_NODE')), CHECK (employee_id IS NULL OR employee_id<>''),
 CHECK (jsonb_typeof(execution_context)='object' AND execution_context->>'kind' IS NOT DISTINCT FROM context_kind),
 CHECK (CASE context_kind
  WHEN 'TASK' THEN execution_context ?& ARRAY['task_id','attempt_id','claim_id','epoch']
    AND NULLIF(execution_context->>'task_id','') IS NOT NULL AND NULLIF(execution_context->>'attempt_id','') IS NOT NULL
    AND NULLIF(execution_context->>'claim_id','') IS NOT NULL AND coalesce(execution_context->>'epoch' ~ '^[1-9][0-9]*$',false)
  WHEN 'INTERACTIVE' THEN NULLIF(execution_context->>'session_id','') IS NOT NULL
  ELSE NULLIF(execution_context->>'workflow_instance_id','') IS NOT NULL AND NULLIF(execution_context->>'workflow_run_id','') IS NOT NULL
    AND NULLIF(execution_context->>'node_id','') IS NOT NULL AND NULLIF(execution_context->>'node_attempt_id','') IS NOT NULL
    AND coalesce(execution_context->>'node_epoch' ~ '^[1-9][0-9]*$',false)
 END),
 CHECK (jsonb_typeof(effective_runtime_config_ref)='object' AND NULLIF(effective_runtime_config_ref->>'id','') IS NOT NULL
  AND NULLIF(effective_runtime_config_ref->>'version_id','') IS NOT NULL AND coalesce(effective_runtime_config_ref->>'digest' ~ '^sha256:[a-f0-9]{64}$',false)),
 CHECK (jsonb_typeof(target_scope)='object' AND target_scope <> '{}'::jsonb), CHECK (expires_at>issued_at)
);
CREATE TABLE identity_auth.runtime_credential (
 tenant_id text NOT NULL, environment_ref text NOT NULL, credential_id text NOT NULL,
 delegation_ref text NOT NULL, prior_credential_id text,
 command_key_digest bytea CHECK (octet_length(command_key_digest)=32),
 recovery_ciphertext bytea CHECK (recovery_ciphertext IS NULL OR (command_key_digest IS NOT NULL AND octet_length(recovery_ciphertext) BETWEEN 29 AND 256)),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 PRIMARY KEY (tenant_id,environment_ref,credential_id),
 UNIQUE (tenant_id,environment_ref,delegation_ref,credential_id),
 UNIQUE (tenant_id,environment_ref,prior_credential_id),
 UNIQUE (tenant_id,environment_ref,command_key_digest),
 FOREIGN KEY (tenant_id,environment_ref,delegation_ref) REFERENCES identity_auth.runtime_delegation,
 FOREIGN KEY (tenant_id,environment_ref,delegation_ref,prior_credential_id)
   REFERENCES identity_auth.runtime_credential(tenant_id,environment_ref,delegation_ref,credential_id),
 CHECK (credential_id<>'' AND prior_credential_id IS DISTINCT FROM credential_id AND expires_at>issued_at)
);
CREATE INDEX runtime_credentials_by_delegation ON identity_auth.runtime_credential(tenant_id,environment_ref,delegation_ref);
-- A delegation revocation invalidates every child; individual revocation is separately recorded.
CREATE TABLE identity_auth.runtime_revocation (
 tenant_id text NOT NULL, environment_ref text NOT NULL, event_ref text NOT NULL,
 delegation_ref text NOT NULL, credential_id text, source_ref text NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,environment_ref,event_ref),
 FOREIGN KEY (tenant_id,environment_ref,delegation_ref) REFERENCES identity_auth.runtime_delegation,
 FOREIGN KEY (tenant_id,environment_ref,delegation_ref,credential_id)
   REFERENCES identity_auth.runtime_credential(tenant_id,environment_ref,delegation_ref,credential_id),
 CHECK (event_ref<>'' AND source_ref<>'')
);
CREATE INDEX runtime_revocations_by_target ON identity_auth.runtime_revocation(tenant_id,environment_ref,delegation_ref,credential_id);
-- Runtime facts contain opaque references and optional encrypted recovery, never plaintext tokens or provider secrets.
REVOKE ALL ON identity_auth.runtime_delegation, identity_auth.runtime_credential, identity_auth.runtime_revocation FROM PUBLIC;
-- Grant only to an explicitly provisioned workload when the runtime wiring is reviewed.
COMMIT;
