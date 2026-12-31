package pgstore

import "context"

// PurgePasswordSecrets is a bounded maintenance operation for the configured
// tenant. It never removes platform sessions or live recovery receipts. The
// deployer must explicitly schedule it before publishing password capability.
func (s *PasswordSessions) PurgePasswordSecrets(ctx context.Context) error {
	sc := s.core.scope
	queries := []string{
		`WITH expired AS (SELECT id FROM identity_platform_session
			WHERE environment_ref=$1 AND tenant_id=$2 AND source_kind='localaccount'
			AND recovery_ciphertext IS NOT NULL AND recover_until<=statement_timestamp()
			ORDER BY recover_until LIMIT 500 FOR UPDATE SKIP LOCKED)
		UPDATE identity_platform_session s SET recovery_ciphertext=NULL FROM expired e WHERE s.id=e.id`,
		`WITH expired AS (SELECT device_thumbprint,idem_key FROM identity_password_login_receipt
			WHERE environment_ref=$1 AND tenant_id=$2 AND expires_at<=statement_timestamp()
			ORDER BY expires_at LIMIT 500)
		DELETE FROM identity_password_login_receipt r USING expired e WHERE r.environment_ref=$1 AND r.tenant_id=$2
		AND (r.device_thumbprint,r.idem_key)=(e.device_thumbprint,e.idem_key)`,
		`WITH expired AS (SELECT h.session_id,h.generation FROM identity_refresh_consumption h
			JOIN identity_platform_session s ON s.id=h.session_id WHERE s.environment_ref=$1 AND s.tenant_id=$2
			AND s.source_kind='localaccount' AND s.session_expires_at<=statement_timestamp()
			ORDER BY s.session_expires_at,h.session_id,h.generation LIMIT 500)
		DELETE FROM identity_refresh_consumption h USING expired e
		WHERE (h.session_id,h.generation)=(e.session_id,e.generation)`,
		`WITH expired AS (SELECT bucket_key FROM identity_password_login_rate
			WHERE environment_ref=$1 AND tenant_id=$2 AND window_start < statement_timestamp()-interval '1 day'
			ORDER BY window_start LIMIT 500 FOR UPDATE SKIP LOCKED)
		DELETE FROM identity_password_login_rate r USING expired e WHERE r.environment_ref=$1 AND r.tenant_id=$2
		AND r.bucket_key=e.bucket_key`,
	}
	// Each statement takes only its own row locks. It does not hold an account
	// or policy lock while waiting on unrelated expired state.
	for _, query := range queries {
		if _, err := sc.DB.ExecContext(ctx, query, sc.Environment, sc.Tenant); err != nil {
			return err
		}
	}
	// Proof replay protection is environment-wide, shared with external login.
	const purgeProofs = `WITH expired AS (SELECT device_thumbprint,proof_id_digest FROM identity_session_proof_replay
		WHERE environment_ref=$1 AND expires_at<=statement_timestamp()-interval '5 minutes'
		ORDER BY expires_at LIMIT 500 FOR UPDATE SKIP LOCKED)
		DELETE FROM identity_session_proof_replay r USING expired e WHERE r.environment_ref=$1
		AND (r.device_thumbprint,r.proof_id_digest)=(e.device_thumbprint,e.proof_id_digest)`
	_, err := sc.DB.ExecContext(ctx, purgeProofs, sc.Environment)
	return err
}
