package pgstore

import "context"

// Preserve the create idempotency fence for 24 hours past expiry. Issued
// sessions and their source rows are not subject to this short-lived cleanup.
func (s *Login) PurgeAbandonedLogins(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `WITH expired AS (
 SELECT id FROM identity_login_transaction AS l
 WHERE l.environment_ref=$1 AND l.tenant_id=$2 AND l.connection_id=$3
 AND l.consumed_at IS NULL AND l.expires_at<=statement_timestamp()-interval '24 hours'
 AND NOT EXISTS (SELECT 1 FROM identity_platform_session AS s WHERE s.login_transaction_id=l.id)
 ORDER BY l.expires_at LIMIT 500 FOR UPDATE OF l SKIP LOCKED
 ) DELETE FROM identity_login_transaction AS l USING expired AS e WHERE l.id=e.id`, s.Environment, s.Tenant, s.Connection)
	return err
}

// PurgeExchangeSecrets discards expired recovery ciphertext and old replay
// reservations in bounded batches. It preserves session and redemption facts.
func (s *SessionExchange) PurgeExchangeSecrets(ctx context.Context) error {
	sc := s.scope
	_, err := sc.DB.ExecContext(ctx, `WITH expired AS (
 SELECT id FROM identity_platform_session WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3
 AND recovery_ciphertext IS NOT NULL AND recover_until<=statement_timestamp()
 ORDER BY recover_until LIMIT 500 FOR UPDATE SKIP LOCKED
 ) UPDATE identity_platform_session AS s SET recovery_ciphertext=NULL FROM expired AS e WHERE s.id=e.id`, sc.Environment, sc.Tenant, sc.Connection)
	if err != nil {
		return err
	}
	// A grace period avoids dropping reservations near a replica clock boundary.
	_, err = sc.DB.ExecContext(ctx, `WITH expired AS (
 SELECT environment_ref,device_thumbprint,proof_id_digest FROM identity_session_proof_replay
 WHERE environment_ref=$1 AND expires_at<=statement_timestamp()-interval '5 minutes'
 ORDER BY expires_at LIMIT 500 FOR UPDATE SKIP LOCKED
 ) DELETE FROM identity_session_proof_replay AS r USING expired AS e
 WHERE r.environment_ref=e.environment_ref AND r.device_thumbprint=e.device_thumbprint AND r.proof_id_digest=e.proof_id_digest`, sc.Environment)
	if err != nil {
		return err
	}
	// Past the immutable session deadline no consumed refresh can authorize
	// or revoke anything. Keep only bounded facts for living sessions.
	_, err = sc.DB.ExecContext(ctx, `WITH expired AS (
 SELECT h.session_id,h.generation FROM identity_refresh_consumption h
 JOIN identity_platform_session s ON s.id=h.session_id
 WHERE s.environment_ref=$1 AND s.tenant_id=$2 AND s.connection_id=$3 AND s.session_expires_at<=statement_timestamp()
 ORDER BY s.session_expires_at,h.session_id,h.generation LIMIT 500
 ) DELETE FROM identity_refresh_consumption h USING expired e WHERE h.session_id=e.session_id AND h.generation=e.generation`, sc.Environment, sc.Tenant, sc.Connection)
	return err
}
