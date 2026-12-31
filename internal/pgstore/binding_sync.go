package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5/pgconn"
)

// Dedicated ingestion connection and role. No employee profile or authorization data.
type BindingSync struct {
	DB                                         *sql.DB
	Environment, Tenant, Connection, Corp, App string
}

func (s *BindingSync) SyncBinding(ctx context.Context, in identity.BindingSnapshot) (identity.BindingReceipt, error) {
	var out identity.BindingReceipt
	if s.DB == nil || in.SubjectID == "" || in.EmployeeID == "" || in.Revision <= 0 || in.VerifiedUntil.IsZero() || in.VerifiedUntil.Nanosecond()%1000 != 0 {
		return out, identity.ErrInvalidLogin
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, err
	}
	if in.VerifiedUntil.After(now.Add(15 * time.Minute)) {
		return out, identity.ErrInvalidLogin
	}
	// Serialize first insertion and competing updates on the subject's unique key.
	// A placeholder is transaction-local, rolls back on any invalid update.
	_, err = tx.ExecContext(ctx, `INSERT INTO identity_employee_binding(environment_ref,provider,provider_tenant_id,provider_app_id,provider_subject_id,tenant_id,employee_id,active,verified_until,connection_id,source_revision)
 VALUES($1,'wecom',$2,$3,$4,$5,$6,false,$7,$8,0) ON CONFLICT DO NOTHING`, s.Environment, s.Corp, s.App, in.SubjectID, s.Tenant, in.EmployeeID, now, s.Connection)
	if err != nil {
		return out, err
	}
	var tenant, employee string
	var connection sql.NullString
	var active bool
	var revision int64
	var until time.Time
	err = tx.QueryRowContext(ctx, `SELECT tenant_id,employee_id,connection_id,active,source_revision,verified_until FROM identity_employee_binding
 WHERE environment_ref=$1 AND provider='wecom' AND provider_tenant_id=$2 AND provider_app_id=$3 AND provider_subject_id=$4 FOR UPDATE`, s.Environment, s.Corp, s.App, in.SubjectID).Scan(&tenant, &employee, &connection, &active, &revision, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return out, identity.ErrNotFound
	}
	if err != nil {
		return out, err
	}
	// Reassignment is intentionally not part of directory status synchronization.
	if tenant != s.Tenant || employee != in.EmployeeID || !connection.Valid || connection.String != s.Connection {
		return out, identity.ErrNotFound
	}
	if in.Revision < revision {
		return out, identity.ErrState
	}
	if in.Revision == revision {
		if active != in.Active || !until.Equal(in.VerifiedUntil) {
			return out, identity.ErrRequestMismatch
		}
		if err = tx.Commit(); err != nil {
			return out, err
		}
		return identity.BindingReceipt{SourceRevision: revision, Active: active, VerifiedUntil: until.UTC()}, nil
	}
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, err
	}
	if in.Active && !in.VerifiedUntil.After(now) {
		return out, identity.ErrCredentialExpired
	}
	// Any observed discontinuity invalidates older login transactions as well as
	// already-issued sessions. A continuous re-verification does not log users out.
	discontinuity := revision == 0 || in.Revision-revision > 1 || !active || !in.Active || !until.After(now)
	_, err = tx.ExecContext(ctx, `UPDATE identity_employee_binding SET active=$5,verified_until=$6,source_revision=$7,invalid_before=CASE WHEN $8 THEN $9 ELSE invalid_before END
 WHERE environment_ref=$1 AND provider='wecom' AND provider_tenant_id=$2 AND provider_app_id=$3 AND provider_subject_id=$4`, s.Environment, s.Corp, s.App, in.SubjectID, in.Active, in.VerifiedUntil, in.Revision, discontinuity, now)
	if err != nil {
		// 候选管理禁用优先于目录快照；不能把被拒更新报成已生效。
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "ck_identity_binding_management_disabled" {
			return out, identity.ErrIdentityDenied
		}
		return out, err
	}
	if discontinuity {
		// Lock order binding -> session matches issuance and renewal. No login row
		// updates here, avoiding a cycle with a concurrent exchange.
		_, err = tx.ExecContext(ctx, `UPDATE identity_platform_session s SET revoked_at=$7,logout_key_digest=NULL,recovery_ciphertext=NULL FROM identity_login_transaction l
 WHERE s.login_transaction_id=l.id AND s.environment_ref=$1 AND s.tenant_id=$2 AND s.connection_id=$3 AND l.provider_tenant_id=$4 AND l.provider_app_id=$5 AND l.provider_subject_id=$6 AND s.revoked_at IS NULL`, s.Environment, s.Tenant, s.Connection, s.Corp, s.App, in.SubjectID, now)
		if err != nil {
			return out, err
		}
	}
	if err = tx.Commit(); err != nil {
		return out, err
	}
	return identity.BindingReceipt{SourceRevision: in.Revision, Active: in.Active, VerifiedUntil: in.VerifiedUntil.UTC()}, nil
}
