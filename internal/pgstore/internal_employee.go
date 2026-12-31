package pgstore

import (
	"context"
	"database/sql"
	"strings"
	"unicode/utf8"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// InternalEmployeeAuthority is the database-backed employee authority for an
// internal-only directory. The password store already fences tenant/environment
// and holds the tenant policy lock within the same transaction.
func InternalEmployeeAuthority(ctx context.Context, tx *sql.Tx, environment, tenant, employee string) (bool, error) {
	if environment == "" || tenant == "" || employee == "" {
		return false, nil
	}
	var active bool
	err := tx.QueryRowContext(ctx, `SELECT identity_auth.lock_active_internal_employee($1,$2)`,
		tenant, employee).Scan(&active)
	return active, err
}

// ProvisionInternalAccount is for a trusted, already-authorized account manager
// using a separate database role. The returned SQL error must not be forwarded
// verbatim to public clients. The password is never a SQL argument.
func ProvisionInternalAccount(ctx context.Context, db *sql.DB,
	tenant, employee, accountID, login, actor, reason string, password []byte,
) error {
	if db == nil || !policyIdentity.MatchString(tenant) || !policyIdentity.MatchString(employee) ||
		!policyIdentity.MatchString(accountID) || !policyIdentity.MatchString(actor) ||
		len(login) == 0 || len(login) > 128 || strings.TrimSpace(login) != login || !utf8.ValidString(login) ||
		len(reason) == 0 || len(reason) > 500 || strings.TrimSpace(reason) == "" || !utf8.ValidString(reason) ||
		!utf8.Valid(password) || utf8.RuneCount(password) < 15 {
		return identity.ErrInvalidLogin
	}
	material, err := identity.HashPassword(password)
	if err != nil {
		return err
	}
	const query = `SELECT identity_auth.provision_internal_account($1,$2,$3,$4,$5,$6,$7)`
	_, err = db.ExecContext(ctx, query, tenant, employee, accountID, login, material, actor, reason)
	return err
}

// ChangeInternalAccount is a trusted management primitive, not a public API.
// The enclosing management service must authorize the actor and deduplicate
// requests before calling it. A reset takes a new password; other actions do not.
func ChangeInternalAccount(ctx context.Context, db *sql.DB,
	tenant, accountID, actor, reason, action string, generation int64, newPassword []byte,
) (int64, error) {
	if db == nil || !policyIdentity.MatchString(tenant) || !policyIdentity.MatchString(accountID) ||
		!policyIdentity.MatchString(actor) || generation < 1 || generation >= 1<<53-1 ||
		len(reason) > 500 || strings.TrimSpace(reason) == "" || !utf8.ValidString(reason) {
		return 0, identity.ErrInvalidLogin
	}
	var material any
	switch action {
	case "password_reset":
		if !utf8.Valid(newPassword) || utf8.RuneCount(newPassword) < 15 {
			return 0, identity.ErrInvalidLogin
		}
		const current = `SELECT identity_auth.current_internal_password_material($1,$2,$3)`
		var existing sql.NullString
		if err := db.QueryRowContext(ctx, current, tenant, accountID, generation).Scan(&existing); err != nil {
			return 0, err
		}
		if !existing.Valid {
			return 0, identity.ErrState
		}
		same, err := identity.VerifyPassword(newPassword, existing.String)
		if err != nil {
			return 0, err
		}
		if same {
			return 0, identity.ErrInvalidLogin
		}
		hash, err := identity.HashPassword(newPassword)
		if err != nil {
			return 0, err
		}
		material = hash
	case "unlocked", "disabled":
		if len(newPassword) != 0 {
			return 0, identity.ErrInvalidLogin
		}
	default:
		return 0, identity.ErrInvalidLogin
	}
	const query = `SELECT identity_auth.change_internal_account($1,$2,$3,$4,$5,$6,$7)`
	var next int64
	err := db.QueryRowContext(ctx, query, tenant, accountID, generation, action, material, actor, reason).Scan(&next)
	return next, err
}
