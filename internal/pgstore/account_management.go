package pgstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5/pgconn"
)

// AccountManagement adapts the trusted SQL account primitives to the HTTP
// backend port. It relies on the database functions for atomic state checks,
// generation comparison and audit emission; it never forwards SQL errors to
// callers and never stores plaintext passwords (the primitives hash them).
type AccountManagement struct {
	DB *sql.DB
}

var _ identity.AccountManagementBackend = (*AccountManagement)(nil)

func (s *AccountManagement) CreateAccount(ctx context.Context, in identity.CreateAccountInput) (identity.AccountResult, error) {
	if s == nil || s.DB == nil {
		return identity.AccountResult{}, identity.ErrPolicyUnavailable
	}
	if err := ProvisionInternalAccount(ctx, s.DB, in.TenantID, in.EmployeeID, in.AccountID, in.Login, in.Actor, in.Reason, in.Password); err != nil {
		return identity.AccountResult{}, mapAccountError(err)
	}
	return identity.AccountResult{AccountID: in.AccountID, Generation: 1, Status: "active"}, nil
}

func (s *AccountManagement) UpdateAccount(ctx context.Context, in identity.UpdateAccountInput) (identity.AccountResult, error) {
	if s == nil || s.DB == nil {
		return identity.AccountResult{}, identity.ErrPolicyUnavailable
	}
	// 由数据库返回本次命令的原回执，不用当前密码代次或状态覆盖历史结果。
	out := identity.AccountResult{AccountID: in.AccountID}
	const query = `SELECT revision, generation, status FROM identity_auth.update_internal_account($1,$2,$3,$4,$5,$6,$7)`
	err := s.DB.QueryRowContext(ctx, query, in.TenantID, in.AccountID, in.ExpectedRevision,
		in.Login, in.Actor, in.Reason, in.Key).Scan(&out.Revision, &out.Generation, &out.Status)
	if err != nil {
		return identity.AccountResult{}, mapAccountError(err)
	}
	return out, nil
}

func (s *AccountManagement) ResetPassword(ctx context.Context, in identity.ResetPasswordInput) (identity.AccountResult, error) {
	if s == nil || s.DB == nil {
		return identity.AccountResult{}, identity.ErrPolicyUnavailable
	}
	next, err := ChangeInternalAccount(ctx, s.DB, in.TenantID, in.AccountID, in.Actor, in.Reason, "password_reset", in.Generation, in.Password)
	if err != nil {
		return identity.AccountResult{}, mapAccountError(err)
	}
	return identity.AccountResult{AccountID: in.AccountID, Generation: next, Status: "active"}, nil
}

func (s *AccountManagement) UnlockAccount(ctx context.Context, in identity.AccountActionInput) (identity.AccountResult, error) {
	if s == nil || s.DB == nil {
		return identity.AccountResult{}, identity.ErrPolicyUnavailable
	}
	next, err := ChangeInternalAccount(ctx, s.DB, in.TenantID, in.AccountID, in.Actor, in.Reason, "unlocked", in.Generation, nil)
	if err != nil {
		return identity.AccountResult{}, mapAccountError(err)
	}
	return identity.AccountResult{AccountID: in.AccountID, Generation: next, Status: "active"}, nil
}

func (s *AccountManagement) DisableAccount(ctx context.Context, in identity.AccountActionInput) (identity.AccountResult, error) {
	if s == nil || s.DB == nil {
		return identity.AccountResult{}, identity.ErrPolicyUnavailable
	}
	next, err := ChangeInternalAccount(ctx, s.DB, in.TenantID, in.AccountID, in.Actor, in.Reason, "disabled", in.Generation, nil)
	if err != nil {
		return identity.AccountResult{}, mapAccountError(err)
	}
	return identity.AccountResult{AccountID: in.AccountID, Generation: next, Status: "disabled"}, nil
}

func mapAccountError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, identity.ErrInvalidLogin), errors.Is(err, identity.ErrState),
		errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrPolicyForbidden),
		errors.Is(err, identity.ErrPolicyUnavailable):
		return err
	}
	// Map known candidate SQL function states to the contract's safe errors.
	// Never surface SQL text, constraint names or account existence.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "22023":
			return identity.ErrInvalidLogin
		case "P4092":
			return identity.ErrRequestMismatch
		case "40001", "23505":
			return identity.ErrState
		case "42501":
			return identity.ErrPolicyForbidden
		}
	}
	return identity.ErrPolicyUnavailable
}
