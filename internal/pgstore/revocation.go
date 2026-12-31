package pgstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5/pgconn"
)

// RevocationStore commits the unified revocation fact and outbox entry in one
// transaction via the candidate SQL function. It does not attach a consumer.
type RevocationStore struct {
	DB *sql.DB
}

var _ identity.RevocationBackend = (*RevocationStore)(nil)

func (s *RevocationStore) SubmitRevocation(ctx context.Context, in identity.RevocationInput) (identity.RevocationResult, error) {
	if s == nil || s.DB == nil {
		return identity.RevocationResult{}, identity.ErrPolicyUnavailable
	}
	// ID 的输入与仓储唯一作用域一致；重放以仓储返回的原始回执为准。
	id := "rv_" + deterministicID(in.Environment, in.TenantID, in.Caller, in.Actor, in.Key)
	const submit = `SELECT receipt_id, receipt_at
		FROM identity_auth.submit_identity_revocation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	var out identity.RevocationResult
	var at time.Time
	err := s.DB.QueryRowContext(ctx, submit,
		id, in.Environment, in.TenantID, in.Caller, in.TargetKind, in.TargetID,
		in.Reason, in.EvidenceRef, in.Actor, in.Key).Scan(&out.RevocationID, &at)
	if err != nil {
		return identity.RevocationResult{}, mapRevocationError(err)
	}
	out.TargetKind, out.TargetID = in.TargetKind, in.TargetID
	out.RevokedAt = at.UTC().Format(time.RFC3339Nano)
	return out, nil
}

// mapRevocationError 将同键异参和并发写入结果未知区分开，不返回数据库详情。
func mapRevocationError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P4092":
			return identity.ErrRequestMismatch
		case "40001", "40P01":
			return identity.ErrPolicyUnavailable
		}
	}
	return mapAccountError(err)
}

func deterministicID(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}
