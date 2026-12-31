package pgstore

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkerExecutionReadIssuer is internal to Identity. The reader certificate
// must be the same deployment-owned leaf used by GovernanceWorkerTasks.
// This credential is not proof of a live claim; Governance still checks that
// against its task owner under lock before returning either readback.
type WorkerExecutionReadIssuer struct {
	db                 *sql.DB
	proof              string
	notBefore, expires time.Time
}

func NewWorkerExecutionReadIssuer(db *sql.DB, reader tls.Certificate) (*WorkerExecutionReadIssuer, error) {
	if db == nil || len(reader.Certificate) == 0 || reader.PrivateKey == nil {
		return nil, identity.WorkerRuntimeFault(500002)
	}
	leaf, err := x509.ParseCertificate(reader.Certificate[0])
	if err != nil || leaf.IsCA || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, identity.WorkerRuntimeFault(500002)
	}
	digest := sha256.Sum256(leaf.Raw)
	return &WorkerExecutionReadIssuer{db, base64.RawURLEncoding.EncodeToString(digest[:]), leaf.NotBefore, leaf.NotAfter}, nil
}

// NewPostgresGovernanceWorkerTasks pairs the database issuer and HTTPS client
// with one leaf, so deployment cannot accidentally mint for another transport.
func NewPostgresGovernanceWorkerTasks(db *sql.DB, origin string, ca []byte, reader tls.Certificate) (*identity.GovernanceWorkerTasks, error) {
	issuer, err := NewWorkerExecutionReadIssuer(db, reader)
	if err != nil {
		return nil, err
	}
	return identity.NewGovernanceWorkerTasks(origin, ca, reader, issuer)
}

func validExecutionRead(a identity.WorkerReadAudience, c identity.WorkerClaim) bool {
	return (a == identity.WorkerTaskRecovery || a == identity.WorkerRuntimeRead) &&
		workerBearerAudience.MatchString(c.Task) && workerBearerAudience.MatchString(c.Attempt) &&
		workerBearerAudience.MatchString(c.Claim) && c.Epoch > 0 && c.Epoch <= 9007199254740991
}

func workerReadFault(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return identity.WorkerRuntimeFault(504001)
	}
	return identity.WorkerRuntimeFault(503002)
}

func (s *WorkerExecutionReadIssuer) WorkerReadBearer(ctx context.Context, a identity.WorkerReadAudience,
	h identity.WorkerHolder, c identity.WorkerClaim,
) (string, error) {
	if s == nil || s.db == nil {
		return "", workerReadFault(ctx)
	}
	if _, ok := workerBearerDigest(h.Proof); !ok || h.Proof == s.proof || !validExecutionRead(a, c) {
		return "", identity.WorkerRuntimeFault(403001)
	}
	token, err := NewWorkerServiceBearer()
	if err != nil {
		return "", err
	}
	digest, _ := workerBearerDigest(token)
	const insert = `INSERT INTO identity_auth.worker_execution_read
 (token_digest,holder_proof,reader_proof,audience,task_id,attempt_id,claim_id,epoch,issued_at,expires_at)
 SELECT $1,h.certificate_thumbprint,$2,$3,$4,$5,$6,$7,statement_timestamp(),
 LEAST(h.expires_at,$13::timestamptz,statement_timestamp()+interval '30 seconds')
 FROM identity_auth.worker_holder h
 WHERE h.certificate_thumbprint=$8 AND h.tenant_id=$9 AND h.environment_ref=$10
 AND h.lane_key=$11 AND h.worker_ref=$12 AND h.revoked_at IS NULL
 AND h.not_before<=statement_timestamp() AND h.expires_at>statement_timestamp()
 AND $13::timestamptz>statement_timestamp() AND $14::timestamptz<=statement_timestamp()
 AND NOT pg_is_in_recovery()`
	result, err := s.db.ExecContext(ctx, insert, digest[:], s.proof, string(a), c.Task, c.Attempt, c.Claim, c.Epoch,
		h.Proof, h.Tenant, h.Environment, h.Lane, h.Instance, s.expires, s.notBefore)
	if err != nil || ctx.Err() != nil {
		return "", workerReadFault(ctx)
	}
	count, err := result.RowsAffected()
	if err != nil || count > 1 {
		return "", workerReadFault(ctx)
	}
	if count != 1 {
		return "", identity.WorkerRuntimeFault(403001)
	}
	return token, nil
}

// WorkerExecutionReadVerifier uses a separate read-only role on the Identity
// primary. Only a trusted service adapter may pass the verified TLS leaf proof.
// It is not the public Worker bearer authority and never uses a positive cache.
type WorkerExecutionReadVerifier struct{ DB *sql.DB }

func (s WorkerExecutionReadVerifier) VerifyWorkerExecutionRead(ctx context.Context, token, readerProof string,
	a identity.WorkerReadAudience, c identity.WorkerClaim,
) (identity.WorkerHolder, error) {
	digest, ok := workerBearerDigest(token)
	if _, proofOK := workerBearerDigest(readerProof); !ok || !proofOK || !validExecutionRead(a, c) {
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(401001)
	}
	if s.DB == nil {
		return identity.WorkerHolder{}, workerReadFault(ctx)
	}
	const query = `SELECT h.tenant_id,h.environment_ref,h.lane_key,h.worker_ref,h.certificate_thumbprint
 FROM identity_auth.worker_execution_read r JOIN identity_auth.worker_holder h
 ON r.holder_proof=h.certificate_thumbprint
 WHERE r.token_digest=$1 AND r.reader_proof=$2 AND r.audience=$3
 AND r.task_id=$4 AND r.attempt_id=$5 AND r.claim_id=$6 AND r.epoch=$7
 AND r.issued_at<=statement_timestamp() AND r.expires_at>statement_timestamp()
 AND h.revoked_at IS NULL AND h.not_before<=statement_timestamp() AND h.expires_at>statement_timestamp()
 AND NOT pg_is_in_recovery()`
	var h identity.WorkerHolder
	err := s.DB.QueryRowContext(ctx, query, digest[:], readerProof, string(a), c.Task, c.Attempt, c.Claim, c.Epoch).
		Scan(&h.Tenant, &h.Environment, &h.Lane, &h.Instance, &h.Proof)
	if ctx.Err() != nil {
		return identity.WorkerHolder{}, workerReadFault(ctx)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(401001)
	}
	if err != nil {
		return identity.WorkerHolder{}, workerReadFault(ctx)
	}
	return h, nil
}

var _ identity.WorkerReadCredentialSource = (*WorkerExecutionReadIssuer)(nil)
