package pgstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"regexp"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// WorkerBearerAuthority reads a current fact from the primary identity DB.
// Only a dedicated read role should be used here, never the provisioning role.
// This adapter never caches results or returns a raw database error to callers.
type WorkerBearerAuthority struct{ DB *sql.DB }

var workerBearerAudience = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

const coordinationAudience = identity.WorkerCoordinationAudience

func workerBearerDigest(token string) ([32]byte, bool) {
	var zero [32]byte
	if len(token) != 43 {
		return zero, false
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(token)
	defer clear(raw)
	if e != nil || len(raw) != 32 {
		return zero, false
	}
	// The provisioning interface supplies a canonical encoding. Hash that exact
	// bearer representation so different strings never share a lookup handle.
	return sha256.Sum256([]byte(token)), true
}

// VerifyWorkerBearer serves existing Identity operations with a deployment-selected audience.
// Those operations compare their own TLS peer after this read; only the dedicated
// coordination entry below accepts an attested proof from another service.
func (s WorkerBearerAuthority) VerifyWorkerBearer(
	ctx context.Context, token, audience string,
) (identity.WorkerBearerFact, error) {
	// Coordination requires proof at lookup time; the generic reader cannot stand in for it.
	if audience == coordinationAudience {
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(401001)
	}
	return s.verifyBearer(ctx, token, audience, "")
}

// VerifyWorkerRuntime is the Identity-side read for Governance coordination.
// Its caller must attest the thumbprint from the verified Worker TLS connection.
// A different holder must not learn whether the token would otherwise be expired.
// This method is not an HTTP handler or a replacement for caller authentication.
func (s WorkerBearerAuthority) VerifyWorkerRuntime(
	ctx context.Context, token, certificateProof string,
) (identity.WorkerBearerFact, error) {
	if _, ok := workerBearerDigest(certificateProof); !ok {
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(401001)
	}
	return s.verifyBearer(ctx, token, coordinationAudience, certificateProof)
}

func (s WorkerBearerAuthority) verifyBearer(
	ctx context.Context, token, audience, proof string,
) (identity.WorkerBearerFact, error) {
	// Only the lookup digest leaves this process for the database.
	// Raw bearer material must not be passed as a query argument or logged.
	digest, ok := workerBearerDigest(token)
	if !ok || !workerBearerAudience.MatchString(audience) {
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(401001)
	}
	if s.DB == nil {
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(503002)
	}
	var f identity.WorkerBearerFact
	f.Subject = "WORKER"
	var started, unexpired, primary bool
	// A coordination read matches bearer, audience and proof in the same snapshot.
	// Empty proof is internal-only and preserves the existing generic reader.
	// Both lifecycle windows use the database clock to avoid cross-process drift.
	const query = `SELECT h.tenant_id,h.environment_ref,h.lane_key,h.worker_ref,h.certificate_thumbprint,b.audience,
 GREATEST(h.not_before,b.not_before),LEAST(h.expires_at,b.expires_at),
 h.revoked_at IS NULL AND b.revoked_at IS NULL,
 GREATEST(h.not_before,b.not_before)<=statement_timestamp(),
 LEAST(h.expires_at,b.expires_at)>statement_timestamp(),NOT pg_is_in_recovery()
 FROM identity_auth.worker_bearer b JOIN identity_auth.worker_holder h USING (certificate_thumbprint)
 WHERE b.token_digest=$1 AND b.audience=$2 AND ($3::text='' OR h.certificate_thumbprint=$3)`
	e := s.DB.QueryRowContext(ctx, query, digest[:], audience, proof).Scan(
		&f.Holder.Tenant, &f.Holder.Environment, &f.Holder.Lane, &f.Holder.Instance,
		&f.Holder.Proof, &f.Audience, &f.NotBefore, &f.Expires, &f.Active, &started, &unexpired, &primary,
	)
	// A bearer with the wrong proof is indistinguishable from a missing bearer.
	if errors.Is(e, sql.ErrNoRows) {
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(401001)
	}
	// A replica may lag a revocation; even a matching replica row cannot authorize.
	// Cancellation also invalidates a fact read before the HTTP caller can use it.
	if e != nil || !primary || ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(504001)
		}
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(503002)
	}
	// Revoked and not-yet-active credentials must not be reported as merely expired.
	// Confirmed expiry is actionable only after the holder and credential have matched.
	if !started || !f.Active {
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(401001)
	}
	if !unexpired {
		return identity.WorkerBearerFact{}, identity.WorkerRuntimeFault(401002)
	}
	return f, nil
}

// GatewayWorkerHolderAuthority resolves the certificate proof attested by an
// already authenticated model/MCP gateway. It is intentionally independent of
// a service bearer: rotating or revoking one bearer must not change the holder
// identity. Revoking the holder invalidates both paths, even after rotation.
// The gateway must authenticate the actual Worker transport before attesting it.
type GatewayWorkerHolderAuthority struct {
	db                         *sql.DB
	modelAudience, mcpAudience string
}

func NewGatewayWorkerHolderAuthority(db *sql.DB, modelAudience, mcpAudience string) (*GatewayWorkerHolderAuthority, error) {
	if db == nil || !workerBearerAudience.MatchString(modelAudience) || !workerBearerAudience.MatchString(mcpAudience) || modelAudience == mcpAudience {
		return nil, identity.WorkerRuntimeFault(500002)
	}
	return &GatewayWorkerHolderAuthority{db, modelAudience, mcpAudience}, nil
}

func (s *GatewayWorkerHolderAuthority) ResolveGatewayWorker(ctx context.Context, audience, proof string) (identity.WorkerHolder, error) {
	if s == nil || s.db == nil {
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(503002)
	}
	if _, ok := workerBearerDigest(proof); !ok || (audience != s.modelAudience && audience != s.mcpAudience) {
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(403001)
	}
	var h identity.WorkerHolder
	var active, primary bool
	err := s.db.QueryRowContext(ctx, `SELECT tenant_id,environment_ref,lane_key,worker_ref,certificate_thumbprint,
 revoked_at IS NULL AND not_before<=statement_timestamp() AND expires_at>statement_timestamp(), NOT pg_is_in_recovery()
 FROM identity_auth.worker_holder WHERE certificate_thumbprint=$1`, proof).Scan(&h.Tenant, &h.Environment, &h.Lane, &h.Instance, &h.Proof, &active, &primary)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(403001)
	}
	if err != nil || !primary || ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return identity.WorkerHolder{}, identity.WorkerRuntimeFault(504001)
		}
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(503002)
	}
	if !active || h.Proof != proof {
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(403001)
	}
	return h, nil
}

// WorkerWorkloadProvisioner is an offline/deployment-owned adapter, not an
// HTTP handler. Its caller must obtain scope from the trusted workload
// scheduler, never from a Worker self-registration request. Use the distinct
// provisioning database role; runtime readers cannot call these writes.
type WorkerWorkloadProvisioner struct {
	db        *sql.DB
	roots     *x509.CertPool
	audiences map[string]bool
}

func NewWorkerWorkloadProvisioner(db *sql.DB, roots *x509.CertPool, audiences []string) (*WorkerWorkloadProvisioner, error) {
	if db == nil || roots == nil || len(audiences) == 0 {
		return nil, identity.WorkerRuntimeFault(500002)
	}
	allowed := map[string]bool{}
	for _, audience := range audiences {
		if !workerBearerAudience.MatchString(audience) || allowed[audience] {
			return nil, identity.WorkerRuntimeFault(500002)
		}
		allowed[audience] = true
	}
	return &WorkerWorkloadProvisioner{db, roots.Clone(), allowed}, nil
}

// NewWorkerServiceBearer generates the original credential for provisioning.
// Keep the original secret and validity window in the caller's secure store
// through an unknown registration result; never generate a replacement retry.
func NewWorkerServiceBearer() (string, error) {
	var raw [32]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return "", identity.WorkerRuntimeFault(503002)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// RegisterHolder verifies the leaf and chain against deployment trust, derives
// the exact proof from DER and stores immutable scope and validity. A replay
// with the same certificate/scope cannot extend validity or revive revocation.
func (p *WorkerWorkloadProvisioner) RegisterHolder(ctx context.Context, scope identity.WorkerHolder, chain []*x509.Certificate) (identity.WorkerHolder, error) {
	fail := func(code int) (identity.WorkerHolder, error) {
		return identity.WorkerHolder{}, identity.WorkerRuntimeFault(code)
	}
	if p == nil || p.db == nil || p.roots == nil {
		return fail(503002)
	}
	for _, v := range []string{scope.Tenant, scope.Environment, scope.Lane, scope.Instance} {
		if !workerBearerAudience.MatchString(v) {
			return fail(400003)
		}
	}
	if scope.Proof != "" || len(chain) == 0 || len(chain) > 10 || chain[0] == nil {
		return fail(400003)
	}
	leaf, err := x509.ParseCertificate(chain[0].Raw)
	if err != nil || leaf.IsCA {
		return fail(403001)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		if cert == nil {
			return fail(403001)
		}
		parsed, e := x509.ParseCertificate(cert.Raw)
		if e != nil {
			return fail(403001)
		}
		intermediates.AddCert(parsed)
	}
	verified, err := leaf.Verify(x509.VerifyOptions{Roots: p.roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || len(verified) == 0 {
		return fail(403001)
	}
	start, end := leaf.NotBefore, leaf.NotAfter
	for _, path := range verified {
		for _, cert := range path {
			if cert.NotBefore.After(start) {
				start = cert.NotBefore
			}
			if cert.NotAfter.Before(end) {
				end = cert.NotAfter
			}
		}
	}
	if !end.After(time.Now()) || !end.After(start) {
		return fail(403001)
	}
	digest := sha256.Sum256(leaf.Raw)
	scope.Proof = base64.RawURLEncoding.EncodeToString(digest[:])
	if _, err := p.db.ExecContext(ctx, `INSERT INTO identity_auth.worker_holder(certificate_thumbprint,tenant_id,environment_ref,lane_key,worker_ref,not_before,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(certificate_thumbprint) DO NOTHING`, scope.Proof, scope.Tenant, scope.Environment, scope.Lane, scope.Instance, start, end); err != nil {
		return fail(503002)
	}
	var same bool
	if err := p.db.QueryRowContext(ctx, `SELECT tenant_id=$2 AND environment_ref=$3 AND lane_key=$4 AND worker_ref=$5 AND not_before=$6 AND expires_at=$7
 AND revoked_at IS NULL AND not_before<=statement_timestamp() AND expires_at>statement_timestamp() AND NOT pg_is_in_recovery()
 FROM identity_auth.worker_holder WHERE certificate_thumbprint=$1`, scope.Proof, scope.Tenant, scope.Environment, scope.Lane, scope.Instance, start, end).Scan(&same); err != nil {
		return fail(503002)
	}
	if !same {
		return fail(409001)
	}
	return scope, nil
}

// RegisterBearer persists only a digest with a fixed short validity interval.
// The holder row lock orders provisioning with holder revocation. Replaying
// the original secret/window is harmless; changing its audience, holder or
// interval is a conflict, and a revoked credential is never reactivated.
func (p *WorkerWorkloadProvisioner) RegisterBearer(ctx context.Context, h identity.WorkerHolder, audience, token string, from, until time.Time) error {
	if p == nil || p.db == nil {
		return identity.WorkerRuntimeFault(503002)
	}
	digest, ok := workerBearerDigest(token)
	_, proofOK := workerBearerDigest(h.Proof)
	from, until = from.UTC().Truncate(time.Microsecond), until.UTC().Truncate(time.Microsecond)
	if !ok || !proofOK || !p.audiences[audience] || from.IsZero() || !until.After(from) || until.Sub(from) > 5*time.Minute || !until.After(time.Now()) {
		return identity.WorkerRuntimeFault(400003)
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return identity.WorkerRuntimeFault(503002)
	}
	defer tx.Rollback()
	var eligible bool
	err = tx.QueryRowContext(ctx, `SELECT tenant_id=$2 AND environment_ref=$3 AND lane_key=$4 AND worker_ref=$5 AND revoked_at IS NULL
 AND not_before<=statement_timestamp() AND expires_at>statement_timestamp() AND not_before<=$6 AND expires_at>=$7 AND NOT pg_is_in_recovery()
 FROM identity_auth.worker_holder WHERE certificate_thumbprint=$1 FOR UPDATE`, h.Proof, h.Tenant, h.Environment, h.Lane, h.Instance, from, until).Scan(&eligible)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !eligible) {
		return identity.WorkerRuntimeFault(403001)
	}
	if err != nil {
		return identity.WorkerRuntimeFault(503002)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO identity_auth.worker_bearer(token_digest,certificate_thumbprint,audience,not_before,expires_at)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(token_digest) DO NOTHING`, digest[:], h.Proof, audience, from, until); err != nil {
		return identity.WorkerRuntimeFault(503002)
	}
	var same bool
	if err = tx.QueryRowContext(ctx, `SELECT certificate_thumbprint=$2 AND audience=$3 AND not_before=$4 AND expires_at=$5 AND revoked_at IS NULL
 FROM identity_auth.worker_bearer WHERE token_digest=$1 FOR UPDATE`, digest[:], h.Proof, audience, from, until).Scan(&same); err != nil {
		return identity.WorkerRuntimeFault(503002)
	}
	if !same {
		return identity.WorkerRuntimeFault(409002)
	}
	if err = tx.Commit(); err != nil {
		return identity.WorkerRuntimeFault(503002)
	}
	return nil
}

// RevokeHolder is terminal for this certificate and every issued bearer, but a
// new verified certificate can be separately registered by the provisioner.
// Repeated withdrawal preserves the original timestamp.
func (p *WorkerWorkloadProvisioner) RevokeHolder(ctx context.Context, proof string) error {
	if p == nil || p.db == nil {
		return identity.WorkerRuntimeFault(503002)
	}
	if _, ok := workerBearerDigest(proof); !ok {
		return identity.WorkerRuntimeFault(400003)
	}
	if _, err := p.db.ExecContext(ctx, `UPDATE identity_auth.worker_holder SET revoked_at=clock_timestamp() WHERE certificate_thumbprint=$1 AND revoked_at IS NULL`, proof); err != nil {
		return identity.WorkerRuntimeFault(503002)
	}
	var revoked bool
	err := p.db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM identity_auth.worker_holder WHERE certificate_thumbprint=$1`, proof).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.WorkerRuntimeFault(404001)
	}
	if err != nil || !revoked {
		return identity.WorkerRuntimeFault(503002)
	}
	return nil
}

// RevokeBearer withdraws only the named service credential. The authorized
// provisioner can identify it by its existing digest without handling a raw
// secret. Use RevokeHolder to withdraw the certificate and all its credentials.
func (p *WorkerWorkloadProvisioner) RevokeBearer(ctx context.Context, digest [32]byte) error {
	if p == nil || p.db == nil {
		return identity.WorkerRuntimeFault(503002)
	}
	if _, err := p.db.ExecContext(ctx, `UPDATE identity_auth.worker_bearer SET revoked_at=clock_timestamp() WHERE token_digest=$1 AND revoked_at IS NULL`, digest[:]); err != nil {
		return identity.WorkerRuntimeFault(503002)
	}
	var revoked bool
	err := p.db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM identity_auth.worker_bearer WHERE token_digest=$1`, digest[:]).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.WorkerRuntimeFault(404001)
	}
	if err != nil || !revoked {
		return identity.WorkerRuntimeFault(503002)
	}
	return nil
}

var _ identity.WorkerBearerAuthority = WorkerBearerAuthority{}
var _ identity.WorkerCoordinationAuthority = WorkerBearerAuthority{}
var _ identity.GatewayWorkerHolderAuthority = (*GatewayWorkerHolderAuthority)(nil)
