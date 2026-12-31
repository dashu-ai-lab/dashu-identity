package pgstore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
	"github.com/dashu-ai-lab/dashu-identity/internal/provider/wecom"
)

const localTestEnvironment = "local-managed"
const localTestProvider = identity.LocalTestProvider
const wecomProvider = "wecom"

// LoginAuthorizer only starts browser authentication; it never issues platform credentials.
type LoginAuthorizer interface {
	AuthorizationURL(state string) (string, error)
}

type Login struct {
	DB                                                 *sql.DB
	Environment, Tenant, Connection, Corp, App, Origin string
	Provider                                           LoginAuthorizer
	// RequireAuthPolicy is set only by reviewed policy-managed deployment wiring.
	RequireAuthPolicy bool
	browserKey        [32]byte
	provider          string
}

// NewLocalTestLogin selects a non-production provider from trusted wiring, not callback input.
func NewLocalTestLogin(scope Login, provider LoginAuthorizer) (*Login, error) {
	if scope.Environment != localTestEnvironment || scope.DB == nil || provider == nil ||
		scope.Tenant == "" || scope.Connection == "" || scope.Corp == "" || scope.App == "" {
		return nil, errors.New("local test login requires an isolated, complete connection")
	}
	scope.Provider, scope.provider = provider, localTestProvider
	return &scope, nil
}

func (s *Login) providerName() string {
	if s.provider == localTestProvider && s.Environment == localTestEnvironment {
		return localTestProvider
	}
	if s.provider == "" && s.Environment != localTestEnvironment {
		return wecomProvider
	}
	// A mis-scoped local provider must not fall back to enterprise bindings.
	return ""
}

// ConfigureBrowserKey must be called before serving traffic. Replicas share the
// same dedicated key; rotation invalidates outstanding browser links.
func (s *Login) ConfigureBrowserKey(key []byte) error {
	if len(key) != len(s.browserKey) {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid login browser key length"))
	}
	copy(s.browserKey[:], key)
	if s.browserKey == [32]byte{} {
		return specconst.Wrap(specconst.CodeManagedConfigError, errors.New("invalid login browser key"))
	}
	return nil
}

func (s *Login) browserValue(purpose, id string) string {
	mac := hmac.New(sha256.New, s.browserKey[:])
	_, _ = mac.Write([]byte("identity-browser-v1:" + purpose + ":" + id))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

var (
	_ identity.LoginBackend   = (*Login)(nil)
	_ wecom.CallbackStore     = (*Login)(nil)
	_ wecom.EmployeeDirectory = (*Login)(nil)
)

func digest(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

func (s *Login) Create(r *http.Request, in identity.CreateInput, key string) (identity.LoginTransaction, error) {
	if in.ConnectionID != s.Connection || s.providerName() == "" {
		return identity.LoginTransaction{}, identity.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if s.browserKey == [32]byte{} {
		return identity.LoginTransaction{}, errors.New("login browser key not configured")
	}
	id := identity.NewLoginSecret()
	state := s.browserValue("state", id)
	var out identity.LoginTransaction
	tx, err := s.beginLoginOperation(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `INSERT INTO identity_login_transaction
 (environment_ref, tenant_id, connection_id, provider_tenant_id, provider_app_id, challenge, idem_key, id, state_digest, redirect_uri, client_state, status, device_key_thumbprint)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'created',NULLIF($12,''))
 ON CONFLICT (environment_ref,tenant_id,connection_id,provider_tenant_id,provider_app_id,challenge,idem_key) DO NOTHING
 RETURNING expires_at`, s.Environment, s.Tenant, s.Connection, s.Corp, s.App, in.CodeChallenge, key, id, digest(state), in.RedirectURI, in.ClientState, in.DeviceThumbprint).Scan(&out.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		var uri, clientState, deviceThumbprint string
		var originalStateDigest []byte
		var usable bool
		err = tx.QueryRowContext(ctx, `SELECT id,state_digest,expires_at,redirect_uri,client_state,COALESCE(device_key_thumbprint,''),status='created' AND expires_at>statement_timestamp()
 FROM identity_login_transaction WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3 AND provider_tenant_id=$4 AND provider_app_id=$5 AND challenge=$6 AND idem_key=$7`, s.Environment, s.Tenant, s.Connection, s.Corp, s.App, in.CodeChallenge, key).Scan(&id, &originalStateDigest, &out.ExpiresAt, &uri, &clientState, &deviceThumbprint, &usable)
		if err == nil {
			if uri != in.RedirectURI || clientState != in.ClientState || deviceThumbprint != in.DeviceThumbprint {
				return identity.LoginTransaction{}, identity.ErrRequestMismatch
			}
			if !usable || subtle.ConstantTimeCompare(originalStateDigest, digest(s.browserValue("state", id))) != 1 {
				return identity.LoginTransaction{}, identity.ErrState
			}
		}
	}
	if err != nil {
		return identity.LoginTransaction{}, err
	}
	if err = tx.Commit(); err != nil {
		return identity.LoginTransaction{}, err
	}
	out.ID = id
	out.AuthorizationURL = s.Origin + identity.Public + "/login-transactions/" + id + "/authorization?launch_ticket=" + s.browserValue("launch", id)
	return out, nil
}

func (s *Login) Authorization(r *http.Request, id, ticket string) (string, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if s.providerName() == "" || s.Provider == nil || s.browserKey == [32]byte{} ||
		subtle.ConstantTimeCompare([]byte(ticket), []byte(s.browserValue("launch", id))) != 1 {
		return "", identity.ErrNotFound
	}
	state := s.browserValue("state", id)
	tx, err := s.beginLoginOperation(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var present bool
	err = tx.QueryRowContext(ctx, `SELECT true FROM identity_login_transaction
 WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3 AND provider_tenant_id=$4 AND provider_app_id=$5 AND id=$6 AND state_digest=$7 AND status='created' AND expires_at>statement_timestamp()`, s.Environment, s.Tenant, s.Connection, s.Corp, s.App, id, digest(state)).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return "", identity.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return s.Provider.AuthorizationURL(state)
}

func (s *Login) Claim(ctx context.Context, connection, state string) (wecom.ClaimedLogin, error) {
	if connection != s.Connection || s.providerName() == "" {
		return wecom.ClaimedLogin{}, identity.ErrNotFound
	}
	claim := wecom.ClaimedLogin{ClaimRef: identity.NewLoginSecret(), TenantID: s.Tenant}
	stateDigest := digest(state)
	tx, err := s.beginLoginOperation(ctx)
	if err != nil {
		return wecom.ClaimedLogin{}, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `UPDATE identity_login_transaction
 SET status='processing', claim_digest=$7
 WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3 AND provider_tenant_id=$4 AND provider_app_id=$5 AND state_digest=$6 AND status='created' AND expires_at>clock_timestamp() RETURNING id`, s.Environment, s.Tenant, s.Connection, s.Corp, s.App, stateDigest, digest(claim.ClaimRef)).Scan(&claim.TransactionID)
	if errors.Is(err, sql.ErrNoRows) {
		var found bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM identity_login_transaction WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3 AND provider_tenant_id=$4 AND provider_app_id=$5 AND state_digest=$6)`, s.Environment, s.Tenant, s.Connection, s.Corp, s.App, stateDigest).Scan(&found)
		if err == nil && found {
			err = identity.ErrState
		} else if err == nil {
			err = identity.ErrNotFound
		}
	}
	if err != nil {
		return wecom.ClaimedLogin{}, err
	}
	if err = tx.Commit(); err != nil {
		return wecom.ClaimedLogin{}, err
	}
	return claim, nil
}

func (s *Login) ResolveActiveEmployee(ctx context.Context, tenant string, key identity.SubjectKey) (string, error) {
	if tenant != s.Tenant || !s.accepts(key) {
		return "", wecom.ErrRejected
	}
	var employee string
	err := s.DB.QueryRowContext(ctx, `SELECT employee_id FROM identity_employee_binding
 WHERE environment_ref=$1 AND tenant_id=$2 AND provider=$3 AND provider_tenant_id=$4
 AND provider_app_id=$5 AND provider_subject_id=$6 AND connection_id=$7
 AND active AND verified_until>statement_timestamp()`, s.Environment, s.Tenant,
		s.providerName(), s.Corp, s.App, key.ProviderSubjectID, s.Connection).Scan(&employee)
	if errors.Is(err, sql.ErrNoRows) {
		return "", wecom.ErrRejected
	}
	return employee, err
}

func (s *Login) Complete(ctx context.Context, claim wecom.ClaimedLogin, key identity.SubjectKey, employee string) (wecom.CompletedLogin, error) {
	if claim.TenantID != s.Tenant || claim.ClaimRef == "" || employee == "" || !s.accepts(key) {
		return wecom.CompletedLogin{}, wecom.ErrRejected
	}
	code := identity.NewLoginSecret()
	out := wecom.CompletedLogin{ExchangeCode: code}
	// Lock the binding while writing readiness; a concurrent disable either wins
	// first or follows this write. Future session exchange must recheck it again.
	lock := `identity_auth.lock_active_employee_binding($1,$2,$3,$4,$5,$8,$9)`
	if s.providerName() == localTestProvider {
		lock = `identity_auth.lock_active_local_test_employee_binding($1,$2,$3,'local-test',$4,$5,$8,$9)`
	}
	tx, err := s.beginLoginOperation(ctx)
	if err != nil {
		return wecom.CompletedLogin{}, err
	}
	defer tx.Rollback()
	// Both SQL fragments are fixed; callback values are always query parameters.
	err = tx.QueryRowContext(ctx, `WITH binding AS MATERIALIZED (SELECT `+lock+` AS verified_until)
 UPDATE identity_login_transaction AS tx SET status='ready',claim_digest=NULL,provider_subject_id=$8,employee_id=$9,
 exchange_digest=$10,exchange_expires_at=LEAST(tx.expires_at,clock_timestamp()+interval '60 seconds')
 FROM binding WHERE binding.verified_until>clock_timestamp() AND tx.environment_ref=$1 AND tx.tenant_id=$2
 AND tx.connection_id=$3 AND tx.provider_tenant_id=$4 AND tx.provider_app_id=$5 AND tx.id=$6
 AND tx.claim_digest=$7 AND tx.status='processing' AND tx.expires_at>clock_timestamp()
 RETURNING tx.redirect_uri,tx.client_state`, s.Environment, s.Tenant, s.Connection, s.Corp, s.App,
		claim.TransactionID, digest(claim.ClaimRef), key.ProviderSubjectID, employee, digest(code)).
		Scan(&out.RedirectURI, &out.ClientState)
	if errors.Is(err, sql.ErrNoRows) {
		return wecom.CompletedLogin{}, wecom.ErrRejected
	}
	if err != nil {
		return wecom.CompletedLogin{}, err
	}
	if err = tx.Commit(); err != nil {
		return wecom.CompletedLogin{}, err
	}
	return out, nil
}

func (s *Login) accepts(key identity.SubjectKey) bool {
	provider := s.providerName()
	return provider != "" && key.Valid() && key.Provider == provider &&
		key.ProviderTenantID == s.Corp && key.ProviderAppID == s.App
}

// lockEmployeeBinding preserves the original lock for existing deployments.
func (s *Login) lockEmployeeBinding(ctx context.Context, tx *sql.Tx, subject, employee string) (time.Time, error) {
	query := `SELECT identity_auth.lock_active_employee_binding($1,$2,$3,$4,$5,$6,$7)`
	switch s.providerName() {
	case localTestProvider:
		query = `SELECT identity_auth.lock_active_local_test_employee_binding($1,$2,$3,'local-test',$4,$5,$6,$7)`
	case wecomProvider:
	default:
		return time.Time{}, identity.ErrIdentityDenied
	}
	var binding sql.NullTime
	if err := tx.QueryRowContext(ctx, query, s.Environment, s.Tenant, s.Connection,
		s.Corp, s.App, subject, employee).Scan(&binding); err != nil {
		return time.Time{}, err
	}
	if !binding.Valid {
		return time.Time{}, identity.ErrIdentityDenied
	}
	return binding.Time, nil
}
