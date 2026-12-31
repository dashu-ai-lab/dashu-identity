package pgstore

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func TestWorkflowInputIdentityPostgres(t *testing.T) {
	writer := workflowIssueTestDB(t, "IDENTITY_INPUT_TEST_WRITER_DSN")
	reader := workflowIssueTestDB(t, "IDENTITY_INPUT_TEST_READER_DSN")
	for _, tc := range []struct {
		name, variant string
		want          error
	}{
		{"有效身份", "active", nil},
		{"错证书", "proof", identity.ErrWorkflowNodeDenied},
		{"错令牌", "token", identity.ErrWorkflowNodeDenied},
		{"令牌撤权", "revoke_token", identity.ErrWorkflowNodeDenied},
		{"持有者撤权", "revoke_holder", identity.ErrWorkflowNodeDenied},
		{"已过期", "expired", identity.ErrWorkflowNodeDenied},
		{"未生效", "future", identity.ErrWorkflowNodeDenied},
		{"超持有者期限", "outside", identity.ErrWorkflowNodeDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, proof := seedWorkflowInputIdentity(t, writer, tc.variant)
			s := WorkflowInputIdentity{DB: reader}
			if tc.variant == "proof" {
				proof = strings.Repeat("a", 64)
			}
			if tc.variant == "token" {
				token, _ = NewWorkerServiceBearer()
			}
			fact, err := s.VerifyWorkflowInput(t.Context(), token, proof)
			if !errors.Is(err, tc.want) {
				t.Fatalf("unexpected verify error: %v", err)
			}
			if tc.want == nil {
				if fact.Holder != "engine" || fact.Tenant != "tenant" || fact.Environment != "test" ||
					fact.Audience != identity.WorkflowInputAudience || fact.Proof != proof {
					t.Fatal("wrong binding")
				}
				revokeWorkflowInput(t, writer, proof, "revoke_holder")
				_, err := s.VerifyWorkflowInput(t.Context(), token, proof)
				if !errors.Is(err, identity.ErrWorkflowNodeDenied) {
					t.Fatal("stale positive fact")
				}
			} else if fact != (identity.WorkflowInputFact{}) {
				t.Fatal("denial leaked fact")
			}
		})
	}
	t.Run("读角色无写权", func(t *testing.T) {
		_, err := reader.Exec(`UPDATE identity_auth.workflow_input_holder SET revoked_at=now()`)
		if err == nil {
			t.Fatal("reader can revoke")
		}
	})
}

func seedWorkflowInputIdentity(t *testing.T, db *sql.DB, variant string) (string, string) {
	t.Helper()
	token, err := NewWorkerServiceBearer()
	if err != nil {
		t.Fatal(err)
	}
	digest, ok := identity.WorkflowInputDigest(token)
	if !ok {
		t.Fatal("invalid generated token")
	}
	proof := hex.EncodeToString(digest[:])
	now := time.Now().UTC()
	start, end := now.Add(-time.Minute), now.Add(time.Minute)
	from, until := start, end
	switch variant {
	case "expired":
		from, until = start, now.Add(-time.Second)
	case "future":
		from = now.Add(time.Second * 30)
	case "outside":
		until = end.Add(time.Minute)
	}
	_, err = db.Exec(`INSERT INTO identity_auth.workflow_input_holder
 (certificate_thumbprint,tenant_id,environment_ref,engine_ref,not_before,expires_at)
 VALUES($1,'tenant','test','engine',$2,$3)`, proof, start, end)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO identity_auth.workflow_input_bearer
 (token_digest,certificate_thumbprint,not_before,expires_at) VALUES($1,$2,$3,$4)`, digest[:], proof, from, until)
	if err != nil {
		t.Fatal(err)
	}
	revokeWorkflowInput(t, db, proof, variant)
	return token, proof
}

func revokeWorkflowInput(t *testing.T, db *sql.DB, proof, variant string) {
	t.Helper()
	var query string
	switch variant {
	case "revoke_token":
		query = `UPDATE identity_auth.workflow_input_bearer SET revoked_at=now()
 WHERE certificate_thumbprint=$1`
	case "revoke_holder":
		query = `UPDATE identity_auth.workflow_input_holder SET revoked_at=now()
 WHERE certificate_thumbprint=$1`
	default:
		return
	}
	if _, err := db.Exec(query, proof); err != nil {
		t.Fatal(err)
	}
}
