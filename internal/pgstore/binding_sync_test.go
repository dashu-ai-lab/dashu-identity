package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/directorycheckpoint"
	"github.com/dashu-ai-lab/dashu-identity/internal/identity"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

type directoryJournalFixture func(context.Context, directorycheckpoint.Scope, int64) (directorycheckpoint.JournalEntry, bool, error)

func (f directoryJournalFixture) NextBindingChange(ctx context.Context, scope directorycheckpoint.Scope, after int64) (directorycheckpoint.JournalEntry, bool, error) {
	return f(ctx, scope, after)
}

func TestPostgresDirectoryCheckpoint(t *testing.T) {
	ctx, admin, cfg := openTestPostgres(t)
	sqlBody, err := os.ReadFile("../directorycheckpoint/001_checkpoint.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, string(sqlBody)); err != nil {
		t.Fatal(err)
	}
	role := "checkpoint_" + identity.NewLoginSecret()
	quoted := pgx.Identifier{role}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE ROLE "+quoted+" NOLOGIN; GRANT USAGE ON SCHEMA employee_org_sync TO "+quoted+"; GRANT SELECT, INSERT, UPDATE(last_confirmed_position) ON employee_org_sync.binding_checkpoint TO "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
			t.Error(err)
		}
	})
	cfg.RuntimeParams["role"] = role
	dbA, dbB := stdlib.OpenDB(*cfg), stdlib.OpenDB(*cfg)
	defer dbA.Close()
	defer dbB.Close()
	scope := directorycheckpoint.Scope{TenantID: "tenant", EnvironmentRef: "test", ConnectionID: "corp"}
	until := time.Now().UTC().Truncate(time.Microsecond)
	first := identity.BindingSnapshot{SubjectID: "first", EmployeeID: "employee", Revision: 8, Active: false, VerifiedUntil: until}
	second := first
	second.Revision++
	second.Active = true
	journal := directoryJournalFixture(func(_ context.Context, got directorycheckpoint.Scope, after int64) (directorycheckpoint.JournalEntry, bool, error) {
		if got.TenantID != scope.TenantID || got.ConnectionID != scope.ConnectionID {
			return directorycheckpoint.JournalEntry{}, false, identity.ErrNotFound
		}
		switch after {
		case 0:
			return directorycheckpoint.JournalEntry{Position: 21, Snapshot: first}, true, nil
		case 21:
			return directorycheckpoint.JournalEntry{Position: 32, Snapshot: second}, true, nil
		case 32:
			return directorycheckpoint.JournalEntry{}, false, nil
		default:
			return directorycheckpoint.JournalEntry{}, false, identity.ErrState
		}
	})
	newSource := func(db *sql.DB, cfg directorycheckpoint.Scope) *directorycheckpoint.Source {
		t.Helper()
		s, err := directorycheckpoint.NewSource(db, journal, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	read := func(s *directorycheckpoint.Source) identity.BindingReplayItem {
		t.Helper()
		item, ok, err := s.NextBindingReplay(ctx)
		if !ok || err != nil {
			t.Fatalf("head unavailable: %v", err)
		}
		return item
	}
	a, b := newSource(dbA, scope), newSource(dbB, scope)
	firstA := read(a)
	firstB := read(b)
	if firstA != firstB || firstA.Snapshot != first {
		t.Fatal("worker recreation did not recover original unconfirmed snapshot")
	}
	// Race two writers for both the first insert and subsequent update.
	for step := 0; step < 2; step++ {
		itemA, itemB := read(a), read(b)
		want := []identity.BindingSnapshot{first, second}[step]
		if itemA != itemB || itemA.Snapshot != want {
			t.Fatal("journal position was skipped or confused with employee revision")
		}
		gate := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, s := range []*directorycheckpoint.Source{a, b} {
			wg.Add(1)
			go func(s *directorycheckpoint.Source) {
				defer wg.Done()
				<-gate
				errs <- s.ConfirmBindingReplay(ctx, itemA.AckRef)
			}(s)
		}
		close(gate)
		wg.Wait()
		left, right := <-errs, <-errs
		if !((left == nil && errors.Is(right, directorycheckpoint.ErrCheckpoint)) || (right == nil && errors.Is(left, directorycheckpoint.ErrCheckpoint))) {
			t.Fatalf("compare-and-advance did not choose one winner: %v / %v", left, right)
		}
	}
	restarted := newSource(dbB, scope)
	if _, pending, err := restarted.NextBindingReplay(ctx); err != nil || pending {
		t.Fatalf("restart retried a confirmed entry: pending=%t err=%v", pending, err)
	}
	if err := restarted.ConfirmBindingReplay(ctx, firstA.AckRef); !errors.Is(err, directorycheckpoint.ErrCheckpoint) {
		t.Fatalf("stale receipt could alter checkpoint: %v", err)
	}
	other := scope
	other.EnvironmentRef = "other-env"
	if found := read(newSource(dbB, other)); found.Snapshot != first {
		t.Fatal("environment checkpoint leaked across scope")
	}
	for _, q := range []string{`DELETE FROM employee_org_sync.binding_checkpoint`, `UPDATE employee_org_sync.binding_checkpoint SET tenant_id='other'`, `CREATE TABLE employee_org_sync.probe (id int)`} {
		var pe *pgconn.PgError
		if _, err := dbA.ExecContext(ctx, q); !errors.As(err, &pe) || pe.Code != "42501" {
			t.Fatalf("checkpoint role exceeded write scope for %q: %v", q, err)
		}
	}
}

func TestPostgresRejectsCheckpointInIdentityDatabase(t *testing.T) {
	ctx, db, _ := openTestPostgres(t, pilotSchemaMigrations...)
	migration, err := os.ReadFile("../directorycheckpoint/001_checkpoint.sql")
	if err != nil {
		t.Fatal(err)
	}
	var pe *pgconn.PgError
	if _, err = db.ExecContext(ctx, string(migration)); !errors.As(err, &pe) || pe.Code != "P0001" {
		t.Fatalf("checkpoint migration did not reject identity database: %v", err)
	}
}

func verifyBindingLifecycle(t *testing.T, ctx context.Context, db *sql.DB, cfg *pgx.ConnConfig, login *Login, store *SessionExchange) {
	t.Helper()
	role := "directory_" + identity.NewLoginSecret()
	quoted := pgx.Identifier{role}.Sanitize()
	if _, err := db.ExecContext(ctx, "CREATE ROLE "+quoted+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.ExecContext(context.Background(), "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
			t.Error(err)
		}
	})
	grants, err := os.ReadFile("../../schema/grant_directory_sync.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, strings.ReplaceAll(string(grants), `:"directory_role"`, quoted)); err != nil {
		t.Fatal(err)
	}
	copyCfg := cfg.Copy()
	copyCfg.RuntimeParams["role"] = role
	directoryDB := stdlib.OpenDB(*copyCfg)
	defer directoryDB.Close()
	for _, query := range []string{`SELECT access_digest FROM identity_platform_session`, `UPDATE identity_employee_binding SET employee_id='other'`, `CREATE TABLE identity_auth.probe (id int)`} {
		var pe *pgconn.PgError
		if _, err := directoryDB.ExecContext(ctx, query); !errors.As(err, &pe) || pe.Code != "42501" {
			t.Fatalf("directory role allowed %q: %v", query, err)
		}
	}
	sync := &BindingSync{DB: directoryDB, Environment: login.Environment, Tenant: login.Tenant, Connection: login.Connection, Corp: login.Corp, App: login.App}
	input := identity.BindingSnapshot{SubjectID: "user1", EmployeeID: "employee", Revision: 1, Active: true, VerifiedUntil: time.Now().UTC().Truncate(time.Microsecond).Add(10 * time.Minute)}
	snapshot := func(in identity.BindingSnapshot) identity.BindingReceipt {
		t.Helper()
		out, err := sync.SyncBinding(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := snapshot(input)
	if second := snapshot(input); second != first {
		t.Fatal("duplicate snapshot changed deadline")
	}
	mismatch := input
	mismatch.Active = false
	if _, err := sync.SyncBinding(ctx, mismatch); !errors.Is(err, identity.ErrRequestMismatch) {
		t.Fatalf("same revision mismatch: %v", err)
	}
	fresh := func() identity.SessionProof {
		return identity.SessionProof{KeyThumbprint: identity.NewLoginSecret(), ProofID: identity.NewLoginSecret(), ReplayUntil: time.Now().Add(time.Minute)}
	}
	issue := func() identity.PlatformSession {
		t.Helper()
		out, err := store.Exchange(ctx, readyExchange(t, ctx, login, fresh()))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	active := issue()
	pending := readyExchange(t, ctx, login, fresh())
	verifyOnline, verifyControl, syncHTTP := onlineVerificationFixture(t, store, sync)
	verifyOnline(active.AccessToken, identity.PlatformAudience, true, 200)
	verifyControl(active.AccessToken, 200)
	input.Revision = 2
	input.VerifiedUntil = input.VerifiedUntil.Add(time.Second)
	snapshot(input)
	if _, err := store.VerifyPlatformSession(ctx, active.AccessToken); err != nil {
		t.Fatal("continuous verification ended session", err)
	}
	input.Revision = 3
	input.Active = false
	snapshot(input)
	if _, err := store.VerifyPlatformSession(ctx, active.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("disabled binding still active: %v", err)
	}
	stale := input
	stale.Revision = 2
	stale.Active = true
	if _, err := sync.SyncBinding(ctx, stale); !errors.Is(err, identity.ErrState) {
		t.Fatalf("stale snapshot accepted: %v", err)
	}
	verifyOnline(active.AccessToken, identity.PlatformAudience, true, 403)
	verifyControl(active.AccessToken, 403)
	input.Revision = 4
	input.Active = true
	snapshot(input)
	verifyControl(active.AccessToken, 403)
	if _, err := store.VerifyPlatformSession(ctx, active.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("re-enabled binding resurrected session: %v", err)
	}
	if _, err := store.Exchange(ctx, pending); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("pre-disable login became usable: %v", err)
	}
	current := issue()
	input.Revision = 6
	snapshot(input) // missed revision -> conservative new login required
	if _, err := store.VerifyPlatformSession(ctx, current.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("revision gap allowed old session: %v", err)
	}
	current = issue()
	// A directory update over mTLS must be visible on the first subsequent /me.
	verifyControl(current.AccessToken, 200)
	disabled := input
	disabled.Revision = 7
	disabled.Active = false
	syncHTTP(disabled, current.AccessToken)
	verifyControl(current.AccessToken, 403)
	if _, err := store.VerifyPlatformSession(ctx, current.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("HTTP disable failed: %v", err)
	}
	input.Revision = 8
	snapshot(input)
	pending = readyExchange(t, ctx, login, fresh())
	type exchangeResult struct {
		out identity.PlatformSession
		err error
	}
	done := make(chan exchangeResult, 1)
	go func() { out, err := store.Exchange(ctx, pending); done <- exchangeResult{out, err} }()
	input.Revision = 9
	input.Active = false
	snapshot(input)
	res := <-done
	if res.err == nil {
		if _, err := store.VerifyPlatformSession(ctx, res.out.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
			t.Fatalf("concurrent issuance survived disable: %v", err)
		}
	} else if !errors.Is(res.err, identity.ErrIdentityDenied) {
		t.Fatalf("unexpected issuance race: %v", res.err)
	}
	input.Revision = 10
	input.Active = true
	snapshot(input)
	if _, err := store.Exchange(ctx, pending); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("old pending code recovered after race: %v", err)
	}
}
