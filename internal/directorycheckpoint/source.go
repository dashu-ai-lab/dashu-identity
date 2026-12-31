// Package directorycheckpoint persists delivery progress on the directory side.
// It does not use the identity database or store employee snapshots.
package directorycheckpoint

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strconv"
	"sync"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type Scope struct {
	TenantID, EnvironmentRef, ConnectionID string
}

type JournalEntry struct {
	Position int64
	Snapshot identity.BindingSnapshot
}

// Journal is the authoritative, durably ordered source for one connection. Its
// adapter must return the first committed entry after the supplied position,
// including ErrJournalGap (not empty or a later entry) if retained history cannot
// cover that position. Journal positions are not per-employee source revisions.
// The journal must not expose a position until no lower position can become
// visible later, even when records are produced in concurrent transactions.
type Journal interface {
	NextBindingChange(context.Context, Scope, int64) (JournalEntry, bool, error)
}

var (
	ErrConfiguration = errors.New("invalid directory checkpoint configuration")
	ErrJournalOrder  = errors.New("invalid directory journal position")
	ErrJournalGap    = errors.New("directory journal retained history does not cover checkpoint")
	ErrCheckpoint    = errors.New("directory checkpoint no longer matches")
	scopeID          = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
)

type pendingAdvance struct {
	ref           string
	from, through int64
}

// Source is one replay worker for a fixed scope. Workers must not share a
// Source within concurrent batches. Distinct workers use compare-and-advance
// to prevent stale acknowledgements from overwriting committed progress.
type Source struct {
	db      *sql.DB
	journal Journal
	scope   Scope
	mu      sync.Mutex
	pending pendingAdvance
}

var _ identity.BindingReplaySource = (*Source)(nil)

func NewSource(db *sql.DB, journal Journal, scope Scope) (*Source, error) {
	if db == nil || journal == nil || !scopeID.MatchString(scope.TenantID) || !scopeID.MatchString(scope.EnvironmentRef) ||
		!scopeID.MatchString(scope.ConnectionID) || scope.ConnectionID == "." || scope.ConnectionID == ".." {
		return nil, ErrConfiguration
	}
	return &Source{db: db, journal: journal, scope: scope}, nil
}

func (s *Source) NextBindingReplay(ctx context.Context) (identity.BindingReplayItem, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Discard a potentially ambiguous confirmation and re-read durable progress.
	s.pending = pendingAdvance{}
	var after int64
	err := s.db.QueryRowContext(ctx, `SELECT last_confirmed_position FROM employee_org_sync.binding_checkpoint
WHERE tenant_id=$1 AND environment_ref=$2 AND connection_id=$3`, s.scope.TenantID, s.scope.EnvironmentRef, s.scope.ConnectionID).Scan(&after)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return identity.BindingReplayItem{}, false, err
	}
	next, found, err := s.journal.NextBindingChange(ctx, s.scope, after)
	if !found || err != nil {
		return identity.BindingReplayItem{}, false, err
	}
	if next.Position <= after {
		return identity.BindingReplayItem{}, false, ErrJournalOrder
	}
	ref := strconv.FormatInt(after, 10) + ":" + strconv.FormatInt(next.Position, 10)
	s.pending = pendingAdvance{ref: ref, from: after, through: next.Position}
	return identity.BindingReplayItem{AckRef: ref, Snapshot: next.Snapshot}, true, nil
}

func (s *Source) ConfirmBindingReplay(ctx context.Context, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending
	if ref == "" || p.ref != ref {
		return ErrCheckpoint
	}
	// Clear before attempting the write. After an ambiguous commit only a new
	// read of the journal checkpoint can choose what to send next.
	s.pending = pendingAdvance{}
	var res sql.Result
	var err error
	if p.from == 0 {
		res, err = s.db.ExecContext(ctx, `INSERT INTO employee_org_sync.binding_checkpoint
(tenant_id,environment_ref,connection_id,last_confirmed_position) VALUES($1,$2,$3,$4)
ON CONFLICT (tenant_id,environment_ref,connection_id) DO NOTHING`, s.scope.TenantID, s.scope.EnvironmentRef, s.scope.ConnectionID, p.through)
	} else {
		res, err = s.db.ExecContext(ctx, `UPDATE employee_org_sync.binding_checkpoint SET last_confirmed_position=$5
WHERE tenant_id=$1 AND environment_ref=$2 AND connection_id=$3 AND last_confirmed_position=$4`, s.scope.TenantID, s.scope.EnvironmentRef, s.scope.ConnectionID, p.from, p.through)
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrCheckpoint
	}
	return nil
}
