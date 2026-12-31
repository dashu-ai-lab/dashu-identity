package directorycheckpoint

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type ReplayOutcome string

const (
	ReplayDraining ReplayOutcome = "draining"
	ReplayIdle     ReplayOutcome = "idle"
	ReplayRetrying ReplayOutcome = "retrying"
	ReplayBlocked  ReplayOutcome = "blocked"
)

// ReplayCycle exposes only coarse counters. Confirmed counts acknowledgements
// observed in this cycle, not every change the remote services may have stored.
type ReplayCycle struct {
	Outcome    ReplayOutcome
	Confirmed  int
	RetryAfter time.Duration
}

type RunnerOptions struct {
	BatchSize      int
	IdleInterval   time.Duration
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	// Observe is optional and must return promptly. It receives no employee data,
	// cursor values, or raw errors.
	Observe func(ReplayCycle)
}

// Run replays an already-configured authoritative journal. It does not schedule
// production jobs, contact a vendor directly, or refresh employee verification.
// The caller should not restart a blocked runner until the issue is diagnosed.
func Run(ctx context.Context, source identity.BindingReplaySource, sink identity.BindingSyncBackend, opts RunnerOptions) error {
	return run(ctx, source, sink, opts, waitForCycle)
}

func run(ctx context.Context, source identity.BindingReplaySource, sink identity.BindingSyncBackend, opts RunnerOptions, wait func(context.Context, time.Duration) error) error {
	if source == nil || sink == nil || opts.BatchSize < 1 || opts.BatchSize > 50 || opts.IdleInterval <= 0 ||
		opts.InitialBackoff <= 0 || opts.MaxBackoff < opts.InitialBackoff {
		return ErrConfiguration
	}
	retry := opts.InitialBackoff
	for ctx.Err() == nil {
		confirmed, err := identity.ReplayBindingBatch(ctx, source, sink, opts.BatchSize)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cycle := ReplayCycle{Confirmed: confirmed}
		switch {
		case err != nil && replayBlocked(err):
			cycle.Outcome = ReplayBlocked
		case err != nil:
			cycle.Outcome, cycle.RetryAfter = ReplayRetrying, retry
			if retry > opts.MaxBackoff-retry {
				retry = opts.MaxBackoff
			} else {
				retry *= 2
			}
		default:
			retry = opts.InitialBackoff
			if confirmed == opts.BatchSize {
				cycle.Outcome = ReplayDraining
			} else {
				cycle.Outcome = ReplayIdle
			}
		}
		if opts.Observe != nil {
			opts.Observe(cycle)
		}
		switch cycle.Outcome {
		case ReplayBlocked:
			return err
		case ReplayDraining:
			continue
		case ReplayIdle:
			err = wait(ctx, opts.IdleInterval)
		case ReplayRetrying:
			err = wait(ctx, cycle.RetryAfter)
		}
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

func replayBlocked(err error) bool {
	if errors.Is(err, ErrConfiguration) || errors.Is(err, ErrJournalGap) || errors.Is(err, ErrJournalOrder) ||
		errors.Is(err, identity.ErrBindingReplayInvalid) || errors.Is(err, identity.ErrInvalidLogin) ||
		errors.Is(err, identity.ErrState) || errors.Is(err, identity.ErrRequestMismatch) ||
		errors.Is(err, identity.ErrCredentialExpired) || errors.Is(err, identity.ErrNotFound) {
		return true
	}
	var unconfirmed *identity.BindingSyncUnconfirmed
	if !errors.As(err, &unconfirmed) {
		// An unknown DB outcome includes possible checkpoint contention. Retry
		// from a fresh source read, not by resending the previous checkpoint ACK.
		return false
	}
	status := unconfirmed.Status
	return status != 0 && status != http.StatusOK && status != http.StatusRequestTimeout &&
		status != http.StatusTooManyRequests && (status < 500 || status >= 600)
}

func waitForCycle(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
