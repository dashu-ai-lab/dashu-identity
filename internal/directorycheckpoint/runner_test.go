package directorycheckpoint

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type scheduledReplaySource struct {
	items    []identity.BindingSnapshot
	position int
	readErr  error
	ack      func() error
}

func (s *scheduledReplaySource) NextBindingReplay(context.Context) (identity.BindingReplayItem, bool, error) {
	if s.readErr != nil {
		return identity.BindingReplayItem{}, false, s.readErr
	}
	if s.position >= len(s.items) {
		return identity.BindingReplayItem{}, false, nil
	}
	return identity.BindingReplayItem{AckRef: strconv.Itoa(s.position), Snapshot: s.items[s.position]}, true, nil
}

func (s *scheduledReplaySource) ConfirmBindingReplay(_ context.Context, ref string) error {
	if ref != strconv.Itoa(s.position) {
		return ErrCheckpoint
	}
	if s.ack != nil {
		return s.ack()
	}
	s.position++
	return nil
}

type scheduledReplaySink func(context.Context, identity.BindingSnapshot) (identity.BindingReceipt, error)

func (f scheduledReplaySink) SyncBinding(ctx context.Context, in identity.BindingSnapshot) (identity.BindingReceipt, error) {
	return f(ctx, in)
}

func replayItem(revision int64) identity.BindingSnapshot {
	return identity.BindingSnapshot{SubjectID: "subject", EmployeeID: "employee", Revision: revision,
		VerifiedUntil: time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)}
}

func replayReceipt(in identity.BindingSnapshot) identity.BindingReceipt {
	return identity.BindingReceipt{SourceRevision: in.Revision, Active: in.Active, VerifiedUntil: in.VerifiedUntil}
}

func TestRunBacksOffAndResumesWithoutSkipping(t *testing.T) {
	first, second := replayItem(8), replayItem(9)
	source := &scheduledReplaySource{items: []identity.BindingSnapshot{first}}
	var writes []identity.BindingSnapshot
	var waits []time.Duration
	var observed []ReplayCycle
	stop := &identity.BindingSyncUnconfirmed{Status: 409}
	sink := scheduledReplaySink(func(_ context.Context, in identity.BindingSnapshot) (identity.BindingReceipt, error) {
		writes = append(writes, in)
		switch len(writes) {
		case 1, 2, 3, 4:
			return identity.BindingReceipt{}, &identity.BindingSyncUnconfirmed{Status: 503}
		case 5:
			return replayReceipt(in), nil
		case 6:
			return identity.BindingReceipt{}, &identity.BindingSyncUnconfirmed{Status: 429}
		default:
			return identity.BindingReceipt{}, stop
		}
	})
	opts := RunnerOptions{BatchSize: 1, IdleInterval: 10 * time.Second, InitialBackoff: time.Second, MaxBackoff: 3 * time.Second,
		Observe: func(c ReplayCycle) { observed = append(observed, c) }}
	err := run(t.Context(), source, sink, opts, func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		if len(waits) > 6 {
			t.Fatal("unexpected extra wait")
		}
		if d == opts.IdleInterval {
			source.items = append(source.items, second)
		}
		return nil
	})
	wantWaits := []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 3 * time.Second, 10 * time.Second, time.Second}
	wantWrites := []identity.BindingSnapshot{first, first, first, first, first, second, second}
	if !errors.Is(err, stop) || source.position != 1 || !reflect.DeepEqual(waits, wantWaits) || !reflect.DeepEqual(writes, wantWrites) {
		t.Fatalf("unsafe replay: err=%v position=%d waits=%v writes=%d", err, source.position, waits, len(writes))
	}
	if len(observed) != 8 || observed[4] != (ReplayCycle{Outcome: ReplayDraining, Confirmed: 1}) ||
		observed[5] != (ReplayCycle{Outcome: ReplayIdle}) || observed[7] != (ReplayCycle{Outcome: ReplayBlocked}) {
		t.Fatalf("wrong observations: %#v", observed)
	}
}

func TestRunReloadsDurableHeadAfterAmbiguousConfirmation(t *testing.T) {
	first, second := replayItem(1), replayItem(2)
	source := &scheduledReplaySource{items: []identity.BindingSnapshot{first, second}}
	source.ack = func() error {
		source.position++
		source.ack = nil
		return errors.New("confirmation response lost after commit")
	}
	var writes []identity.BindingSnapshot
	sink := scheduledReplaySink(func(_ context.Context, in identity.BindingSnapshot) (identity.BindingReceipt, error) {
		writes = append(writes, in)
		return replayReceipt(in), nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := RunnerOptions{BatchSize: 1, IdleInterval: 10 * time.Second, InitialBackoff: time.Second, MaxBackoff: 3 * time.Second}
	var waits []time.Duration
	err := run(ctx, source, sink, opts, func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		if d == opts.IdleInterval || len(waits) > 2 {
			cancel()
			return ctx.Err()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || source.position != 2 || !reflect.DeepEqual(writes, []identity.BindingSnapshot{first, second}) ||
		!reflect.DeepEqual(waits, []time.Duration{time.Second, 10 * time.Second}) {
		t.Fatalf("checkpoint not reread: err=%v position=%d writes=%d waits=%v", err, source.position, len(writes), waits)
	}
}

func TestRunStopsOnJournalGapAndCancelsWait(t *testing.T) {
	source := &scheduledReplaySource{readErr: ErrJournalGap}
	sink := scheduledReplaySink(func(context.Context, identity.BindingSnapshot) (identity.BindingReceipt, error) {
		t.Fatal("journal gap reached the identity service")
		return identity.BindingReceipt{}, nil
	})
	opts := RunnerOptions{BatchSize: 1, IdleInterval: time.Minute, InitialBackoff: time.Second, MaxBackoff: 3 * time.Second}
	if err := run(t.Context(), source, sink, opts, func(context.Context, time.Duration) error {
		t.Fatal("journal gap was retried")
		return nil
	}); !errors.Is(err, ErrJournalGap) {
		t.Fatalf("journal gap was not surfaced: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts.Observe = func(c ReplayCycle) {
		if c.Outcome != ReplayIdle {
			t.Fatalf("empty source: %#v", c)
		}
		cancel()
	}
	source.readErr = nil
	if err := Run(ctx, source, sink, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("idle runner did not stop: %v", err)
	}
}
