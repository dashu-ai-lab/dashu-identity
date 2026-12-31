package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func verifyRefreshLifecycle(t *testing.T, ctx context.Context, db *sql.DB, login *Login, store, replica *SessionExchange) {
	t.Helper()
	device := identity.NewLoginSecret()
	proof := func() identity.SessionProof {
		return identity.SessionProof{KeyThumbprint: device, ProofID: identity.NewLoginSecret(), ReplayUntil: time.Now().Add(time.Minute)}
	}
	execute := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	issue := func() identity.PlatformSession {
		t.Helper()
		out, err := store.Exchange(ctx, readyExchange(t, ctx, login, proof()))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	original := issue()
	in := identity.SessionRenewalInput{SessionID: original.SessionID, RefreshToken: original.RefreshToken, IdempotencyKey: identity.NewLoginSecret(), Proof: proof()}
	deny := func(in identity.SessionRenewalInput, want error) {
		t.Helper()
		out, err := store.RenewSession(ctx, in)
		if !errors.Is(err, want) || out.SessionID != "" || out.AccessToken != "" || out.RefreshToken != "" {
			t.Fatalf("renewal rejection: got %v want %v", err, want)
		}
	}
	bad := in
	bad.RefreshToken = identity.NewLoginSecret()
	deny(bad, identity.ErrCredentialInvalid)
	bad = in
	bad.Proof.KeyThumbprint = identity.NewLoginSecret()
	deny(bad, identity.ErrCredentialInvalid)
	// No valid access token is required to refresh.
	execute(`UPDATE identity_platform_session SET access_expires_at=created_at+interval '1 microsecond',recover_until=created_at WHERE id=$1`, original.SessionID)
	if _, err := store.VerifyPlatformSession(ctx, original.AccessToken); !errors.Is(err, identity.ErrCredentialExpired) {
		t.Fatalf("expected expired access: %v", err)
	}
	// Force failure after inserting the history/proof, then retry same proof.
	execute(`ALTER TABLE identity_platform_session ADD CONSTRAINT test_renewal_rollback CHECK (refresh_generation=1) NOT VALID`)
	if out, err := store.RenewSession(ctx, in); err == nil || out.SessionID != "" {
		t.Fatal("failed rotation returned credentials")
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity_refresh_consumption WHERE session_id=$1`, original.SessionID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed rotation consumed refresh: %v", err)
	}
	execute(`ALTER TABLE identity_platform_session DROP CONSTRAINT test_renewal_rollback`)
	type result struct {
		out identity.PlatformSession
		err error
	}
	results := make(chan result, 8)
	for i := range cap(results) {
		req := in
		if i != 0 {
			req.Proof = proof()
		}
		on := store
		if i%2 == 1 {
			on = replica
		}
		go func() { out, err := on.RenewSession(ctx, req); results <- result{out, err} }()
	}
	var renewed identity.PlatformSession
	for i := range cap(results) {
		v := <-results
		if v.err != nil {
			t.Fatal(v.err)
		}
		if i == 0 {
			renewed = v.out
		}
		if renewed != v.out {
			t.Fatal("concurrent refresh issued different results")
		}
	}
	if renewed.SessionID != original.SessionID || !renewed.SessionExpiresAt.Equal(original.SessionExpiresAt) || renewed.RefreshToken == original.RefreshToken || renewed.AccessToken == original.AccessToken {
		t.Fatal("wrong generation")
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity_refresh_consumption WHERE session_id=$1 AND refresh_digest=$2`, original.SessionID, digest(original.RefreshToken)).Scan(&count); err != nil || count != 1 {
		t.Fatalf("one consumed credential required: %v", err)
	}
	deny(in, identity.ErrCredentialInvalid) // previously consumed proof
	if _, err := store.VerifyPlatformSession(ctx, original.AccessToken); !errors.Is(err, identity.ErrCredentialInvalid) {
		t.Fatalf("old access survived rotation: %v", err)
	}
	if _, err := store.VerifyPlatformSession(ctx, renewed.AccessToken); err != nil {
		t.Fatal(err)
	}
	next := identity.SessionRenewalInput{SessionID: original.SessionID, RefreshToken: renewed.RefreshToken, IdempotencyKey: in.IdempotencyKey, Proof: proof()}
	deny(next, identity.ErrRequestMismatch)
	next.IdempotencyKey = identity.NewLoginSecret()
	next.Proof = proof()
	third, err := replica.RenewSession(ctx, next)
	if err != nil {
		t.Fatal(err)
	}
	old := in
	old.Proof = proof()
	deny(old, identity.ErrState) // same key, superseded
	if _, err := store.VerifyPlatformSession(ctx, third.AccessToken); err != nil {
		t.Fatal("benign late retry revoked session", err)
	}
	old.IdempotencyKey = identity.NewLoginSecret()
	old.Proof = proof()
	old.Proof.KeyThumbprint = identity.NewLoginSecret()
	deny(old, identity.ErrCredentialInvalid)
	if _, err := store.VerifyPlatformSession(ctx, third.AccessToken); err != nil {
		t.Fatal("wrong device revoked session", err)
	}
	old.Proof = proof()
	deny(old, identity.ErrIdentityDenied) // valid proof, used token, different operation
	if _, err := store.VerifyPlatformSession(ctx, third.AccessToken); !errors.Is(err, identity.ErrIdentityDenied) {
		t.Fatalf("reuse did not revoke family: %v", err)
	}
	next.RefreshToken = third.RefreshToken
	next.IdempotencyKey = identity.NewLoginSecret()
	next.Proof = proof()
	deny(next, identity.ErrIdentityDenied)
	// A same-key retry after the recovery window must not revoke or issue again.
	another := issue()
	late := identity.SessionRenewalInput{SessionID: another.SessionID, RefreshToken: another.RefreshToken, IdempotencyKey: identity.NewLoginSecret(), Proof: proof()}
	latest, err := store.RenewSession(ctx, late)
	if err != nil {
		t.Fatal(err)
	}
	execute(`UPDATE identity_platform_session SET recover_until=created_at WHERE id=$1`, another.SessionID)
	late.Proof = proof()
	deny(late, identity.ErrState)
	if _, err = store.VerifyPlatformSession(ctx, latest.AccessToken); err != nil {
		t.Fatal(err)
	}
	// Expired refresh (but not absolute session) cannot renew.
	execute(`UPDATE identity_platform_session SET refresh_expires_at=created_at+interval '1 microsecond' WHERE id=$1`, another.SessionID)
	late.RefreshToken = latest.RefreshToken
	late.IdempotencyKey = identity.NewLoginSecret()
	late.Proof = proof()
	deny(late, identity.ErrCredentialExpired)
	// Absolute expiry prevents any use and permits bounded history cleanup.
	execute(`UPDATE identity_platform_session SET created_at=now()-interval '25 hours',access_expires_at=now()-interval '2 hours',refresh_expires_at=now()-interval '2 hours',session_expires_at=now()-interval '1 hour',recover_until=now()-interval '3 hours' WHERE id=$1`, another.SessionID)
	if err = store.PurgeExchangeSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM identity_refresh_consumption WHERE session_id=$1`, another.SessionID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired history cleanup: %v", err)
	}
	late.Proof = proof()
	deny(late, identity.ErrCredentialExpired)

	// Logout and rotation serialize on the same session: exactly one operation
	// wins when both use the original generation, never a revoked resurrection.
	racing := issue()
	racingIn := identity.SessionRenewalInput{SessionID: racing.SessionID, RefreshToken: racing.RefreshToken, IdempotencyKey: identity.NewLoginSecret(), Proof: proof()}
	rotateDone := make(chan result, 1)
	logoutDone := make(chan error, 1)
	logoutProof := proof()
	go func() { out, err := store.RenewSession(ctx, racingIn); rotateDone <- result{out, err} }()
	go func() {
		_, err := replica.RevokeSession(ctx, racing.SessionID, racing.AccessToken, identity.NewLoginSecret(), logoutProof)
		logoutDone <- err
	}()
	rotated, loggedOut := <-rotateDone, <-logoutDone
	if loggedOut == nil {
		if !errors.Is(rotated.err, identity.ErrIdentityDenied) || rotated.out.SessionID != "" {
			t.Fatalf("logout winner did not block rotation: %v", rotated.err)
		}
	} else if rotated.err != nil || !errors.Is(loggedOut, identity.ErrCredentialInvalid) {
		t.Fatalf("invalid logout/rotation outcome: %v / %v", rotated.err, loggedOut)
	}
	if _, err := store.VerifyPlatformSession(ctx, racing.AccessToken); err == nil {
		t.Fatal("old access survived race")
	}

	// A short remaining absolute session lifetime caps both new credential TTLs.
	near := issue()
	execute(`UPDATE identity_platform_session SET session_expires_at=now()+interval '2 minutes',access_expires_at=now()+interval '1 minute',refresh_expires_at=now()+interval '1 minute' WHERE id=$1`, near.SessionID)
	var deadline time.Time
	if err := db.QueryRowContext(ctx, `SELECT session_expires_at FROM identity_platform_session WHERE id=$1`, near.SessionID).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	nearIn := identity.SessionRenewalInput{SessionID: near.SessionID, RefreshToken: near.RefreshToken, IdempotencyKey: identity.NewLoginSecret(), Proof: proof()}
	capped, err := store.RenewSession(ctx, nearIn)
	if err != nil || !capped.SessionExpiresAt.Equal(deadline) || !capped.AccessExpiresAt.Equal(deadline) || !capped.RefreshExpiresAt.Equal(deadline) {
		t.Fatalf("renewal exceeded absolute deadline: %v", err)
	}
	execute(`UPDATE identity_employee_binding SET active=false`)
	nearIn.RefreshToken = capped.RefreshToken
	nearIn.IdempotencyKey = identity.NewLoginSecret()
	nearIn.Proof = proof()
	deny(nearIn, identity.ErrIdentityDenied)
	execute(`UPDATE identity_employee_binding SET active=true`)
}
