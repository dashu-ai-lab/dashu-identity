package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"
)

const BindingSyncOperation = "syncEmployeeBinding"

type BindingSnapshot struct {
	SubjectID, EmployeeID string
	Revision              int64
	Active                bool
	VerifiedUntil         time.Time
}

type BindingReceipt struct {
	SourceRevision int64     `json:"source_revision"`
	Active         bool      `json:"active"`
	VerifiedUntil  time.Time `json:"verified_until"`
}

type BindingSyncBackend interface {
	SyncBinding(context.Context, BindingSnapshot) (BindingReceipt, error)
}

// BindingReplayItem is an immutable source record. AckRef is a source-owned
// checkpoint token, not a provider subject ID or a locally generated revision.
type BindingReplayItem struct {
	AckRef   string
	Snapshot BindingSnapshot
}

// BindingReplaySource belongs to the authoritative directory workload. It must
// isolate connections and durably return the same head until confirmation.
// Confirm must compare-and-advance only that exact head, including across workers;
// an unknown confirm result requires a fresh read of the authoritative head.
// A source must not turn a missed event, incomplete scan, or provider error
// into a fabricated disabled/active snapshot.
type BindingReplaySource interface {
	NextBindingReplay(context.Context) (BindingReplayItem, bool, error)
	ConfirmBindingReplay(context.Context, string) error
}

var ErrBindingReplayInvalid = errors.New("invalid directory replay configuration or source item")

// ReplayBindingBatch re-reads the source checkpoint for each item (including
// after a restart). It never skips conflicts or rewrites timestamps/revisions.
// The caller owns scheduling and backoff. confirmed counts only acknowledged
// progress; after a confirmation error the source may already be one item ahead.
func ReplayBindingBatch(ctx context.Context, source BindingReplaySource, sink BindingSyncBackend, limit int) (confirmed int, err error) {
	if source == nil || sink == nil || limit < 1 || limit > 50 {
		return 0, ErrBindingReplayInvalid
	}
	seen := make(map[string]struct{}, limit)
	for confirmed < limit {
		if err = ctx.Err(); err != nil {
			return confirmed, err
		}
		item, pending, err := source.NextBindingReplay(ctx)
		if err != nil {
			return confirmed, fmt.Errorf("read directory checkpoint: %w", err)
		}
		if !pending {
			return confirmed, nil
		}
		if item.AckRef == "" || len(item.AckRef) > 256 || !validBindingSnapshot(item.Snapshot) {
			return confirmed, ErrBindingReplayInvalid
		}
		if _, duplicate := seen[item.AckRef]; duplicate {
			return confirmed, ErrBindingReplayInvalid
		}
		seen[item.AckRef] = struct{}{}
		if err = ctx.Err(); err != nil {
			return confirmed, err
		}
		receipt, err := sink.SyncBinding(ctx, item.Snapshot)
		if err != nil {
			return confirmed, fmt.Errorf("submit directory snapshot: %w", err)
		}
		if !bindingReceiptMatches(receipt, item.Snapshot) {
			return confirmed, &BindingSyncUnconfirmed{}
		}
		if err = ctx.Err(); err != nil {
			return confirmed, err
		}
		if err = source.ConfirmBindingReplay(ctx, item.AckRef); err != nil {
			return confirmed, fmt.Errorf("confirm directory checkpoint: %w", err)
		}
		confirmed++
	}
	return confirmed, nil
}

func bindingPathID(v string) bool { return identifier.MatchString(v) && v != "." && v != ".." }

func bindingReceiptMatches(out BindingReceipt, in BindingSnapshot) bool {
	return out.SourceRevision == in.Revision && out.Active == in.Active && out.VerifiedUntil.Equal(in.VerifiedUntil)
}

func validBindingSnapshot(in BindingSnapshot) bool {
	return bindingPathID(in.SubjectID) && identifier.MatchString(in.EmployeeID) && in.Revision > 0 &&
		!in.VerifiedUntil.IsZero() && in.VerifiedUntil.Nanosecond()%1000 == 0
}

// BindingSyncClient is for a trusted directory workload, never a desktop or
// browser. Its origin and connection are fixed when it is provisioned.
type BindingSyncClient struct {
	origin, connection string
	http               *http.Client
}

func NewBindingSyncClient(origin, connection string, roots *x509.CertPool, cert tls.Certificate) (*BindingSyncClient, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.RawPath != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!bindingPathID(connection) || roots == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, errors.New("invalid directory sync client configuration")
	}
	transport := &http.Transport{
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots.Clone(), Certificates: []tls.Certificate{cert}},
		IdleConnTimeout:        60 * time.Second,
		MaxIdleConnsPerHost:    4,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &BindingSyncClient{origin: "https://" + u.Host, connection: connection, http: &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *BindingSyncClient) CloseIdleConnections() { c.http.CloseIdleConnections() }

// BindingSyncUnconfirmed never carries employee data or a raw remote response.
// An HTTP status does not establish a commit. In particular a conflict is not
// permission to advance the source checkpoint or invent a fresh revision.
type BindingSyncUnconfirmed struct {
	Status    int
	RequestID string
}

func (e *BindingSyncUnconfirmed) Error() string {
	return fmt.Sprintf("directory snapshot not confirmed (status=%d request_id=%q)", e.Status, e.RequestID)
}

// SyncBinding sends one immutable snapshot. It does not schedule a retry or
// change the source revision/deadline; an ambiguous send permits exact replay.
func (c *BindingSyncClient) SyncBinding(ctx context.Context, in BindingSnapshot) (BindingReceipt, error) {
	var out BindingReceipt
	if !validBindingSnapshot(in) {
		return out, ErrInvalidLogin
	}
	body, err := json.Marshal(struct {
		EmployeeID    string    `json:"employee_id"`
		Revision      int64     `json:"source_revision"`
		Active        bool      `json:"active"`
		VerifiedUntil time.Time `json:"verified_until"`
	}{in.EmployeeID, in.Revision, in.Active, in.VerifiedUntil.UTC()})
	if err != nil {
		return out, ErrInvalidLogin
	}
	path := c.origin + Internal + "/connections/" + url.PathEscape(c.connection) + "/employee-bindings/" + url.PathEscape(in.SubjectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, path, bytes.NewReader(body))
	if err != nil {
		return out, ErrInvalidLogin
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return out, &BindingSyncUnconfirmed{}
	}
	defer res.Body.Close()
	unconfirmed := &BindingSyncUnconfirmed{Status: res.StatusCode}
	if ids := res.Header.Values("X-Request-ID"); len(ids) == 1 && identifier.MatchString(ids[0]) {
		unconfirmed.RequestID = ids[0]
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || err != nil || media != "application/json" || unconfirmed.RequestID == "" {
		return out, unconfirmed
	}
	const maxReceiptSize = 4096
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReceiptSize+1))
	if err != nil || len(raw) > maxReceiptSize {
		return out, unconfirmed
	}
	fields, ok := exactJSONObject(raw, "code", "message", "data")
	var code int
	var message string
	if !ok || json.Unmarshal(fields["code"], &code) != nil || code != 0 || json.Unmarshal(fields["message"], &message) != nil || message != "success" {
		return out, unconfirmed
	}
	data, ok := exactJSONObject(fields["data"], "source_revision", "active", "verified_until")
	if !ok || json.Unmarshal(data["source_revision"], &out.SourceRevision) != nil || json.Unmarshal(data["active"], &out.Active) != nil || json.Unmarshal(data["verified_until"], &out.VerifiedUntil) != nil ||
		!bindingReceiptMatches(out, in) {
		return BindingReceipt{}, unconfirmed
	}
	return out, nil
}

// Pilot consumes a complete authoritative snapshot, not a raw vendor event.
// Connection/tenant/environment are fixed by the configured service, never body fields.
func BindingSyncHandler(store BindingSyncBackend, connection string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("connection_id") != connection {
			writeJSON(w, 404, 404001, "binding connection unavailable", nil)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
			writeJSON(w, 400, 400001, "invalid request format", nil)
			return
		}
		var in BindingSnapshot
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		fields, ok := exactJSONObject(raw, "employee_id", "source_revision", "active", "verified_until")
		if err != nil || !ok || json.Unmarshal(fields["employee_id"], &in.EmployeeID) != nil || json.Unmarshal(fields["source_revision"], &in.Revision) != nil || json.Unmarshal(fields["active"], &in.Active) != nil || json.Unmarshal(fields["verified_until"], &in.VerifiedUntil) != nil {
			writeJSON(w, 400, 400001, "invalid binding snapshot", nil)
			return
		}
		in.SubjectID = r.PathValue("provider_subject_id")
		if !validBindingSnapshot(in) {
			writeJSON(w, 400, 400003, "invalid binding snapshot value", nil)
			return
		}
		if store == nil {
			writeJSON(w, 503, 503002, "directory sync unavailable", nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		out, err := store.SyncBinding(ctx, in)
		if err != nil {
			if errors.Is(err, ErrInvalidLogin) || errors.Is(err, ErrCredentialExpired) {
				writeJSON(w, 400, 400003, "invalid snapshot deadline", nil)
				return
			}
			status, code := mapLoginError(err)
			writeJSON(w, status, code, "binding synchronization rejected", nil)
			return
		}
		writeJSON(w, 200, 0, "success", out)
	})
}
