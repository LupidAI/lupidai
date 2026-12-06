package agentum

import (
	"context"
	"errors"
	"math"
	"time"
)

// EnqueueAuditEvent pushes an audit event onto the durable buffered flusher.
//
// The flusher goroutine is started lazily on first call. Delivery is
// best-effort but durable: events are batched (default 50 per batch) and
// failed POSTs are retried with exponential backoff on 5xx / network errors.
// A 401 triggers the optional token-refresh hook and a single retry.
//
// Drop-oldest semantics: when the internal channel is full, the oldest
// buffered event is discarded to make room for the newest, and the
// registered audit error handler (if any) is invoked with the dropped event
// and a non-nil error. This keeps the caller non-blocking.
//
// Returns an error only if the client has been Closed.
func (c *Client) EnqueueAuditEvent(ev AuditIngestRequest) error {
	// Sprint 3.3 — stamp the active trace id on the event at enqueue
	// time so the event keeps its original span context through the
	// flush pipeline.
	if ev.TraceID == "" {
		ev.TraceID = c.CurrentTraceContext().TraceID
	}
	c.auditMu.Lock()
	if c.auditClosed {
		c.auditMu.Unlock()
		return errors.New("agentum: client is closed")
	}
	if !c.auditStarted {
		c.startAuditFlusherLocked()
	}
	ch := c.auditCh
	c.auditMu.Unlock()

	// Non-blocking send with drop-oldest on backpressure.
	select {
	case ch <- ev:
		return nil
	default:
	}
	// Full: drop oldest, then push newest.
	select {
	case dropped := <-ch:
		if c.auditErrorHandler != nil {
			c.auditErrorHandler([]AuditIngestRequest{dropped}, errors.New("agentum: audit buffer full, oldest event dropped"))
		}
	default:
	}
	select {
	case ch <- ev:
	default:
		if c.auditErrorHandler != nil {
			c.auditErrorHandler([]AuditIngestRequest{ev}, errors.New("agentum: audit buffer full, new event dropped"))
		}
	}
	return nil
}

// startAuditFlusherLocked starts the flusher goroutine. Caller must hold auditMu.
func (c *Client) startAuditFlusherLocked() {
	if c.auditBufferSize == 0 {
		c.auditBufferSize = 1024
	}
	if c.auditBatchSize == 0 {
		c.auditBatchSize = 50
	}
	c.auditCh = make(chan AuditIngestRequest, c.auditBufferSize)
	c.auditDone = make(chan struct{})
	c.auditStarted = true

	go c.auditFlushLoop(c.auditCh, c.auditDone)
}

// auditFlushLoop reads events, groups them into batches, and POSTs them.
// It exits after ch is closed AND fully drained.
func (c *Client) auditFlushLoop(ch <-chan AuditIngestRequest, done chan<- struct{}) {
	defer close(done)

	const maxBackoff = 10 * time.Second
	flushInterval := 500 * time.Millisecond

	for {
		batch, ok := c.collectBatch(ch, flushInterval)
		if len(batch) > 0 {
			c.deliverBatch(batch, maxBackoff)
		}
		if !ok {
			return
		}
	}
}

// collectBatch blocks until at least one event is available (or ch is closed),
// then collects up to auditBatchSize events without blocking further.
// The second return is false when the channel is closed and no more events
// will ever arrive (drained).
func (c *Client) collectBatch(ch <-chan AuditIngestRequest, flushInterval time.Duration) ([]AuditIngestRequest, bool) {
	batch := make([]AuditIngestRequest, 0, c.auditBatchSize)
	// Block for the first event (or channel close).
	ev, ok := <-ch
	if !ok {
		return batch, false
	}
	batch = append(batch, ev)

	timer := time.NewTimer(flushInterval)
	defer timer.Stop()

	for len(batch) < c.auditBatchSize {
		select {
		case ev, ok := <-ch:
			if !ok {
				return batch, false
			}
			batch = append(batch, ev)
		case <-timer.C:
			return batch, true
		}
	}
	return batch, true
}

// deliverBatch POSTs a batch with exponential-backoff retries on 5xx/network
// errors. A 401 triggers the token-refresh hook (if configured) and exactly
// one retry. The outer context is detached from any caller context so that
// background flushing proceeds even after the originating request is done.
func (c *Client) deliverBatch(batch []AuditIngestRequest, maxBackoff time.Duration) {
	const maxAttempts = 5
	var lastErr error
	refreshedOnce := false

	for attempt := 0; attempt < maxAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := c.postBatch(ctx, batch)
		cancel()

		if err == nil {
			return
		}
		lastErr = err

		var apiErr *AgentumError
		if errors.As(err, &apiErr) {
			if apiErr.StatusCode == 401 && !refreshedOnce && c.tokenRefreshHook != nil {
				refreshedOnce = true
				rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
				newToken, rerr := c.tokenRefreshHook(rctx)
				rcancel()
				if rerr == nil && newToken != "" {
					c.SetToken(newToken)
					continue // retry immediately with fresh token
				}
				// refresh failed — fall through to error handler
				break
			}
			// 4xx other than 401 is not retried (client error).
			if apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 {
				break
			}
		}

		// backoff: 200ms, 400ms, 800ms... capped.
		backoff := time.Duration(math.Pow(2, float64(attempt))) * 200 * time.Millisecond
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
		select {
		case <-time.After(backoff):
		case <-c.shutdownSignal():
			// flusher is being drained; give up gracefully.
			if c.auditErrorHandler != nil {
				c.auditErrorHandler(batch, err)
			}
			return
		}
	}

	if c.auditErrorHandler != nil {
		c.auditErrorHandler(batch, lastErr)
	}
}

// shutdownSignal returns a channel that is closed when Close has been called.
// Used to short-circuit backoff sleeps during shutdown.
func (c *Client) shutdownSignal() <-chan struct{} {
	c.auditMu.Lock()
	defer c.auditMu.Unlock()
	if c.closeSignal == nil {
		c.closeSignal = make(chan struct{})
	}
	return c.closeSignal
}

// postBatch issues N individual POSTs to /audit/ingest — the server API accepts
// one event per request. Returns the first error encountered so the flusher
// can decide whether to retry.
func (c *Client) postBatch(ctx context.Context, batch []AuditIngestRequest) error {
	for _, ev := range batch {
		if err := c.post(ctx, "audit/ingest", ev, nil); err != nil {
			return err
		}
	}
	return nil
}

// Close stops the audit flusher, drains any buffered events within deadline
// (default 5s), and closes idle HTTP connections on the owned transport.
// Idempotent and safe to call multiple times.
func (c *Client) Close() error {
	return c.CloseWithTimeout(5 * time.Second)
}

// CloseWithTimeout is Close with an explicit drain deadline.
func (c *Client) CloseWithTimeout(deadline time.Duration) error {
	c.auditMu.Lock()
	if c.auditClosed {
		c.auditMu.Unlock()
		return nil
	}
	c.auditClosed = true
	ch := c.auditCh
	done := c.auditDone
	started := c.auditStarted
	if c.closeSignal == nil {
		c.closeSignal = make(chan struct{})
	}
	close(c.closeSignal)
	c.auditMu.Unlock()

	if started && ch != nil {
		close(ch)
		select {
		case <-done:
		case <-time.After(deadline):
			// drain deadline exceeded — proceed to transport cleanup
		}
	}

	if c.transportOwned {
		if tr, ok := c.http.Transport.(interface{ CloseIdleConnections() }); ok {
			tr.CloseIdleConnections()
		}
	}
	return nil
}
