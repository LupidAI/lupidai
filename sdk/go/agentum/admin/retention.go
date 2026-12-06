package admin

import (
	"context"
	"net/url"
	"strconv"
	"time"

	"github.com/agentum/agentum-go/agentum"
)

// RetentionAPI is AdminClient's tiered retention sub-surface
// (Sprint 2.5.3.1).
//
// Wraps three routes:
//   - GET  /retention/status      — snapshot current tier sizes.
//   - POST /retention/run-now     — synchronous tick for one tenant.
//   - GET  /audit/cold            — decompress cold files in a window.
//
// Hot tier = ClickHouse audit_events; cold tier = zstd-compressed JSONL
// files under <retention_cold_storage_dir>/<tenant_id>/<yyyy-mm>/*.jsonl.zst.
// Per-tenant thresholds flow from the compliance profile's
// retention_hot_days / retention_cold_days.
type RetentionAPI struct {
	http *httpClient
}

// RetentionStatus mirrors the Rust crate's retention::RetentionStatus.
type RetentionStatus struct {
	TenantID          string `json:"tenant_id"`
	EffectiveHotDays  uint32 `json:"effective_hot_days"`
	EffectiveColdDays uint32 `json:"effective_cold_days"`
	HotEventCount     uint64 `json:"hot_event_count"`
	ColdFileCount     uint64 `json:"cold_file_count"`
	ColdBytesOnDisk   uint64 `json:"cold_bytes_on_disk"`
	ColdDir           string `json:"cold_dir"`
	NextRunAt         string `json:"next_run_at"`
}

// RetentionOutcome mirrors the Rust crate's retention::RetentionOutcome.
type RetentionOutcome struct {
	TenantID         string `json:"tenant_id"`
	HotToColdEvents  uint64 `json:"hot_to_cold_events"`
	HotToColdBytes   uint64 `json:"hot_to_cold_bytes"`
	HotToColdFiles   uint64 `json:"hot_to_cold_files"`
	ColdDeletedFiles uint64 `json:"cold_deleted_files"`
	ColdDeletedBytes uint64 `json:"cold_deleted_bytes"`
}

// ColdScanResponse is the shape returned by GET /audit/cold.
type ColdScanResponse struct {
	TenantID string                   `json:"tenant_id"`
	From     string                   `json:"from"`
	To       string                   `json:"to"`
	Limit    uint64                   `json:"limit"`
	Count    int                      `json:"count"`
	Events   []map[string]interface{} `json:"events"`
}

// ColdScanInput groups the optional query parameters for ScanCold.
type ColdScanInput struct {
	// TenantID — cross-tenant read, SuperAdmin only. Leave empty to target
	// the caller's own tenant.
	TenantID string
	// From / To — inclusive bounds. Zero values omit the param (server
	// defaults to the last 365d).
	From time.Time
	To   time.Time
	// Limit — max events returned, capped at 10 000. Zero falls back to
	// the server default (500).
	Limit uint64
}

// Status snapshots the hot + cold tier sizes for tenantID (or the caller's
// tenant if empty).
func (a *RetentionAPI) Status(
	ctx context.Context, tenantID string,
) (*RetentionStatus, error) {
	var out RetentionStatus
	if tenantID == "" {
		if err := a.http.get(ctx, "retention/status", &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	q := url.Values{}
	q.Set("tenant_id", tenantID)
	if err := a.http.getQuery(ctx, "retention/status", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunNow triggers a synchronous tiered transition for tenantID (or the
// caller's tenant if empty). Returns the tick outcome.
func (a *RetentionAPI) RunNow(
	ctx context.Context, tenantID string,
) (*RetentionOutcome, error) {
	var out RetentionOutcome
	path := "retention/run-now"
	if tenantID != "" {
		path = path + "?tenant_id=" + url.QueryEscape(tenantID)
	}
	if err := a.http.post(ctx, path, map[string]interface{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ScanCold decompresses cold files whose header window intersects
// [From, To] and returns matching events. Viewer role suffices.
func (a *RetentionAPI) ScanCold(
	ctx context.Context, input ColdScanInput,
) (*ColdScanResponse, error) {
	if !input.From.IsZero() && !input.To.IsZero() && input.From.After(input.To) {
		return nil, &agentum.AgentumError{
			Message: "RetentionAPI.ScanCold: From must be <= To",
		}
	}
	q := url.Values{}
	if input.TenantID != "" {
		q.Set("tenant_id", input.TenantID)
	}
	if !input.From.IsZero() {
		q.Set("from", input.From.UTC().Format(time.RFC3339))
	}
	if !input.To.IsZero() {
		q.Set("to", input.To.UTC().Format(time.RFC3339))
	}
	if input.Limit > 0 {
		q.Set("limit", strconv.FormatUint(input.Limit, 10))
	}
	var out ColdScanResponse
	if len(q) == 0 {
		if err := a.http.get(ctx, "audit/cold", &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	if err := a.http.getQuery(ctx, "audit/cold", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
