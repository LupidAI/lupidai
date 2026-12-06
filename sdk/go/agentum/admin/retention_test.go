package admin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentum/agentum-go/agentum/admin"
)

func TestRetention_StatusNoQuery(t *testing.T) {
	var gotPath, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path + "?" + r.URL.RawQuery
		_, _ = w.Write([]byte(`{
			"tenant_id":"t-1",
			"effective_hot_days":365,
			"effective_cold_days":2555,
			"hot_event_count":42,
			"cold_file_count":3,
			"cold_bytes_on_disk":12345,
			"cold_dir":"/retention/t-1",
			"next_run_at":"2026-04-21T02:00:00Z"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	s, err := c.Retention.Status(context.Background(), "")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if gotMethod != "GET" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.Contains(gotPath, "/retention/status") {
		t.Errorf("path: %s", gotPath)
	}
	if strings.Contains(gotPath, "tenant_id=") {
		t.Errorf("tenant_id must NOT be on the URL when empty: %s", gotPath)
	}
	if s.TenantID != "t-1" || s.EffectiveHotDays != 365 || s.HotEventCount != 42 {
		t.Errorf("resp: %+v", s)
	}
}

func TestRetention_StatusWithTenant(t *testing.T) {
	var gotRawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRawQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{
			"tenant_id":"t-2",
			"effective_hot_days":90,
			"effective_cold_days":90,
			"hot_event_count":0,
			"cold_file_count":0,
			"cold_bytes_on_disk":0,
			"cold_dir":"/retention/t-2",
			"next_run_at":"2026-04-21T02:00:00Z"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if _, err := c.Retention.Status(context.Background(), "t-2"); err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !strings.Contains(gotRawQuery, "tenant_id=t-2") {
		t.Errorf("expected tenant_id=t-2 in query, got %q", gotRawQuery)
	}
}

func TestRetention_RunNow(t *testing.T) {
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		_, _ = w.Write([]byte(`{
			"tenant_id":"t-1",
			"hot_to_cold_events":100,
			"hot_to_cold_bytes":5000,
			"hot_to_cold_files":2,
			"cold_deleted_files":1,
			"cold_deleted_bytes":300
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	o, err := c.Retention.RunNow(context.Background(), "")
	if err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: %s", gotMethod)
	}
	if o.HotToColdEvents != 100 || o.HotToColdFiles != 2 || o.ColdDeletedFiles != 1 {
		t.Errorf("outcome: %+v", o)
	}
}

func TestRetention_ScanColdEncodesBounds(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{
			"tenant_id":"t-1",
			"from":"2025-01-01T00:00:00Z",
			"to":"2025-12-31T23:59:59Z",
			"limit":100,
			"count":1,
			"events":[{"event_id":"e1","event_type":"policy_allow"}]
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	r, err := c.Retention.ScanCold(context.Background(), admin.ColdScanInput{
		From:  time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		To:    time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC),
		Limit: 100,
	})
	if err != nil {
		t.Fatalf("ScanCold: %v", err)
	}
	if r.Count != 1 || len(r.Events) != 1 {
		t.Errorf("resp: %+v", r)
	}
	if !strings.Contains(gotQuery, "from=2025-01-01") {
		t.Errorf("from missing from query: %q", gotQuery)
	}
	if !strings.Contains(gotQuery, "limit=100") {
		t.Errorf("limit missing from query: %q", gotQuery)
	}
}

func TestRetention_ScanColdRejectsBadRange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("server must not be called on invalid input")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Retention.ScanCold(context.Background(), admin.ColdScanInput{
		From: time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC),
		To:   time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err == nil {
		t.Fatal("expected error when From > To, got nil")
	}
}
