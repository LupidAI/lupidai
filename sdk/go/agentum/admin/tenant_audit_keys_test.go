package admin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTenantAuditKeys_Rotate(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{
			"tenant_id":"t-1",
			"dek_version":2,
			"rotated_at":"2026-04-20T00:00:00Z"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.TenantAuditKeys.Rotate(context.Background(), "t-1")
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/admin/tenant-audit-keys/t-1/rotate") {
		t.Errorf("path: %s", gotPath)
	}
	if resp.TenantID != "t-1" || resp.DekVersion != 2 || resp.RotatedAt != "2026-04-20T00:00:00Z" {
		t.Errorf("resp: %+v", resp)
	}
}

func TestTenantAuditKeys_RotateRejectsEmptyID(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if _, err := c.TenantAuditKeys.Rotate(context.Background(), ""); err == nil {
		t.Fatal("expected error on empty tenantID, got nil")
	}
	if called {
		t.Error("server must not be called on empty tenantID")
	}
}
