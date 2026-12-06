package admin_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentum/agentum-go/agentum/admin"
)

// TestTenantClassifications_CreateRoundTrip asserts POST shape + response
// normalisation for a regex rule.
func TestTenantClassifications_CreateRoundTrip(t *testing.T) {
	var (
		gotMethod, gotPath string
		gotBody            map[string]interface{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{
			"id":"r1",
			"tenant_id":"t-1",
			"label":"PHI:MRN",
			"pattern":"\\bMRN-\\d{8}\\b",
			"field_paths":[],
			"sensitivity":"phi",
			"created_at":"2026-04-20T00:00:00Z",
			"updated_at":"2026-04-20T00:00:00Z"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	rec, err := c.TenantClassifications.Create(context.Background(), "t-1",
		admin.CreateClassificationInput{
			Label:       "PHI:MRN",
			Pattern:     `\bMRN-\d{8}\b`,
			Sensitivity: admin.SensitivityPHI,
		})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/admin/tenant-classifications/t-1") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody["label"] != "PHI:MRN" ||
		gotBody["pattern"] != `\bMRN-\d{8}\b` ||
		gotBody["sensitivity"] != "phi" {
		t.Errorf("body: %+v", gotBody)
	}
	if rec.TenantID != "t-1" || rec.Label != "PHI:MRN" ||
		rec.Sensitivity != admin.SensitivityPHI {
		t.Errorf("rec: %+v", rec)
	}
}

// TestTenantClassifications_CreateRejectsNoOpRule ensures a rule with
// neither Pattern nor FieldPaths fails client-side.
func TestTenantClassifications_CreateRejectsNoOpRule(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.TenantClassifications.Create(context.Background(), "t-1",
		admin.CreateClassificationInput{Label: "BAD"})
	if err == nil {
		t.Fatal("expected error for no-op rule")
	}
	if called {
		t.Error("server must not be called on a rejected client-side validation")
	}
}

// TestTenantClassifications_CreateRejectsUnknownSensitivity ensures
// an invalid sensitivity string fails before the round-trip.
func TestTenantClassifications_CreateRejectsUnknownSensitivity(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.TenantClassifications.Create(context.Background(), "t-1",
		admin.CreateClassificationInput{
			Label:       "X",
			Pattern:     "abc",
			Sensitivity: "super-sensitive",
		})
	if err == nil || !strings.Contains(err.Error(), "unknown sensitivity") {
		t.Fatalf("expected unknown-sensitivity error, got: %v", err)
	}
	if called {
		t.Error("server must not be called on client-side validation reject")
	}
}

// TestTenantClassifications_CreatePathOnly accepts a path-only rule.
func TestTenantClassifications_CreatePathOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{
			"id":"r2",
			"tenant_id":"t-1",
			"label":"LEGAL:PRIV",
			"pattern":null,
			"field_paths":["detail.legal_memo"],
			"sensitivity":"secret",
			"created_at":"2026-04-20T00:00:00Z",
			"updated_at":"2026-04-20T00:00:00Z"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	rec, err := c.TenantClassifications.Create(context.Background(), "t-1",
		admin.CreateClassificationInput{
			Label:       "LEGAL:PRIV",
			FieldPaths:  []string{"detail.legal_memo"},
			Sensitivity: admin.SensitivitySecret,
		})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if rec.Pattern != nil {
		t.Errorf("expected nil Pattern, got %v", *rec.Pattern)
	}
	if len(rec.FieldPaths) != 1 || rec.FieldPaths[0] != "detail.legal_memo" {
		t.Errorf("field_paths: %+v", rec.FieldPaths)
	}
}

// TestTenantClassifications_List parses the full list response.
func TestTenantClassifications_List(t *testing.T) {
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		_, _ = w.Write([]byte(`{
			"tenant_id":"t-1",
			"count":2,
			"classifications":[
				{"id":"r1","tenant_id":"t-1","label":"PHI:MRN","pattern":"\\bMRN-\\d{8}\\b","field_paths":[],"sensitivity":"phi","created_at":"a","updated_at":"b"},
				{"id":"r2","tenant_id":"t-1","label":"LEGAL:PRIV","pattern":null,"field_paths":["detail.memo"],"sensitivity":"secret","created_at":"a","updated_at":"b"}
			]
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	out, err := c.TenantClassifications.List(context.Background(), "t-1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if gotMethod != "GET" {
		t.Errorf("method: %s", gotMethod)
	}
	if out.Count != 2 || len(out.Classifications) != 2 {
		t.Errorf("out: %+v", out)
	}
	if out.Classifications[1].Pattern != nil {
		t.Errorf("second rule should have nil pattern")
	}
}

// TestTenantClassifications_UpdatePartial asserts that omitted fields
// are absent from the wire body and ClearPattern emits explicit null.
func TestTenantClassifications_UpdatePartial(t *testing.T) {
	var gotBody map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		_, _ = w.Write([]byte(`{
			"id":"r1","tenant_id":"t-1","label":"PHI:MRN",
			"pattern":null,"field_paths":["detail.mrn"],
			"sensitivity":"phi","created_at":"a","updated_at":"b"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	paths := []string{"detail.mrn"}
	_, err := c.TenantClassifications.Update(context.Background(), "t-1", "r1",
		admin.UpdateClassificationInput{
			FieldPaths:   &paths,
			ClearPattern: true,
		})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	// pattern explicitly null, field_paths present, label & sensitivity absent.
	if _, ok := gotBody["pattern"]; !ok {
		t.Error("expected pattern key in body (cleared to null)")
	}
	if gotBody["pattern"] != nil {
		t.Errorf("pattern should be null, got %v", gotBody["pattern"])
	}
	if _, ok := gotBody["label"]; ok {
		t.Error("label should be omitted when caller did not set it")
	}
	if _, ok := gotBody["sensitivity"]; ok {
		t.Error("sensitivity should be omitted when caller did not set it")
	}
}

// TestTenantClassifications_Delete asserts DELETE is issued at the right URL.
func TestTenantClassifications_Delete(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.TenantClassifications.Delete(context.Background(), "t-1", "r1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if gotMethod != "DELETE" ||
		!strings.HasSuffix(gotPath, "/admin/tenant-classifications/t-1/r1") {
		t.Errorf("method=%s path=%s", gotMethod, gotPath)
	}
}

// TestTenantClassifications_Test runs the dry-run and parses matches.
func TestTenantClassifications_Test(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"tenant_id":"t-1",
			"matches":[
				{"field_path":"detail.patient","labels":["PHI:MRN"],"sensitivity":"phi"}
			]
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.TenantClassifications.Test(context.Background(), "t-1",
		map[string]interface{}{"patient": "MRN-12345678"})
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if len(resp.Matches) != 1 ||
		resp.Matches[0].FieldPath != "detail.patient" ||
		resp.Matches[0].Sensitivity != admin.SensitivityPHI {
		t.Errorf("resp: %+v", resp)
	}
}

// TestTenantClassifications_RejectsEmptyTenantID ensures every entry
// point fails fast without a network call.
func TestTenantClassifications_RejectsEmptyTenantID(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if _, err := c.TenantClassifications.List(context.Background(), ""); err == nil {
		t.Error("List: expected error on empty tenant ID")
	}
	if _, err := c.TenantClassifications.Create(context.Background(), "",
		admin.CreateClassificationInput{Label: "X", Pattern: "a"}); err == nil {
		t.Error("Create: expected error on empty tenant ID")
	}
	if err := c.TenantClassifications.Delete(context.Background(), "", "r1"); err == nil {
		t.Error("Delete: expected error on empty tenant ID")
	}
	if called {
		t.Error("server must not be called on client-side validation reject")
	}
}
