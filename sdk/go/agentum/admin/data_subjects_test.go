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

func TestDataSubjects_ExportUserPostsSnakeCaseAndNormalises(t *testing.T) {
	var gotMethod, gotPath string
	var gotBody map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		_, _ = w.Write([]byte(`{
			"subject_type": "user",
			"subject_hmac": "hmac-sha256:deadbeef",
			"tenant_id": "t-1",
			"exported_at": "2026-04-20T10:00:00Z",
			"audit_events": [{"event_id":"e1"}],
			"sessions": [{
				"session_id":"s1","agent_id":"a1","source_ip":"10.0.0.1",
				"started_at":"2026-04-20T09:00:00Z","ended_at":null,"status":"active"
			}],
			"hitl_requests": [{
				"request_id":"h1","agent_id":"a1","session_id":null,
				"tool":"release_report","resource":"report.pdf","reason":null,
				"requested_at":"2026-04-20T08:00:00Z","timeout_at":"2026-04-20T09:00:00Z",
				"status":"approved","decided_by":"alice@example.com",
				"decided_at":"2026-04-20T08:30:00Z","comment":"lgtm"
			}]
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.DataSubjects.Export(context.Background(), admin.DataSubjectExportRequest{
		SubjectType: admin.SubjectTypeUser,
		SubjectID:   "alice@example.com",
	})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/data-subjects/export") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody["subject_type"] != "user" || gotBody["subject_id"] != "alice@example.com" {
		t.Errorf("body: %+v", gotBody)
	}
	if _, present := gotBody["tenant_id"]; present {
		t.Errorf("tenant_id must be omitted when not set: %+v", gotBody)
	}
	if resp.SubjectType != admin.SubjectTypeUser {
		t.Errorf("subject_type: %v", resp.SubjectType)
	}
	if resp.SubjectHMAC != "hmac-sha256:deadbeef" {
		t.Errorf("subject_hmac: %s", resp.SubjectHMAC)
	}
	if len(resp.Sessions) != 1 || resp.Sessions[0].SourceIP != "10.0.0.1" {
		t.Errorf("sessions: %+v", resp.Sessions)
	}
	if resp.Sessions[0].EndedAt != "" {
		t.Errorf("ended_at should be empty-string when null: %q", resp.Sessions[0].EndedAt)
	}
	if len(resp.HitlRequests) != 1 || resp.HitlRequests[0].DecidedBy != "alice@example.com" {
		t.Errorf("hitl: %+v", resp.HitlRequests)
	}
}

func TestDataSubjects_ExportIncludesTenantIDWhenSet(t *testing.T) {
	var gotBody map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		_, _ = w.Write([]byte(`{
			"subject_type":"agent","subject_hmac":"hmac-sha256:cafe",
			"tenant_id":"t-other","exported_at":"2026-04-20T10:00:00Z",
			"audit_events":[],"sessions":[],"hitl_requests":[]
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.DataSubjects.Export(context.Background(), admin.DataSubjectExportRequest{
		SubjectType: admin.SubjectTypeAgent,
		SubjectID:   "agent-uuid",
		TenantID:    "t-other",
	})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if gotBody["tenant_id"] != "t-other" {
		t.Errorf("tenant_id not forwarded: %+v", gotBody)
	}
}

func TestDataSubjects_ExportRejectsEmptySubjectID(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if _, err := c.DataSubjects.Export(context.Background(), admin.DataSubjectExportRequest{
		SubjectType: admin.SubjectTypeUser,
		SubjectID:   "",
	}); err == nil {
		t.Fatal("expected error on empty subject_id")
	}
	if called {
		t.Error("server must not be called on empty subject_id")
	}
}

func TestDataSubjects_ExportRejectsBadSubjectType(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if _, err := c.DataSubjects.Export(context.Background(), admin.DataSubjectExportRequest{
		SubjectType: admin.DataSubjectType("bogus"),
		SubjectID:   "alice",
	}); err == nil {
		t.Fatal("expected error on bogus subject_type")
	}
	if called {
		t.Error("server must not be called on bogus subject_type")
	}
}
