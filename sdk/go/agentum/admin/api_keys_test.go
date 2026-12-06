package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentum/agentum-go/agentum/admin"
)

func TestAPIKeys_MintNormalisesPlaintextKey(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		// Server emits snake_case `plaintext_key`; SDK normalises to `Plaintext`.
		_, _ = w.Write([]byte(`{
			"id":"k1","tenant_id":"t1","email":"ops@example.com","role":"admin",
			"agent_scope":"a-uuid","expires_at":"2027-01-01T00:00:00Z",
			"created_at":"2026-04-18T00:00:00Z","plaintext_key":"sk_live_XYZ"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.APIKeys.Mint(context.Background(), admin.MintApiKeyRequest{
		Email: "ops@example.com", Role: "admin", AgentScope: "a-uuid",
		IPAllowCIDRs: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if resp.Plaintext != "sk_live_XYZ" {
		t.Errorf("Plaintext: want sk_live_XYZ got %q", resp.Plaintext)
	}
	if resp.AgentScope != "a-uuid" {
		t.Errorf("AgentScope: %q", resp.AgentScope)
	}
	if cidrs, ok := gotPayload["ip_allow_cidrs"].([]any); !ok || len(cidrs) != 1 {
		t.Errorf("ip_allow_cidrs: %v", gotPayload["ip_allow_cidrs"])
	}
}

func TestAPIKeys_Revoke(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.APIKeys.Revoke(context.Background(), "k1"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if gotMethod != "DELETE" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/tenant/api-keys/k1") {
		t.Errorf("path: %s", gotPath)
	}
}

func TestAPIKeys_RotateNormalisesSnakeCase(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		_, _ = w.Write([]byte(`{
			"new_key_id":"k2","new_key_plaintext":"sk_live_NEW",
			"old_key_id":"k1","old_key_grace_until":"2026-04-19T00:00:00Z"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.APIKeys.Rotate(context.Background(), "k1", 3600)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if resp.NewKeyID != "k2" || resp.NewPlaintext != "sk_live_NEW" || resp.OldKeyID != "k1" {
		t.Errorf("rotate: %+v", resp)
	}
	if resp.OldGraceUntil != "2026-04-19T00:00:00Z" {
		t.Errorf("OldGraceUntil: %q", resp.OldGraceUntil)
	}
	if got := gotPayload["grace_seconds"]; got != float64(3600) {
		t.Errorf("grace_seconds: %v", got)
	}
}

func TestAPIKeys_RotateOmitsGraceWhenZero(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		_, _ = w.Write([]byte(`{"new_key_id":"k2","new_key_plaintext":"p","old_key_id":"k1","old_key_grace_until":""}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if _, err := c.APIKeys.Rotate(context.Background(), "k1", 0); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if _, present := gotPayload["grace_seconds"]; present {
		t.Errorf("grace_seconds should be omitted when 0; payload=%v", gotPayload)
	}
}

func TestAPIKeys_List_WrappedShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"id":"k1","tenant_id":"t1","email":"x@y.com","role":"admin","created_at":"2026-04-18T00:00:00Z"}],"total":1}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	got, err := c.APIKeys.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 || got[0].ID != "k1" {
		t.Errorf("keys: %+v", got)
	}
}

func TestAPIKeys_List_ArrayShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"k1","tenant_id":"t1","email":"x@y.com","role":"admin","created_at":"2026-04-18T00:00:00Z"}]`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	got, err := c.APIKeys.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("keys: %+v", got)
	}
}
