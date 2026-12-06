package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentum/agentum-go/agentum"
)

func TestAgents_RegisterInjectsDefaults(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(`{"agent_id":"a1","name":"b","status":"active","public_key_pem":"","session_jwt":"jwt"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.Agents.Register(context.Background(), agentum.RegisterAgentRequest{
		Name: "bot", OwnerEmail: "o@e.com", Purpose: "t",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if resp.AgentID != "a1" {
		t.Errorf("AgentID: want a1 got %q", resp.AgentID)
	}
	if gotPayload["framework"] != "agentum-go-sdk" {
		t.Errorf("framework default: got %v", gotPayload["framework"])
	}
	// Note: declared_tools / data_classes are defaulted to empty slices
	// in Register() to match the parent client, but `json:",omitempty"`
	// strips them from the wire regardless. The server applies its own
	// defaults; TS emits empty arrays explicitly. Consolidation is out
	// of scope here — matching parent behavior is the constraint.
}

func TestAgents_List_ArrayShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"agent_id":"a1","name":"one","declared_tools":[],"data_classes":[]},
			{"agent_id":"a2","name":"two","declared_tools":[],"data_classes":[]}
		]`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	got, err := c.Agents.List(context.Background(), nil)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 agents, got %d", len(got))
	}
}

func TestAgents_List_WrappedShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"agents":[
			{"agent_id":"a1","name":"one","declared_tools":[],"data_classes":[]}
		]}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	got, err := c.Agents.List(context.Background(), nil)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 || got[0].AgentID != "a1" {
		t.Errorf("unexpected agents: %+v", got)
	}
}

func TestAgents_RestoreMapsToActivate(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.Agents.Restore(context.Background(), "a-uuid"); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/agents/a-uuid/activate") {
		t.Errorf("Restore should POST /agents/:id/activate; got %s", gotPath)
	}
}

func TestAgents_KillQuarantine(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.Agents.Kill(context.Background(), "a1"); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if err := c.Agents.Quarantine(context.Background(), "a1"); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("expected 2 calls, got %d", len(paths))
	}
	if !strings.HasSuffix(paths[0], "/agents/a1/kill") {
		t.Errorf("Kill path: %s", paths[0])
	}
	if !strings.HasSuffix(paths[1], "/agents/a1/quarantine") {
		t.Errorf("Quarantine path: %s", paths[1])
	}
}

func TestAgents_ListQueryParams(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, _ = c.Agents.List(context.Background(), &agentum.ListAgentsOptions{
		Status: "active",
		Team:   "ml-core",
		Search: "bot",
		Limit:  25,
		Offset: 10,
	})
	if !strings.Contains(gotQuery, "status=active") ||
		!strings.Contains(gotQuery, "team=ml-core") ||
		!strings.Contains(gotQuery, "search=bot") ||
		!strings.Contains(gotQuery, "limit=25") ||
		!strings.Contains(gotQuery, "offset=10") {
		t.Errorf("missing query params in %q", gotQuery)
	}
}
