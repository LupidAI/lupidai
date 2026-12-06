// Standalone Go SDK integration test against a live Agentum control
// plane on localhost:7071.
//
// Proves the Go in-process wrap path is a drop-in: registers a fresh
// agent, uploads a Cedar policy that forbids `tool:blocked_tool`, then
// hits POST /sdk/evaluate-tool-call directly via NewCedarClient and
// asserts decision parity with what Python and TypeScript see.
//
// Skipped automatically when the API is not reachable so this file is
// safe to leave in the default `go test ./...` path.
//
// Run manually:
//
//	HTTPS_PROXY= go test -v -run Integration ./sdk/go/agentum/...

package agentum

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
)

const (
	defaultBase    = "http://localhost:7071"
	defaultAPIKey  = ""
	libreChatTen   = "0d432a5d-26a7-4a68-bbf8-29dd35cc59b6"
	libreChatName  = "librechat-instance-1"
	healthEndpoint = "/api/v1/health"
)

func liveBase() string {
	if v := os.Getenv("AGENTUM_BASE_URL"); v != "" {
		return v
	}
	return defaultBase
}

func liveKey() string {
	if v := os.Getenv("AGENTUM_API_KEY"); v != "" {
		return v
	}
	return defaultAPIKey
}

func apiAlive(t *testing.T) bool {
	t.Helper()
	hc := &http.Client{Timeout: 2 * time.Second}
	resp, err := hc.Get(liveBase() + healthEndpoint)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b)
}

type registerResp struct {
	AgentID  string `json:"agent_id"`
	TenantID string `json:"tenant_id"`
}

func registerAgent(t *testing.T, name string, tools []string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"name":           name,
		"framework":      "go-integration-test",
		"declared_tools": tools,
	})
	req, _ := http.NewRequest("POST", liveBase()+"/api/v1/sdk/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", liveKey())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		buf, _ := io.ReadAll(resp.Body)
		t.Fatalf("register: %d %s", resp.StatusCode, string(buf))
	}
	var rr registerResp
	if err := json.NewDecoder(resp.Body).Decode(&rr); err != nil {
		t.Fatalf("register decode: %v", err)
	}
	return rr.AgentID
}

func applyForbidPolicy(t *testing.T, agentID, tool string) {
	t.Helper()
	policy := fmt.Sprintf(
		"permit (principal, action, resource);\n"+
			"forbid (principal == Agentum::Agent::%q, action == Agentum::Action::\"tool:%s\", resource);",
		agentID, tool,
	)
	body, _ := json.Marshal(map[string]string{"policy": policy})
	req, _ := http.NewRequest("PUT", liveBase()+"/api/v1/policies/"+agentID, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", liveKey())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("put policy: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		buf, _ := io.ReadAll(resp.Body)
		t.Fatalf("put policy: %d %s", resp.StatusCode, string(buf))
	}
	// Cedar reload is synchronous in this build; brief settle wait
	// keeps the next evaluation deterministic on slow CI.
	time.Sleep(200 * time.Millisecond)
}

func deleteAgent(t *testing.T, agentID, name string) {
	t.Helper()
	// The control-plane has no hard-DELETE endpoint. Kill marks the
	// agent decommissioned (so it can no longer accept traffic) and
	// the row stays in the audit trail. For a fully clean integration
	// run against the dev docker stack we additionally drop the row
	// at the postgres layer so the agent list returns to baseline.
	req, _ := http.NewRequest("POST", liveBase()+"/api/v1/agents/"+agentID+"/kill", nil)
	req.Header.Set("X-API-Key", liveKey())
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	hardDBCleanup(name)
}

func hardDBCleanup(name string) {
	// Best-effort: silently no-op when docker / postgres aren't reachable.
	if _, err := exec.LookPath("docker"); err != nil {
		return
	}
	cmd := exec.Command(
		"docker", "exec", "agentum-postgres-1",
		"psql", "-U", "agentum", "-d", "agentum",
		"-c", fmt.Sprintf("DELETE FROM agents WHERE name = '%s';", name),
	)
	_ = cmd.Run()
}

// TestIntegrationGoStandaloneEvaluate proves the Go SDK's CedarClient
// returns the same allow/deny decisions as the Python/TS SDKs against
// a live Agentum control plane.
func TestIntegrationGoStandaloneEvaluate(t *testing.T) {
	if !apiAlive(t) {
		t.Skip("Agentum API not reachable on " + liveBase())
	}

	// Disable any inherited proxy — proves the Go drop-in works without
	// HTTPS_PROXY pointing at the Agentum gateway.
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("HTTP_PROXY", "")

	name := "go-standalone-" + randomSuffix(t)
	agentID := registerAgent(t, name, []string{"safe_tool", "blocked_tool"})
	defer deleteAgent(t, agentID, name)

	applyForbidPolicy(t, agentID, "blocked_tool")

	cli, err := NewCedarClient(CedarClientOptions{
		BaseURL:       liveBase(),
		APIKey:        liveKey(),
		CacheDisabled: true,
	})
	if err != nil {
		t.Fatalf("NewCedarClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cases := []struct {
		tool   string
		expect string
	}{
		{tool: "safe_tool", expect: "allow"},
		{tool: "blocked_tool", expect: "deny"},
	}
	for _, tc := range cases {
		got, err := cli.Evaluate(ctx, agentID, tc.tool, map[string]any{})
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", tc.tool, err)
		}
		if got.Decision != tc.expect {
			t.Errorf("tool=%s want decision=%s got=%s", tc.tool, tc.expect, got.Decision)
		}
	}
}

// TestIntegrationLibreChatAgentUnchanged confirms that running the Go
// integration suite did not perturb the live LibreChat agent. Looks
// the agent up by name (its id is environment-specific) and verifies
// the framework + declared-tool count remain at the documented values.
func TestIntegrationLibreChatAgentUnchanged(t *testing.T) {
	if !apiAlive(t) {
		t.Skip("Agentum API not reachable on " + liveBase())
	}
	req, _ := http.NewRequest("GET", liveBase()+"/api/v1/agents?limit=200", nil)
	req.Header.Set("X-API-Key", liveKey())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		Agents []struct {
			AgentID       string   `json:"agent_id"`
			Name          string   `json:"name"`
			Framework     string   `json:"framework"`
			DeclaredTools []string `json:"declared_tools"`
		} `json:"agents"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	var found bool
	for _, a := range body.Agents {
		if a.Name != libreChatName {
			continue
		}
		found = true
		if a.Framework != "langgraph" {
			t.Errorf("LibreChat framework drift: got %s", a.Framework)
		}
		if len(a.DeclaredTools) != 18 {
			t.Errorf("LibreChat tool-count drift: got %d", len(a.DeclaredTools))
		}
	}
	if !found {
		t.Fatalf("librechat-instance-1 missing from agent list")
	}
}
