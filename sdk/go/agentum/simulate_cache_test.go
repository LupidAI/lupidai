package agentum_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentum/agentum-go/agentum"
)

// --- pure-cache unit tests ---------------------------------------------------

func TestSimulateDecisionCache_RoundTripWithinTTL(t *testing.T) {
	c := agentum.NewSimulateDecisionCache(agentum.SimulateCacheOptions{MaxSize: 4})
	key := agentum.SimulateCacheKey("a", "b", "c", "", "")
	want := agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}
	c.Put(key, want, 50*time.Second)
	got, ok := c.Get(key)
	if !ok || got.Outcome != want.Outcome {
		t.Fatalf("expected cache hit, got ok=%v value=%+v", ok, got)
	}
}

func TestSimulateDecisionCache_EvictsAfterTTL(t *testing.T) {
	c := agentum.NewSimulateDecisionCache(agentum.SimulateCacheOptions{MaxSize: 4})
	key := agentum.SimulateCacheKey("a", "b", "c", "", "")
	c.Put(key, agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, 10*time.Millisecond)
	time.Sleep(40 * time.Millisecond)
	if _, ok := c.Get(key); ok {
		t.Fatalf("expected expired entry")
	}
}

func TestSimulateDecisionCache_DisabledIsNoop(t *testing.T) {
	c := agentum.NewSimulateDecisionCache(agentum.SimulateCacheOptions{Disabled: true})
	key := agentum.SimulateCacheKey("a", "b", "c", "", "")
	c.Put(key, agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, 10*time.Second)
	if _, ok := c.Get(key); ok {
		t.Fatalf("disabled cache should never serve hits")
	}
}

func TestSimulateDecisionCache_LRUEvictsOldest(t *testing.T) {
	c := agentum.NewSimulateDecisionCache(agentum.SimulateCacheOptions{MaxSize: 2})
	put := func(k, outcome string) {
		c.Put(k, agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcome(outcome)}, 10*time.Second)
	}
	put("k1", "Allow")
	put("k2", "Allow")
	put("k3", "Allow")
	if _, ok := c.Get("k1"); ok {
		t.Fatalf("k1 should have been evicted")
	}
	if _, ok := c.Get("k2"); !ok {
		t.Fatalf("k2 should still be present")
	}
	if _, ok := c.Get("k3"); !ok {
		t.Fatalf("k3 should still be present")
	}
}

func TestSimulateDecisionCache_ObserveGenerationEvictsOnBump(t *testing.T) {
	c := agentum.NewSimulateDecisionCache(agentum.SimulateCacheOptions{})
	c.ObserveGeneration("3")
	c.Put("k", agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, 10*time.Second)
	c.ObserveGeneration("3") // unchanged
	if _, ok := c.Get("k"); !ok {
		t.Fatalf("unchanged generation should not evict")
	}
	c.ObserveGeneration("4") // bump
	if _, ok := c.Get("k"); ok {
		t.Fatalf("bumped generation should wipe cache")
	}
}

func TestSimulateDecisionCache_IgnoresBadGeneration(t *testing.T) {
	c := agentum.NewSimulateDecisionCache(agentum.SimulateCacheOptions{})
	c.ObserveGeneration("5")
	c.Put("k", agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, 10*time.Second)
	c.ObserveGeneration("")
	c.ObserveGeneration("garbage")
	c.ObserveGeneration("-3")
	c.ObserveGeneration("0")
	if _, ok := c.Get("k"); !ok {
		t.Fatalf("malformed generation must never evict")
	}
}

func TestParseMaxAgeMs_VendorWins(t *testing.T) {
	h := http.Header{}
	h.Set("Cache-Control", "max-age=30")
	h.Set("X-Agentum-Cache-Max-Age", "15")
	ms, ok := agentum.ParseMaxAgeMs(h)
	if !ok || ms != 15_000 {
		t.Fatalf("expected vendor=15000ms, got ms=%d ok=%v", ms, ok)
	}
}

func TestParseMaxAgeMs_CacheControl(t *testing.T) {
	h := http.Header{}
	h.Set("Cache-Control", "public, max-age=7")
	ms, ok := agentum.ParseMaxAgeMs(h)
	if !ok || ms != 7_000 {
		t.Fatalf("expected 7000ms, got ms=%d ok=%v", ms, ok)
	}
}

func TestParseMaxAgeMs_NoStore(t *testing.T) {
	h := http.Header{}
	h.Set("Cache-Control", "no-store")
	ms, ok := agentum.ParseMaxAgeMs(h)
	if !ok || ms != 0 {
		t.Fatalf("no-store should map to (0, true), got ms=%d ok=%v", ms, ok)
	}
}

func TestParseMaxAgeMs_Missing(t *testing.T) {
	if _, ok := agentum.ParseMaxAgeMs(http.Header{}); ok {
		t.Fatalf("missing headers should return ok=false")
	}
	if _, ok := agentum.ParseMaxAgeMs(nil); ok {
		t.Fatalf("nil headers should return ok=false")
	}
}

func TestStableStringify_OrderIndependent(t *testing.T) {
	a := agentum.StableStringify(map[string]interface{}{"b": 1, "a": 2})
	b := agentum.StableStringify(map[string]interface{}{"a": 2, "b": 1})
	if a != b {
		t.Fatalf("stable stringify must be order-independent: %q != %q", a, b)
	}
	if got := agentum.StableStringify(nil); got != "null" {
		t.Fatalf("nil should stringify as 'null', got %q", got)
	}
}

// --- integration tests with httptest.Server ---------------------------------

type fakeSimulateServer struct {
	t          *testing.T
	calls      atomic.Int32
	responses  []fakeResponse
	mu         sync.Mutex
}

type fakeResponse struct {
	Body       agentum.PolicySimulateResponse
	MaxAge     int    // -1 for no-store, 0 for "no header"
	Generation string // "" for no header
}

func newFakeServer(t *testing.T, responses []fakeResponse) *httptest.Server {
	f := &fakeSimulateServer{t: t, responses: responses}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/policies/simulate") {
			http.NotFound(w, r)
			return
		}
		f.mu.Lock()
		idx := int(f.calls.Add(1)) - 1
		if idx >= len(f.responses) {
			f.mu.Unlock()
			t.Fatalf("unexpected extra call (#%d)", idx+1)
		}
		resp := f.responses[idx]
		f.mu.Unlock()
		if resp.MaxAge < 0 {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Agentum-Cache-Max-Age", "0")
		} else if resp.MaxAge > 0 {
			w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", resp.MaxAge))
			w.Header().Set("X-Agentum-Cache-Max-Age", fmt.Sprintf("%d", resp.MaxAge))
		}
		if resp.Generation != "" {
			w.Header().Set("X-Agentum-Policy-Generation", resp.Generation)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp.Body)
	}))
}

func TestSimulatePolicy_CachesSecondCall(t *testing.T) {
	srv := newFakeServer(t, []fakeResponse{
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, MaxAge: 30, Generation: "1"},
	})
	defer srv.Close()
	c := agentum.NewClient(srv.URL)
	ctx := context.Background()
	req := agentum.PolicySimulateRequest{AgentID: "a1", Action: "http.get", Resource: "/x"}
	first, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatalf("first call failed: %v", err)
	}
	second, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatalf("second call failed: %v", err)
	}
	if first.Outcome != second.Outcome {
		t.Fatalf("mismatched outcomes: %q vs %q", first.Outcome, second.Outcome)
	}
}

func TestSimulatePolicy_RefetchesOnGenerationBump(t *testing.T) {
	srv := newFakeServer(t, []fakeResponse{
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow, Reason: strPtr("initial")}, MaxAge: 30, Generation: "1"},
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeDeny, Reason: strPtr("req-b")}, MaxAge: 30, Generation: "2"},
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeDeny, Reason: strPtr("post-bump")}, MaxAge: 30, Generation: "2"},
	})
	defer srv.Close()
	c := agentum.NewClient(srv.URL)
	ctx := context.Background()
	reqA := agentum.PolicySimulateRequest{AgentID: "a1", Action: "http.get", Resource: "/x"}
	reqB := agentum.PolicySimulateRequest{AgentID: "a1", Action: "http.get", Resource: "/y"}
	if _, err := c.SimulatePolicy(ctx, reqA); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SimulatePolicy(ctx, reqB); err != nil {
		t.Fatal(err)
	}
	third, err := c.SimulatePolicy(ctx, reqA)
	if err != nil {
		t.Fatal(err)
	}
	if third.Outcome != agentum.PolicyOutcomeDeny || derefStr(third.Reason) != "post-bump" {
		t.Fatalf("expected Deny/post-bump after gen bump, got outcome=%q reason=%q", third.Outcome, derefStr(third.Reason))
	}
}

func TestSimulatePolicy_BypassesCacheOnNoStore(t *testing.T) {
	srv := newFakeServer(t, []fakeResponse{
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, MaxAge: -1, Generation: "1"},
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeDeny, Reason: strPtr("second")}, MaxAge: -1, Generation: "1"},
	})
	defer srv.Close()
	c := agentum.NewClient(srv.URL)
	ctx := context.Background()
	req := agentum.PolicySimulateRequest{AgentID: "a1", Action: "http.get", Resource: "/x"}
	a, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.Outcome != agentum.PolicyOutcomeAllow || b.Outcome != agentum.PolicyOutcomeDeny {
		t.Fatalf("no-store should bypass cache: got %q then %q", a.Outcome, b.Outcome)
	}
}

func TestSimulatePolicy_BypassesCacheOnHITLAdvice(t *testing.T) {
	srv := newFakeServer(t, []fakeResponse{
		{
			Body: agentum.PolicySimulateResponse{
				Outcome: agentum.PolicyOutcomeDeny,
				Advice:  []string{"require_hitl"},
			},
			MaxAge: -1, Generation: "1",
		},
		{
			Body: agentum.PolicySimulateResponse{
				Outcome: agentum.PolicyOutcomeAllow,
				Reason:  strPtr("post-hitl"),
			},
			MaxAge: 30, Generation: "1",
		},
	})
	defer srv.Close()
	c := agentum.NewClient(srv.URL)
	ctx := context.Background()
	req := agentum.PolicySimulateRequest{AgentID: "a1", Action: "http.post", Resource: "/sensitive"}
	first, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Advice) == 0 || first.Advice[0] != "require_hitl" {
		t.Fatalf("expected require_hitl advice, got %v", first.Advice)
	}
	second, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if second.Outcome != agentum.PolicyOutcomeAllow {
		t.Fatalf("expected Allow after HITL path, got %q", second.Outcome)
	}
}

func TestSimulatePolicy_InvalidatePolicyCacheDropsEntries(t *testing.T) {
	srv := newFakeServer(t, []fakeResponse{
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, MaxAge: 30, Generation: "1"},
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeDeny, Reason: strPtr("post-invalidate")}, MaxAge: 30, Generation: "1"},
	})
	defer srv.Close()
	c := agentum.NewClient(srv.URL)
	ctx := context.Background()
	req := agentum.PolicySimulateRequest{AgentID: "a1", Action: "http.get", Resource: "/x"}
	if _, err := c.SimulatePolicy(ctx, req); err != nil {
		t.Fatal(err)
	}
	c.InvalidatePolicyCache()
	second, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if second.Outcome != agentum.PolicyOutcomeDeny {
		t.Fatalf("expected fresh Deny after invalidate, got %q", second.Outcome)
	}
}

func TestSimulatePolicy_UserIdentitySeparatesEntries(t *testing.T) {
	srv := newFakeServer(t, []fakeResponse{
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow, Reason: strPtr("alice")}, MaxAge: 30, Generation: "1"},
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeDeny, Reason: strPtr("bob")}, MaxAge: 30, Generation: "1"},
	})
	defer srv.Close()
	c := agentum.NewClient(srv.URL)
	ctx := context.Background()
	alice, err := c.SimulatePolicy(ctx, agentum.PolicySimulateRequest{
		AgentID: "a1", Action: "http.get", Resource: "/x",
		User: &agentum.SimulateUser{ID: "u-alice", Email: "a@x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := c.SimulatePolicy(ctx, agentum.PolicySimulateRequest{
		AgentID: "a1", Action: "http.get", Resource: "/x",
		User: &agentum.SimulateUser{ID: "u-bob", Email: "b@x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if alice.Outcome != agentum.PolicyOutcomeAllow || bob.Outcome != agentum.PolicyOutcomeDeny {
		t.Fatalf("user-keyed cache must not cross-contaminate: alice=%q bob=%q", alice.Outcome, bob.Outcome)
	}
}

func TestSimulatePolicy_DisabledCacheAlwaysRefetches(t *testing.T) {
	srv := newFakeServer(t, []fakeResponse{
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeAllow}, MaxAge: 30, Generation: "1"},
		{Body: agentum.PolicySimulateResponse{Outcome: agentum.PolicyOutcomeDeny, Reason: strPtr("second")}, MaxAge: 30, Generation: "1"},
	})
	defer srv.Close()
	c := agentum.NewClient(srv.URL, agentum.WithPolicyCache(agentum.SimulateCacheOptions{Disabled: true}))
	ctx := context.Background()
	req := agentum.PolicySimulateRequest{AgentID: "a1", Action: "http.get", Resource: "/x"}
	a, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.SimulatePolicy(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.Outcome != agentum.PolicyOutcomeAllow || b.Outcome != agentum.PolicyOutcomeDeny {
		t.Fatalf("disabled cache must always round-trip: got %q then %q", a.Outcome, b.Outcome)
	}
}

// --- helpers ----------------------------------------------------------------

func strPtr(s string) *string { return &s }
func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
