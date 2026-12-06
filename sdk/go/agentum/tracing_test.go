package agentum

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// Sprint 3.3 — W3C Trace Context propagation for the Go SDK.

var traceparentRegex = regexp.MustCompile(
	`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`,
)

func TestMintTraceContext_ShapeAndValidity(t *testing.T) {
	ctx := MintTraceContext()
	if len(ctx.TraceID) != 32 {
		t.Fatalf("TraceID length = %d; want 32", len(ctx.TraceID))
	}
	if len(ctx.ParentSpanID) != 16 {
		t.Fatalf("ParentSpanID length = %d; want 16", len(ctx.ParentSpanID))
	}
	if ctx.Flags != "01" {
		t.Fatalf("Flags = %q; want 01", ctx.Flags)
	}
	if strings.Count(ctx.TraceID, "0") == 32 {
		t.Fatal("TraceID is all-zero; non-zero guarantee broken")
	}
	if strings.Count(ctx.ParentSpanID, "0") == 16 {
		t.Fatal("ParentSpanID is all-zero; non-zero guarantee broken")
	}
}

func TestFormatParseRoundTrip(t *testing.T) {
	ctx := MintTraceContext()
	header := FormatTraceparent(ctx)
	if !traceparentRegex.MatchString(header) {
		t.Fatalf("header %q does not match W3C shape", header)
	}
	parsed, ok := ParseTraceparent(header)
	if !ok {
		t.Fatalf("round-trip parse failed for %q", header)
	}
	if parsed != ctx {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", parsed, ctx)
	}
}

func TestParseTraceparent_RejectsMalformed(t *testing.T) {
	cases := []string{
		"",
		"garbage",
		"00-short-b7ad6b7169203331-01",
		"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		"00-00000000000000000000000000000000-b7ad6b7169203331-01",
		"00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
	}
	for _, c := range cases {
		if _, ok := ParseTraceparent(c); ok {
			t.Fatalf("ParseTraceparent(%q) succeeded; want failure", c)
		}
	}
}

type fixedProvider struct {
	ctx TraceContext
}

func (p fixedProvider) ActiveContext() (TraceContext, bool) {
	return p.ctx, true
}

type nullProvider struct{}

func (p nullProvider) ActiveContext() (TraceContext, bool) {
	return TraceContext{}, false
}

func TestResolveTraceContext_PrefersProvider(t *testing.T) {
	want := TraceContext{
		TraceID:      "0af7651916cd43dd8448eb211c80319c",
		ParentSpanID: "b7ad6b7169203331",
		Flags:        "01",
	}
	got := ResolveTraceContext(fixedProvider{ctx: want})
	if got != want {
		t.Fatalf("ResolveTraceContext = %+v; want %+v", got, want)
	}
}

func TestResolveTraceContext_FallsBackToMintedId(t *testing.T) {
	got := ResolveTraceContext(nullProvider{})
	if len(got.TraceID) != 32 {
		t.Fatalf("fallback TraceID length = %d; want 32", len(got.TraceID))
	}
}

// Integration — Client.newRequest attaches traceparent automatically.

func TestClient_AttachesTraceparentOnOutboundCalls(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("traceparent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, WithAPIKey("ak_test"))
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !traceparentRegex.MatchString(gotHeader) {
		t.Fatalf("outbound traceparent = %q; want W3C shape", gotHeader)
	}
}

func TestClient_TracingProviderWinsOverMinter(t *testing.T) {
	want := TraceContext{
		TraceID:      "feedface00000000000000000000dead",
		ParentSpanID: "1111222233334444",
		Flags:        "01",
	}
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("traceparent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer srv.Close()

	c := NewClient(
		srv.URL,
		WithAPIKey("ak_test"),
		WithTracingProvider(fixedProvider{ctx: want}),
	)
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if gotHeader != FormatTraceparent(want) {
		t.Fatalf("traceparent = %q; want %q", gotHeader, FormatTraceparent(want))
	}
}

func TestClient_IngestAuditEventStampsTraceID(t *testing.T) {
	want := TraceContext{
		TraceID:      "11111111111111111111111111111111",
		ParentSpanID: "2222222222222222",
		Flags:        "01",
	}
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := NewClient(
		srv.URL,
		WithAPIKey("ak_test"),
		WithTracingProvider(fixedProvider{ctx: want}),
	)
	err := c.IngestAuditEvent(context.Background(), AuditIngestRequest{
		AgentID:   "agent-a",
		SessionID: "sess-a",
		EventType: "tool_call",
	})
	if err != nil {
		t.Fatalf("IngestAuditEvent: %v", err)
	}
	if got, _ := gotBody["trace_id"].(string); got != want.TraceID {
		t.Fatalf("body.trace_id = %q; want %q", got, want.TraceID)
	}
}
