// Sprint 3.3 — W3C Trace Context propagation for the Go SDK.
//
// The SDK injects a `traceparent` header on every outbound Agentum
// call so SDK operations, backend Cedar evaluations, MCP gateway
// forwards, and tool invocations correlate to a single trace id in
// whatever APM stack the caller is running.
//
// Resolution order:
//
//  1. A caller-supplied TracingProvider. Use when the caller carries
//     their own tracing context outside go.opentelemetry.io/otel.
//  2. go.opentelemetry.io/otel — probed via an OTelTracingProvider
//     adapter the caller can import separately. Kept out of this file
//     so the SDK itself has zero OTel dependency.
//  3. A locally-minted random trace id. Ensures every outbound call
//     remains trace-able even without any tracing stack.
//
// Wire format: 00-<32 hex trace-id>-<16 hex span-id>-<2 hex flags>
// See https://www.w3.org/TR/trace-context/#traceparent-header.

package agentum

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// TraceContext is the parsed / resolved W3C trace context.
type TraceContext struct {
	// TraceID is 32 lowercase hex chars, non-all-zero.
	TraceID string
	// SpanID is 16 lowercase hex chars, non-all-zero.
	SpanID string
	// Flags is 2 hex chars. `01` = sampled; `00` = unsampled.
	Flags string
}

// ToHeaderValue serialises ctx to the W3C `traceparent` wire format.
func (ctx TraceContext) ToHeaderValue() string {
	return FormatTraceparent(ctx)
}

// TracingProvider is the caller-supplied trace-context source.
// Return `nil, false` to defer to the SDK's default probe + minter.
type TracingProvider interface {
	ActiveContext() (TraceContext, bool)
}

// FormatTraceparent renders a TraceContext as a W3C `traceparent` string.
func FormatTraceparent(ctx TraceContext) string {
	return fmt.Sprintf("00-%s-%s-%s", ctx.TraceID, ctx.SpanID, ctx.Flags)
}

var traceparentRe = regexp.MustCompile(
	`^([0-9a-fA-F]{2})-([0-9a-fA-F]{32})-([0-9a-fA-F]{16})-([0-9a-fA-F]{2})$`,
)

// ParseTraceparent parses the value of a W3C `traceparent` header.
// Returns `(ctx, true)` on success; `(zero, false)` on malformed or
// semantically-invalid inputs (all-zero trace-id / span-id, unknown
// version byte).
func ParseTraceparent(value string) (TraceContext, bool) {
	m := traceparentRe.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return TraceContext{}, false
	}
	version, traceID, spanID, flags := m[1], strings.ToLower(m[2]), strings.ToLower(m[3]), strings.ToLower(m[4])
	if version != "00" {
		return TraceContext{}, false
	}
	if isAllZero(traceID) || isAllZero(spanID) {
		return TraceContext{}, false
	}
	return TraceContext{TraceID: traceID, SpanID: spanID, Flags: flags}, true
}

func isAllZero(s string) bool {
	for _, r := range s {
		if r != '0' {
			return false
		}
	}
	return true
}

// MintTraceContext returns a fresh randomly-generated W3C trace
// context. `Flags` is `01` (sampled) so downstream collectors record
// it.
func MintTraceContext() TraceContext {
	return TraceContext{
		TraceID: nonZeroHex(16),
		SpanID:  nonZeroHex(8),
		Flags:   "01",
	}
}

func nonZeroHex(nBytes int) string {
	for i := 0; i < 4; i++ {
		buf := make([]byte, nBytes)
		_, _ = rand.Read(buf)
		s := hex.EncodeToString(buf)
		if !isAllZero(s) {
			return s
		}
	}
	// Statistically unreachable; fallback keeps contract "never all zero".
	return "1" + strings.Repeat("0", nBytes*2-1)
}

// ResolveTraceContext picks the trace context for the next outbound
// request. Order: explicit TracingProvider → mint random id.
//
// The SDK does NOT probe `go.opentelemetry.io/otel` from this file;
// callers who want OTel integration supply a TracingProvider
// adapter. Keeps the core SDK dependency-free.
func ResolveTraceContext(provider TracingProvider) TraceContext {
	if provider != nil {
		if ctx, ok := provider.ActiveContext(); ok {
			if ctx.TraceID != "" && !isAllZero(ctx.TraceID) &&
				ctx.SpanID != "" && !isAllZero(ctx.SpanID) &&
				len(ctx.Flags) == 2 {
				// Normalise to lowercase so the wire format is stable.
				return TraceContext{
					TraceID: strings.ToLower(ctx.TraceID),
					SpanID:  strings.ToLower(ctx.SpanID),
					Flags:   strings.ToLower(ctx.Flags),
				}
			}
		}
	}
	return MintTraceContext()
}
