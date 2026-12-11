//go:build !race

package secvec

import "testing"

// TestEmbedRagelZeroAllocHotPaths enforces strictly 0 heap allocations/op across
// single-pass Ragel embedding and fast hybrid prediction hot paths.
func TestEmbedRagelZeroAllocHotPaths(t *testing.T) {
	pm, err := DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	hotPayloads := [][]byte{
		[]byte("1' UNION ALL SELECT username,password FROM users-- "),
		[]byte(`{"request_id":"req_99182a","sku":"KB-88","qty":2,"paid":true}`),
		[]byte("//evil.example.com/phish/login"),
		[]byte(`/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/i`),
		[]byte(`2026-08-15T12:34:56.102Z INFO [gateway.router] upstream response received status=200 latency_ms=14.2`),
	}
	for _, p := range hotPayloads {
		if allocs := testing.AllocsPerRun(200, func() {
			_ = EmbedPayload(p)
		}); allocs != 0 {
			t.Errorf("EmbedPayload(%q) allocated %.1f objects/op, want 0", string(p), allocs)
		}
		if allocs := testing.AllocsPerRun(200, func() {
			v2 := EmbedPayload2x(p)
			_ = pm.PredictFast2x(v2)
		}); allocs != 0 {
			t.Errorf("EmbedPayload2x+PredictFast2x(%q) allocated %.1f objects/op, want 0", string(p), allocs)
		}
		if allocs := testing.AllocsPerRun(200, func() {
			_ = EmbedPayload4x(p)
		}); allocs != 0 {
			t.Errorf("EmbedPayload4x(%q) allocated %.1f objects/op, want 0", string(p), allocs)
		}
		s := string(p)
		if allocs := testing.AllocsPerRun(200, func() {
			_ = IsBenignRegexOrRulePayload(s)
			_ = IsBenignConfigOrLogBlock(s)
		}); allocs != 0 {
			t.Errorf("IsBenignRegex/Config(%q) allocated %.1f objects/op, want 0", s, allocs)
		}
	}
}
