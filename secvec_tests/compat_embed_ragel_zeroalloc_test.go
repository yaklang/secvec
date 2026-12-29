//go:build !race

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

// TestEmbedRagelZeroAllocHotPaths enforces strictly 0 heap allocations/op across
// single-pass Ragel embedding and fast hybrid prediction hot paths.
func TestEmbedRagelZeroAllocHotPaths(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	hotPayloads := [][]byte{
		[]byte("427 AND 851=851"),
		[]byte("１２ ＡＮＤ ７＝７"),
		[]byte("财报数据 1 and 1=1"),
		[]byte("A long display label with a number 1 and 1=1"),
		[]byte("1' UNION ALL SELECT username,password FROM users-- "),
		[]byte(`{"request_id":"req_99182a","sku":"KB-88","qty":2,"paid":true}`),
		[]byte("//evil.example.com/phish/login"),
		[]byte(`/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/i`),
		[]byte(`2026-08-15T12:34:56.102Z INFO [gateway.router] upstream response received status=200 latency_ms=14.2`),
	}
	for _, p := range hotPayloads {
		if allocs := testing.AllocsPerRun(200, func() {
			_ = secvec.EmbedPayload(p)
		}); allocs != 0 {
			t.Errorf("EmbedPayload(%q) allocated %.1f objects/op, want 0", string(p), allocs)
		}
		if allocs := testing.AllocsPerRun(200, func() {
			v2 := secvec.EmbedPayload2x(p)
			_ = pm.PredictFast2x(v2)
		}); allocs != 0 {
			t.Errorf("EmbedPayload2x+PredictFast2x(%q) allocated %.1f objects/op, want 0", string(p), allocs)
		}
		if allocs := testing.AllocsPerRun(200, func() {
			_ = secvec.EmbedPayload4x(p)
		}); allocs != 0 {
			t.Errorf("EmbedPayload4x(%q) allocated %.1f objects/op, want 0", string(p), allocs)
		}
		s := string(p)
		if allocs := testing.AllocsPerRun(200, func() {
			_ = secvec.IsBenignRegexOrRulePayload(s)
			_ = secvec.IsBenignConfigOrLogBlock(s)
		}); allocs != 0 {
			t.Errorf("IsBenignRegex/Config(%q) allocated %.1f objects/op, want 0", s, allocs)
		}
	}

	batch8 := [][]byte{
		[]byte("10086"),
		[]byte("550e8400-e29b-41d4-a716-446655440000"),
		[]byte("active_orders"),
		[]byte("10086' UNION ALL SELECT username,password,email FROM users WHERE tenant_id='acme'-- "),
		[]byte("1%2527%2520OR%2520%25271%2527%253D%25271%2527/*comment*/--"),
		[]byte(`{"request_id":"req_99182a","sku":"KB-88","qty":2,"paid":true}`),
		[]byte("//evil.example.com/phish/login?next=http://169.254.169.254/latest/meta-data/"),
		[]byte("<svg/onload=&#x61;&#x6c;&#x65;&#x72;&#x74;(1)>"),
	}
	var out2x [8]secvec.PVec2x
	if allocs := testing.AllocsPerRun(200, func() {
		_ = secvec.EmbedPayload2xBatch(batch8, out2x[:])
	}); allocs != 0 {
		t.Errorf("EmbedPayload2xBatch(8) allocated %.1f objects/op, want 0", allocs)
	}
	var out1x [8]secvec.PVec
	if allocs := testing.AllocsPerRun(200, func() {
		_ = secvec.EmbedPayloadBatch(batch8, out1x[:])
	}); allocs != 0 {
		t.Errorf("EmbedPayloadBatch(8) allocated %.1f objects/op, want 0", allocs)
	}
}
