// This suite tests the public embedding contract against frozen
// coordinates. Public embeddings and detached field facts share the same
// fixtures. Neither check links a second detector or uses live traffic.
package secvec_tests

import (
	"fmt"
	"math"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The expectations came from a separate 94ab1ff / 1436989 workspace with
// Go 1.26.1, minirehs_regions, no overlays and default profiles. Both CGO
// settings gave identical float32 bits on arm64. Sparse literals omit +0
// only. Every coordinate, including every implicit zero, is checked.
type payloadCase struct {
	name, text string
	want       sv.PVec2x
}

type fieldCase struct {
	loc         sv.ParamLocation
	name, value string
	slot        sv.PVec2x
	// HTTPParamVector shares the frozen slot prefix, but its suffix uses
	// another schema. Never take this prefix from a vector under test.
	paramTail sv.HTTPParamVector
}

func (f *fieldCase) param() sv.HTTPParamVector {
	v := f.paramTail
	copy(v[:88], f.slot[:88])
	return v
}

type flowCase struct {
	name, req, resp string
	latency         float64
	incomplete      bool
	want            sv.PVec2x
	fields          []fieldCase
}

func exact(t *testing.T, label string, got, want []float32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s width %d, want %d", label, len(got), len(want))
	}
	for i, x := range want {
		a, b := math.Float32bits(got[i]), math.Float32bits(x)
		if a != b {
			t.Errorf("%s d[%d] = %g (%08x), want %g (%08x)", label, i, got[i], a, x, b)
		}
	}
}

func TestFrozenPayload(t *testing.T) {
	for _, tc := range payloads(t) {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.text)
			v64, v128 := sv.EmbedPayload(raw), sv.EmbedPayload2x(raw)
			exact(t, "payload64", v64[:], tc.want[:64])
			exact(t, "payload128", v128[:], tc.want[:])
			if wide, ok := wideSketches[tc.name]; ok {
				var want sv.PVec4x
				copy(want[:128], tc.want[:])
				copy(want[192:], wide[:])
				v := sv.EmbedPayload4x(raw)
				exact(t, "payload256", v[:], want[:])
			}
		})
	}
}

func TestFrozenHTTP(t *testing.T) {
	// Reuse a workspace across normal, incomplete and response-only inputs.
	var ws sv.FlowWorkspace
	for i := range flows {
		tc := &flows[i]
		t.Run(tc.name, func(t *testing.T) {
			req, resp := []byte(tc.req), []byte(tc.resp)
			ws.Meta = sv.FlowMeta{LatencyMs: tc.latency}
			fd, params := sv.DissectHTTPParamsInto(req, resp, &ws)
			ownedParams := sv.EmbedHTTPParams2x(req)
			if len(ownedParams) != len(tc.fields) {
				t.Fatalf("owned parameters=%d want %d", len(ownedParams), len(tc.fields))
			}
			if len(fd.Params) != len(tc.fields) || len(params) != len(tc.fields) {
				t.Fatalf("slots=%d parameters=%d want %d of each", len(fd.Params), len(params), len(tc.fields))
			}
			if got := ws.ScanStats().Incomplete; got != tc.incomplete {
				t.Errorf("incomplete=%t want %t", got, tc.incomplete)
			}
			exact(t, "aggregate64", fd.AggPayloadVec[:], tc.want[:64])
			exact(t, "flow128", fd.Vec2x[:], tc.want[:])
			for j := range tc.fields {
				f, p := &tc.fields[j], &fd.Params[j]
				if p.Name != f.name || p.Location != f.loc || p.Value != f.value {
					t.Fatalf("slot %d changed identity or original spelling, want %s/%s", j, f.loc, f.name)
				}
				label := fmt.Sprintf("slot %d %s/%s", j, f.loc, f.name)
				exact(t, label+" 64", p.Vec[:], f.slot[:64])
				exact(t, label+" 128", p.Vec2x[:], f.slot[:])
				want := f.param()
				exact(t, label+" HTTPParam", params[j][:], want[:])
				exact(t, label+" owned HTTPParam", ownedParams[j][:], want[:])
			}
			var owned sv.PVec2x
			switch {
			case tc.req == "":
				owned = sv.EmbedResponse2x(resp)
			case tc.resp == "":
				owned = sv.EmbedRequest2x(req)
			default:
				owned = sv.EmbedHTTP2x(req, resp, ws.Meta)
			}
			exact(t, "owned128", owned[:], tc.want[:])
		})
	}
}

// Both transport examples come from secvec_test.go. The SPA example
// also supplies session counters. No network or benchmark is run.
func TestFrozenWire(t *testing.T) {
	dashboardWire := &sv.WireInput{
		DstPort: 443,
		Packets: []sv.WirePacket{
			{Dir: sv.DirClientToServer, PayloadLen: 102, TCPFlags: sv.TCPFlagPSH | sv.TCPFlagACK, WinSize: 65535, IATMs: 10},
			{Dir: sv.DirServerToClient, PayloadLen: 118, TCPFlags: sv.TCPFlagPSH | sv.TCPFlagACK, WinSize: 65535, IATMs: 14},
		},
		TLS: &sv.TLSInfo{Present: true, Version: 0x0304, CipherCount: 16, ExtensionCount: 14, HasGREASE: true, ALPN: "h2", SNI: "app.example.com"},
	}
	spaWire := &sv.WireInput{
		DstPort: 443,
		Packets: []sv.WirePacket{
			{Dir: sv.DirClientToServer, PayloadLen: 290, TCPFlags: sv.TCPFlagPSH | sv.TCPFlagACK, WinSize: 65535, IATMs: 10},
			{Dir: sv.DirServerToClient, PayloadLen: 1420, TCPFlags: sv.TCPFlagPSH | sv.TCPFlagACK, WinSize: 65535, IATMs: 5},
		},
		TLS: &sv.TLSInfo{Present: true, Version: 0x0304, CipherCount: 16, ExtensionCount: 15, HasGREASE: true, ALPN: "h2", SNI: "app.example.com"},
		Session: &sv.SessionInfo{
			DurationMs:       1000,
			ReqCount:         60,
			UniquePathCount:  45,
			StaticAssetCount: 40,
			ClaimedBrowserUA: true,
			RequestIATMs:     []float64{14, 16, 15, 18, 13},
		},
	}
	for _, tt := range []struct {
		flow *flowCase
		wire *sv.WireInput
		tail sv.PVec4x
	}{{&dashboard, dashboardWire, dashboardTail}, {&spa, spaWire, spaTail}} {
		tc := tt.flow
		want := tt.tail
		copy(want[:128], tc.want[:])
		got := sv.EmbedWire4x([]byte(tc.req), []byte(tc.resp), sv.FlowMeta{LatencyMs: tc.latency}, tt.wire)
		exact(t, tc.name+"256", got[:], want[:])
	}
}
