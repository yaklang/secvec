//go:build secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	sv "github.com/yaklang/secvec"
	"testing"
)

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
