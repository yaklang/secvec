package secvec_tests

import (
	"fmt"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Frozen coordinate ownership. These are the historical read/write sites
// that need equivalent facts after migration, not dependencies on the old
// implementations. A coordinate can be registered and explainable before
// every specialized input for its producer has a behavior test.
type coordinateBlock struct {
	first, end         int
	group              string
	kind               sv.Interpretability
	producer, consumer string
}

var blocks = []coordinateBlock{
	{0, 8, "t1_morphology", sv.InterpWhiteBox, "byteStatistics.projectByteStats / structuredLike / uriPathLike", "rankedProjection / ParamSlot"},
	{8, 16, "t1_scale_entropy", sv.InterpWhiteBox, "byteStatistics.projectByteStats", "rankPlan / HTTPGlobalVector.observeSelected"},
	{16, 24, "t1_encoding_syntax", sv.InterpWhiteBox, "byteStatistics.projectEncodingAndDelimiters", "httpFieldTotals.finish / poolParamVectors2x"},
	{24, 40, "t1_attack_primitive", sv.InterpWhiteBox, "primitiveInput.projectPrimitives", "maxParamSlotAttack / payloadSignals"},
	{40, 48, "t1_syntax_rhythm", sv.InterpGreyBox, "projectSyntaxSpectrum", "retainedSpectrum.finish / HTTPRegionRanker"},
	{48, 60, "t1_ngram_sketch", sv.InterpOpaque, "projectViewSketch / fillNgramSketch12", "retainedSpectrum.finish / HTTPRegionRanker"},
	{60, 64, "t1_traffic_context", sv.InterpWhiteBox, "vectorFrame.finish", "HTTPGlobalVector.observeSelected"},
	{64, 76, "t2_ext_payload", sv.InterpWhiteBox, "primitiveInput.projectPrimitives", "HTTPGlobalVector.observeSelected / rankPlan"},
	{76, 82, "t2_benign_suppress", sv.InterpWhiteBox, "vectorFrame.finish / suppressCleanStructure", "poolParamVectors2x / payloadSignals"},
	{82, 88, "t2_ext_payload", sv.InterpWhiteBox, "vectorFrame.finish / primitiveInput.projectPrimitives", "ParamSlot / HTTPParamVector"},
	{88, 91, "t2_http_ctx", sv.InterpWhiteBox, "dissectHTTP / encodeParamLocation", "FlowDissection / ParamSlot"},
	{91, 106, "t2_http_req", sv.InterpWhiteBox, "dissectHTTP / scorePathSignals2x / poolParamVectors2x", "EmbedRequest2x"},
	{106, 118, "t2_http_resp", sv.InterpWhiteBox, "dissectHTTP / analyzeProjectedResponse", "EmbedHTTP2x"},
	{118, 119, "t2_http_req", sv.InterpWhiteBox, "dissectHTTP", "EmbedRequest2x"},
	{119, 120, "t2_http_resp", sv.InterpWhiteBox, "dissectHTTP", "EmbedHTTP2x"},
	{120, 128, "t2_http_sketch", sv.InterpOpaque, "httpTokenSketch.finish", "FlowDissection.Vec2x"},
	{128, 140, "t3_l4_geom", sv.InterpWhiteBox, "populateTransport64", "Upgrade2xWithWire"},
	{140, 148, "t3_tcp_state", sv.InterpWhiteBox, "populateTransport64", "Upgrade2xWithWire"},
	{148, 158, "t3_tls_sni", sv.InterpWhiteBox, "populateTransport64", "Upgrade2xWithWire"},
	{158, 167, "t3_timing_session", sv.InterpWhiteBox, "populateTransport64", "Upgrade2xWithWire"},
	{167, 176, "t3_raw_proto", sv.InterpWhiteBox, "scoreRawWireProtocols / populateTransport64", "Upgrade2xWithWire"},
	{176, 184, "t3_attacker_profile", sv.InterpWhiteBox, "scoreHighFreqAttackerAttribution", "Upgrade2xWithWire"},
	{184, 192, "t3_pkt_rhythm", sv.InterpGreyBox, "populateTransport64", "Upgrade2xWithWire"},
	{192, 256, "t3_wide_sketch", sv.InterpOpaque, "fillWideMultiScaleSketch", "EmbedWire4x / EmbedPayload4x"},
}

func TestFeatureCoordinateInventory(t *testing.T) {
	specs := sv.AllDimSpecs()
	if sv.DimPVec != 64 || sv.DimPVec2x != 128 || len(specs) != 256 {
		t.Fatal("public vector widths changed")
	}
	seen := map[string]int{}
	next := 0
	for _, b := range blocks {
		if b.first != next || b.end <= b.first || b.end > len(specs) {
			t.Fatalf("gap or overlap at %d: %+v", next, b)
		}
		next = b.end
		t.Run(fmt.Sprintf("%03d-%03d_%s", b.first, b.end-1, b.group), func(t *testing.T) {
			t.Logf("%s -> %s", b.producer, b.consumer)
			for i := b.first; i < b.end; i++ {
				d := specs[i]
				tier := 1
				if i >= 64 {
					tier++
				}
				if i >= 128 {
					tier++
				}
				if d.Index != i || d.Tier != tier || d.Group != b.group || d.Kind != b.kind || d.Name == "" || d.CNName == "" || d.Description == "" {
					t.Fatalf("invalid dimension %d: tier=%d group=%q kind=%q name=%q", i, d.Tier, d.Group, d.Kind, d.Name)
				}
				if old, ok := seen[d.Name]; ok {
					t.Fatalf("alias %q at %d and %d", d.Name, old, i)
				}
				seen[d.Name] = i
				var one sv.PVec4x
				one[i] = .625
				e := one.ExplainWhiteBox(1)
				if b.kind == sv.InterpWhiteBox {
					if len(e) != 1 || e[0].Index != i || e[0].Name != d.Name || e[0].Value != one[i] {
						t.Fatalf("one-hot explanation mismatch d%d", i)
					}
				} else if len(e) != 0 {
					t.Fatalf("opaque or compressed coordinate %d became a white-box feature", i)
				}
				if (one.To2x().Upgrade4x() == one) != (i < 128) || (one.ToPVec().Upgrade4x() == one) != (i < 64) {
					t.Fatalf("coordinate %d crossed a public prefix", i)
				}
			}
		})
	}
	if next != 256 {
		t.Fatalf("unregistered tail at %d", next)
	}
}
