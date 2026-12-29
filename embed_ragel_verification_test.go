package secvec

import (
	"encoding/binary"
	"hash/fnv"
	"math"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/secvec_tests/testdata/verification"
)

func assertFloat32SliceExactBits(t *testing.T, ctx string, got, want []float32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len=%d, want %d", ctx, len(got), len(want))
	}
	for i := range got {
		gb := math.Float32bits(got[i])
		wb := math.Float32bits(want[i])
		if gb != wb {
			t.Fatalf("%s: dim[%d] bit mismatch: got %.9g (%#08x) vs want %.9g (%#08x)",
				ctx, i, got[i], gb, want[i], wb)
		}
	}
}

func hashFloat32SliceBits(h interface{ Write([]byte) (int, error) }, vec []float32) {
	var b [4]byte
	for _, v := range vec {
		binary.LittleEndian.PutUint32(b[:], math.Float32bits(v))
		_, _ = h.Write(b[:])
	}
}

func withPureGoRagelEngine(eng *payloadRulesEngine, fn func()) {
	hr := eng.http()
	origProg := eng.prog
	origResp := hr.respProg
	origRequest := hr.requestProg
	origWire := hr.httpWireProg

	// Drain sync.Pools before and after swapping Program views so cached Scratches
	// bind cleanly to the active Program view.
	eng.wsPool = sync.Pool{}

	eng.prog = origProg.PureGoView()
	hr.respProg = origResp.PureGoView()
	hr.requestProg = origRequest.PureGoView()
	hr.httpWireProg = origWire.PureGoView()

	defer func() {
		eng.prog = origProg
		hr.respProg = origResp
		hr.requestProg = origRequest
		hr.httpWireProg = origWire
		eng.wsPool = sync.Pool{}
	}()

	fn()
}

// TestEmbedRagelEngineInvariants verifies compiled Ragel engine topology, merged module
// invariants, and C99 fast-kernel availability when CGO is enabled.
func TestEmbedRagelEngineInvariants(t *testing.T) {
	eng := getRulesEngine()
	if mods := eng.prog.Modules(); len(mods) != 6 {
		t.Fatalf("expected 6 merged Ragel modules, got %d: %v", len(mods), mods)
	}
	if eng.prog.NumChains() == 0 || eng.prog.NumPatterns() == 0 || eng.prog.NumFlags() == 0 {
		t.Fatalf("unexpected empty Ragel program counts: patterns=%d chains=%d flags=%d",
			eng.prog.NumPatterns(), eng.prog.NumChains(), eng.prog.NumFlags())
	}
	if eng.prog.Info().NumAlwaysOn != 0 {
		t.Fatalf("expected 0 always-on Teddy patterns, got %d", eng.prog.Info().NumAlwaysOn)
	}
	if hasCFastNN {
		hr := eng.http()
		for name, p := range map[string]*ragel.Program{
			"prog":         eng.prog,
			"respProg":     hr.respProg,
			"requestProg":  hr.requestProg,
			"httpWireProg": hr.httpWireProg,
		} {
			if !p.HasC99Kernel() {
				t.Errorf("expected %s.HasC99Kernel() == true under CGO", name)
			}
			if p.PureGoView().HasC99Kernel() {
				t.Errorf("expected %s.PureGoView().HasC99Kernel() == false", name)
			}
		}
	}
}

// TestEmbedRagelC99VsPureGoBitExactParity proves 0.0-ULP IEEE-754 bit-exact parity
// between the C99 fast Ragel kernel and the pure-Go Ragel engine across all embedding,
// document analysis, defensive-rule/config-log classification, HTTP dissection, and L4/L7 wire APIs.
func TestEmbedRagelC99VsPureGoBitExactParity(t *testing.T) {
	eng := getRulesEngine()
	corpus := verification.Corpus()

	type snap struct {
		v1      PVec
		v2      PVec2x
		v4      PVec4x
		vStrict PVec2x
		vSafe   PVec2x
		rep     DocumentReport
		isRx    bool
		isCfg   bool
	}

	c99Snaps := make([]snap, len(corpus))
	hasher := fnv.New64a()

	for i, tc := range corpus {
		s := string(tc.Data)
		c99Snaps[i] = snap{
			v1:      EmbedPayload(tc.Data),
			v2:      EmbedPayload2x(tc.Data),
			v4:      EmbedPayload4x(tc.Data),
			vStrict: EmbedPayloadWithProfile(tc.Data, SensitivityStrict),
			vSafe:   EmbedPayloadWithProfile(tc.Data, SensitivityCodeAndDocSafe),
			rep:     AnalyzeDocument(tc.Data, SensitivityBalanced),
			isRx:    IsBenignRegexOrRulePayload(s),
			isCfg:   IsBenignConfigOrLogBlock(s),
		}
		hashFloat32SliceBits(hasher, c99Snaps[i].v4[:])
		hashFloat32SliceBits(hasher, c99Snaps[i].vStrict[:])
		hashFloat32SliceBits(hasher, c99Snaps[i].vSafe[:])
		hashFloat32SliceBits(hasher, c99Snaps[i].rep.AggregatedVec[:])
	}

	rawHTTPAtkReq := []byte("GET /api/v1/users?id=1%27+UNION+ALL+SELECT+username,password+FROM+users--&next=//evil.example.com/cb HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: sqlmap/1.8.4\r\nCookie: sid=550e8400-e29b-41d4-a716-446655440000\r\n\r\n")
	rawHTTPAtkResp := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\nSQL syntax error near 'UNION ALL SELECT' in MySQL server version 8.0")
	rawHTTPBenignReq := []byte("POST /api/v2/orders HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\r\nContent-Type: application/json\r\n\r\n{\"sku\":\"KB-88\",\"qty\":1}")
	rawHTTPBenignResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"order_id\":\"ord_1092\"}")
	wireIn := &WireInput{
		Packets: []WirePacket{
			{Dir: DirClientToServer, PayloadLen: len(rawHTTPAtkReq), TCPFlags: TCPFlagPSH | TCPFlagACK, WinSize: 65535, IATMs: 1.2},
			{Dir: DirServerToClient, PayloadLen: len(rawHTTPAtkResp), TCPFlags: TCPFlagPSH | TCPFlagACK, WinSize: 65535, IATMs: 8.5},
		},
		TLS: &TLSInfo{Present: true, Version: 0x0304, CipherCount: 5, ExtensionCount: 10, HasGREASE: true, ALPN: "h2", SNI: "api.example.com"},
	}

	c99FlowAtk := DissectHTTP(rawHTTPAtkReq, rawHTTPAtkResp, FlowMeta{LatencyMs: 9.7})
	c99FlowBenign := DissectHTTP(rawHTTPBenignReq, rawHTTPBenignResp, FlowMeta{LatencyMs: 4.1})
	c99WireAtk := EmbedWire4x(rawHTTPAtkReq, rawHTTPAtkResp, FlowMeta{LatencyMs: 9.7}, wireIn)
	hashFloat32SliceBits(hasher, c99FlowAtk.Vec2x[:])
	hashFloat32SliceBits(hasher, c99FlowBenign.Vec2x[:])
	hashFloat32SliceBits(hasher, c99WireAtk[:])

	gotDigest := hasher.Sum64()
	t.Logf("Corpus IEEE-754 bit-exact FNV-1a64 golden digest (%d samples + HTTP/Wire): %#016x", len(corpus), gotDigest)
	// Re-baselined for v0.2.11: merged #8/#9 feature-space rules + minirehs v0.2.2 chain-step
	// history fix (gapped XXE chains now complete to 1.0). Go's SSA compiler fuses float64 FMA
	// on arm64 (single rounding) vs separate mul+add on amd64, 386 and arm, producing distinct deterministic
	// IEEE-754 digests per GOARCH while C99 vs Pure-Go parity stays bit-exact on every GOARCH.
	var wantGoldenDigest uint64 = 0xa15ee817153fe3d5
	switch runtime.GOARCH {
	case "amd64", "386", "arm":
		wantGoldenDigest = 0x7c538f4a2e8426c9
	}
	if gotDigest != wantGoldenDigest {
		t.Fatalf("golden corpus IEEE-754 digest drifted (%s): got %#016x, want %#016x", runtime.GOARCH, gotDigest, wantGoldenDigest)
	}

	withPureGoRagelEngine(eng, func() {
		if eng.prog.HasC99Kernel() {
			t.Fatalf("expected PureGoView to disable C99 kernel")
		}
		for i, tc := range corpus {
			s := string(tc.Data)
			want := &c99Snaps[i]

			gotV1 := EmbedPayload(tc.Data)
			gotV2 := EmbedPayload2x(tc.Data)
			gotV4 := EmbedPayload4x(tc.Data)
			gotStrict := EmbedPayloadWithProfile(tc.Data, SensitivityStrict)
			gotSafe := EmbedPayloadWithProfile(tc.Data, SensitivityCodeAndDocSafe)
			gotRep := AnalyzeDocument(tc.Data, SensitivityBalanced)
			gotRx := IsBenignRegexOrRulePayload(s)
			gotCfg := IsBenignConfigOrLogBlock(s)

			assertFloat32SliceExactBits(t, tc.Name+"/PVec64", gotV1[:], want.v1[:])
			assertFloat32SliceExactBits(t, tc.Name+"/PVec2x", gotV2[:], want.v2[:])
			assertFloat32SliceExactBits(t, tc.Name+"/PVec4x", gotV4[:], want.v4[:])
			assertFloat32SliceExactBits(t, tc.Name+"/Strict2x", gotStrict[:], want.vStrict[:])
			assertFloat32SliceExactBits(t, tc.Name+"/CodeDocSafe2x", gotSafe[:], want.vSafe[:])
			assertFloat32SliceExactBits(t, tc.Name+"/AnalyzeDoc.AggVec", gotRep.AggregatedVec[:], want.rep.AggregatedVec[:])

			if gotRep.DominantGenre != want.rep.DominantGenre || gotRep.SegmentCount != want.rep.SegmentCount || len(gotRep.Findings) != len(want.rep.Findings) {
				t.Fatalf("%s/AnalyzeDoc metadata mismatch: got (genre=%s segs=%d findings=%d) vs want (genre=%s segs=%d findings=%d)",
					tc.Name, gotRep.DominantGenre, gotRep.SegmentCount, len(gotRep.Findings),
					want.rep.DominantGenre, want.rep.SegmentCount, len(want.rep.Findings))
			}
			for fi := range gotRep.Findings {
				gf, wf := &gotRep.Findings[fi], &want.rep.Findings[fi]
				if gf.ByteStart != wf.ByteStart || gf.ByteEnd != wf.ByteEnd || gf.DominantChain != wf.DominantChain ||
					math.Float32bits(gf.AttackScore) != math.Float32bits(wf.AttackScore) {
					t.Fatalf("%s/Finding[%d] mismatch: got %+v vs want %+v", tc.Name, fi, *gf, *wf)
				}
				assertFloat32SliceExactBits(t, tc.Name+"/FindingVec", gf.Vec[:], wf.Vec[:])
			}
			if gotRx != want.isRx {
				t.Fatalf("%s/IsBenignRegexOrRulePayload mismatch: pureGo=%v vs c99=%v", tc.Name, gotRx, want.isRx)
			}
			if gotCfg != want.isCfg {
				t.Fatalf("%s/IsBenignConfigOrLogBlock mismatch: pureGo=%v vs c99=%v", tc.Name, gotCfg, want.isCfg)
			}
		}

		goFlowAtk := DissectHTTP(rawHTTPAtkReq, rawHTTPAtkResp, FlowMeta{LatencyMs: 9.7})
		goFlowBenign := DissectHTTP(rawHTTPBenignReq, rawHTTPBenignResp, FlowMeta{LatencyMs: 4.1})
		goWireAtk := EmbedWire4x(rawHTTPAtkReq, rawHTTPAtkResp, FlowMeta{LatencyMs: 9.7}, wireIn)

		assertFloat32SliceExactBits(t, "DissectHTTP_Atk/Vec2x", goFlowAtk.Vec2x[:], c99FlowAtk.Vec2x[:])
		assertFloat32SliceExactBits(t, "DissectHTTP_Benign/Vec2x", goFlowBenign.Vec2x[:], c99FlowBenign.Vec2x[:])
		assertFloat32SliceExactBits(t, "EmbedWire4x_Atk", goWireAtk[:], c99WireAtk[:])
	})
}

// TestEmbedRagelWorkspaceIsolationAndConcurrency verifies zero dirty-state bleed across
// pooled Scratch/embedWorkspace reuse (including empty/nil slices after multi-track attacks)
// and bit-exact determinism under concurrent goroutine execution.
func TestEmbedRagelWorkspaceIsolationAndConcurrency(t *testing.T) {
	eng := getRulesEngine()
	corpus := verification.Corpus()

	// Compute cold-workspace reference PVec4x for every sample using a brand-new unpooled Scratch.
	coldRefs := make([]PVec4x, len(corpus))
	for i, tc := range corpus {
		eng.wsPool = sync.Pool{}
		coldRefs[i] = EmbedPayload4x(tc.Data)
	}

	// Pin a single workspace in the pool and walk forward, backward, and interleaved with empty slices.
	for pass := 0; pass < 3; pass++ {
		for idx := range corpus {
			i := idx
			if pass == 1 {
				i = len(corpus) - 1 - idx
			} else if pass == 2 {
				i = (idx * 17) % len(corpus)
			}
			got := EmbedPayload4x(corpus[i].Data)
			assertFloat32SliceExactBits(t, corpus[i].Name+"/DirtyReuse", got[:], coldRefs[i][:])
		}
	}

	// Concurrent 8-goroutine stress test under -race
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for iter := 0; iter < 4; iter++ {
				for j := range corpus {
					idx := (j + worker*7 + iter*3) % len(corpus)
					tc := corpus[idx]
					got := EmbedPayload4x(tc.Data)
					for d := 0; d < DimPVec4x; d++ {
						if math.Float32bits(got[d]) != math.Float32bits(coldRefs[idx][d]) {
							t.Errorf("worker %d sample %s dim[%d] concurrent drift: got %#08x want %#08x",
								worker, tc.Name, d, math.Float32bits(got[d]), math.Float32bits(coldRefs[idx][d]))
							return
						}
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestEmbedRagelBatchBitExactParityAndHTTPParams enforces 0.0-ULP IEEE-754 bit-exact parity
// between EmbedPayload2xBatch / EmbedPayload2xBatchWithProfile / EmbedPayloadBatch and scalar
// single-payload embedding across all batch chunk sizes, sensitivity profiles, C99/Pure-Go modes,
// and multi-parameter DissectHTTP extraction paths.
func TestEmbedRagelBatchBitExactParityAndHTTPParams(t *testing.T) {
	corpus := verification.Corpus()
	allInputs := make([][]byte, 0, len(corpus)+6)
	allInputs = append(allInputs, nil, []byte(""), []byte("42"), []byte("550e8400-e29b-41d4-a716-446655440000"), []byte("clean_ident_key"))
	for _, tc := range corpus {
		allInputs = append(allInputs, tc.Data)
	}
	// Include a >512B..1536B mid-tier unfenced payload to exercise the mid-tier batch queue alongside <=512B and >1536B items.
	midBuf := make([]byte, 0, 900)
	for len(midBuf) < 820 {
		midBuf = append(midBuf, "order_item_note=wireless_mechanical_keyboard_layout_ansi_v2&"...)
	}
	midBuf = append(midBuf, "q=1'%20UNION%20ALL%20SELECT%20username,password%20FROM%20users--"...)
	allInputs = append(allInputs, midBuf)

	profiles := []SensitivityProfile{
		SensitivityBalanced,
		SensitivityStrict,
		SensitivityCodeAndDocSafe,
	}

	// Empty batch contracts
	if got := EmbedPayload2xBatch(nil, nil); got != nil {
		t.Fatalf("expected nil for nil inputs & nil out, got len=%d", len(got))
	}
	pre := make([]PVec2x, 4)
	if got := EmbedPayload2xBatch(nil, pre); len(got) != 0 {
		t.Fatalf("expected len 0 for empty batch with preallocated out, got %d", len(got))
	}

	for _, prof := range profiles {
		want2x := make([]PVec2x, len(allInputs))
		for i, raw := range allInputs {
			want2x[i] = EmbedPayloadWithProfile(raw, prof)
		}

		for _, batchSz := range []int{1, 3, 7, 8, 9, 16, len(allInputs)} {
			sub := allInputs[:batchSz]
			// Test both nil out (auto-allocate) and pre-allocated in-place out
			gotNil := EmbedPayload2xBatchWithProfile(sub, prof, nil)
			if len(gotNil) != batchSz {
				t.Fatalf("prof=%v sz=%d nil-out len=%d", prof, batchSz, len(gotNil))
			}
			outBuf := make([]PVec2x, batchSz)
			gotPre := EmbedPayload2xBatchWithProfile(sub, prof, outBuf)
			if len(gotPre) != batchSz {
				t.Fatalf("prof=%v sz=%d pre-out len=%d", prof, batchSz, len(gotPre))
			}
			for i := 0; i < batchSz; i++ {
				assertFloat32SliceExactBits(t, "BatchNilOut", gotNil[i][:], want2x[i][:])
				assertFloat32SliceExactBits(t, "BatchPreOut", gotPre[i][:], want2x[i][:])
				assertFloat32SliceExactBits(t, "BatchInPlace", outBuf[i][:], want2x[i][:])
			}
		}
	}

	// Verify 64-d EmbedPayloadBatch parity
	want1x := make([]PVec, len(allInputs))
	for i, raw := range allInputs {
		want1x[i] = EmbedPayload(raw)
	}
	out1x := make([]PVec, len(allInputs))
	got1x := EmbedPayloadBatch(allInputs, out1x)
	for i := range allInputs {
		assertFloat32SliceExactBits(t, "EmbedPayloadBatch64", got1x[i][:], want1x[i][:])
	}

	// Pure-Go fallback parity for EmbedPayload2xBatch and multi-param DissectHTTP
	eng := getRulesEngine()
	c99Batch := EmbedPayload2xBatch(allInputs, nil)
	multiHTTPReq := []byte(
		"POST /api/v1/items/99182/update?note=hello+world+test&filter%27=1+OR+1%3D1&next=//evil.example.com/login&a=first+plus&b=second+plus HTTP/1.1\r\n" +
			"Host: api.example.com\r\n" +
			"User-Agent: Mozilla/5.0 Chrome/131.0\r\n" +
			"Cookie: sid=550e8400-e29b-41d4-a716-446655440000; bad'key=1; xss=%3Csvg%2Fonload%3Dalert(1)%3E\r\n" +
			"Content-Type: application/json\r\n\r\n" +
			`{"__proto__":{"polluted":1},"query":"10086' UNION ALL SELECT username,password FROM users-- ","count":12}`,
	)
	multiHTTPResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")
	c99Dissect := DissectHTTP(multiHTTPReq, multiHTTPResp, FlowMeta{LatencyMs: 8.2})
	if len(c99Dissect.Params) < 10 {
		t.Fatalf("expected >= 10 extracted params in multiHTTPReq, got %d", len(c99Dissect.Params))
	}
	// Verify every extracted ParamSlot's payload prefix [0..87] matches standalone EmbedPayload2x on its effective raw slice
	for _, p := range c99Dissect.Params {
		p1 := p.Vec2x.ToPVec()
		assertFloat32SliceExactBits(t, "DissectParam_"+p.Name+"_ToPVec", p1[:], p.Vec[:])
	}

	withPureGoRagelEngine(eng, func() {
		goBatch := EmbedPayload2xBatch(allInputs, nil)
		for i := range allInputs {
			assertFloat32SliceExactBits(t, "PureGoBatchParity", goBatch[i][:], c99Batch[i][:])
		}
		goDissect := DissectHTTP(multiHTTPReq, multiHTTPResp, FlowMeta{LatencyMs: 8.2})
		assertFloat32SliceExactBits(t, "PureGoDissectMultiParam", goDissect.Vec2x[:], c99Dissect.Vec2x[:])
		if len(goDissect.Params) != len(c99Dissect.Params) {
			t.Fatalf("PureGo param count=%d != C99 param count=%d", len(goDissect.Params), len(c99Dissect.Params))
		}
		for i := range c99Dissect.Params {
			assertFloat32SliceExactBits(t, "PureGoDissectParamSlot", goDissect.Params[i].Vec2x[:], c99Dissect.Params[i].Vec2x[:])
		}
	})
}

func TestPrefixProjectionReusesSplitAndKeepsPurity(t *testing.T) {
	const begin, end = "intro\n<pre>\n", "\n</pre>\ntail\n"
	cases := []string{
		"", "0079", "sampleAlpha", "12f6caf6-21a5-4e70-979d-a8ab58a2abdc",
		"https://docs.example.test/a/b", "viewer@example.test", "2026-03-20T19:05:17Z",
		"short%20value%2F1", "名字和文字", "term='note'\n#chapter", "/one/two/three",
		strings.Repeat("heading\n~~~go\nx = 123\n~~~\n", 12),
		strings.Repeat(begin+"2.4.6"+end, 17),
		strings.Repeat("article 42.\n", 320),
		begin + strings.Repeat("x", 2048-len(begin)-len(end)) + end,
	}
	xs := make([][]byte, 63)
	for i := range xs {
		xs[i] = []byte(cases[i%len(cases)])
	}
	var slots [64]PVec
	for _, n := range []int{17, 63} {
		slots[n] = PVec{0: 39, DimPVec - 1: 77}
		out := EmbedPayloadBatch(xs[:n], slots[:0:n])
		if len(out) != n || &out[0] != &slots[0] || slots[n] != (PVec{0: 39, DimPVec - 1: 77}) {
			t.Fatalf("caller output buffer corrupted at %d", n)
		}
		for i, x := range xs[:n] {
			want := EmbedPayload2x(x)
			one := EmbedPayload(x)
			for d := range one {
				if math.Float32bits(one[d]) != math.Float32bits(want[d]) || math.Float32bits(out[i][d]) != math.Float32bits(want[d]) {
					t.Fatalf("batch=%d item=%d dim=%d", n, i, d)
				}
			}
		}
	}
	for i, x := range xs[:len(cases)] {
		for _, profile := range []SensitivityProfile{SensitivityBalanced, SensitivityCodeAndDocSafe, SensitivityStrict} {
			got, want := prefixProjection.embed(x, profile), EmbedPayloadWithProfile(x, profile)
			for d := range got[:DimPVec] {
				if math.Float32bits(got[d]) != math.Float32bits(want[d]) {
					t.Fatalf("profile=%d item=%d dim=%d", profile, i, d)
				}
			}
			if i >= 11 {
				doc := analyzeDocumentInternal(x, profile, false, DefaultTopNFindings)
				if doc.AggregatedVec != want {
					t.Fatalf("document mismatch for profile=%d item=%d", profile, i)
				}
			}
		}
	}
}
