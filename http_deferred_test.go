//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestPendingScalarSpectrum(t *testing.T) {
	for _, sample := range []struct {
		s string
		k scalarKind
	}{{"1", cleanNumber}, {"-1", cleanNumber}, {"2234411", cleanNumber},
		{"blue12", cleanIdent}, {"blue_Grass-9", cleanIdent}, {strings.Repeat("f390AA3c", 8), cleanHex}} {
		var want, got PVec2x
		var deferred pendingSpectrum
		projectScalar([]byte(sample.s), sample.k, &want)
		projectScalarCandidate([]byte(sample.s), sample.k, &got, &deferred)
		if len(sample.s) > 1 && (deferred.n == 0 || got == want) {
			t.Fatal("expected deferred transition spectrum", sample.s)
		}
		if deferred.n != 0 {
			deferred.finish(&got, nil)
		}
		for i, x := range want {
			if math.Float32bits(x) != math.Float32bits(got[i]) {
				t.Fatalf("%q dim %d got %v want %v", sample.s, i, got[i], x)
			}
		}
	}
}

func TestScalarPrefixAcrossQueuedFields(t *testing.T) {
	_, cfg := multiDefaults(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	values := []string{
		"aBcD5678eFgH", "", "3", "01", "1234", "blue", "456789abcdeffedcba123456789abcde",
		"8", "1111111", "xx", "v.01", "s.2", "site.31", "q.2", "p.4", "seq.2", "m.2", "c.2", "t.4",
	}
	cfg.Selection = ragel.RegionSelection{MinK: len(values), MaxK: len(values)}
	for i := 0; i < len(values); i++ {
		values[0], values[i] = values[i], values[0]
		raw := []byte("GET /?v=" + strings.Join(values, "&v=") + " HTTP/1.1\r\n\r\n")
		r, err := EmbedHTTPMultiInto(raw, cfg, &w)
		if err != nil || len(r.Regions.Fields) != len(values) || r.Regions.Stats.PayloadBatches < 2 {
			t.Fatalf("round %d fields %d: %v", i, len(r.Regions.Fields), err)
		}
		for _, f := range r.Regions.Fields {
			got := f.Vector
			want := EmbedPayload2xString(values[f.Index])
			for j, x := range want[:Dim2xHasHTTPCtx] {
				if math.Float32bits(got[j]) != math.Float32bits(x) {
					t.Fatalf("round %d index %d dim %d got %g want %g", i, f.Index, j, got[j], x)
				}
			}
		}
	}
}

// The name heap retains a prefix even when values already occupy all
// final slots. Check that prefix before the workspace is reused.
func TestDeferredIdentifierSpectrum(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DisableSparseActive = true
	var lazy, eager HTTPRegionWorkspace
	defer lazy.Close()
	defer eager.Close()
	probe := HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 4}, Visit: func(HTTPSelectionSample) {}}
	if err := eager.SetSelectionProbe(&probe); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ProductSKU", "shop.inventory.Display", "shop." + strings.Repeat("abc", 70)} {
		raw := []byte("GET /?" + name + "=7" + strings.Repeat("&item.display.Name=red%20blue&ProductSKU=9", 12) + " HTTP/1.1\r\n\r\n")
		got, tr, err := d.DetectTraceInto(raw, cfg, nil, &lazy, nil)
		if err != nil || lazy.totals.identifiers != 25 || len(lazy.identifiers.fields) == 0 || lazy.delaySpectrum == featureplan.Eager {
			t.Fatalf("missing name competition for %q: %d, %v", name, lazy.totals.identifiers, err)
		}
		want, ref, err := d.DetectTraceInto(raw, cfg, nil, &eager, nil)
		if err != nil || eager.delaySpectrum || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(tr, ref) ||
			!reflect.DeepEqual(lazy.identifiers.fields, eager.identifiers.fields) {
			t.Fatalf("retained name changed for %q: %v", name, err)
		}
	}
}

// A second selection probe forces complete prefixes on every original
// candidate. The primary heap, pooled vector and all counters must match
// when only the enabled ranker consumes a transition or sketch feature.
func TestDeferredRegionRanker(t *testing.T) {
	_, cfg := multiDefaults(t)
	shared := cfg.Ranker
	var lazy, eager HTTPRegionWorkspace
	defer lazy.Close()
	defer eager.Close()
	probe := HTTPSelectionProbe{Selection: ragel.RegionSelection{MinK: 1, MaxK: 8}, Visit: func(HTTPSelectionSample) {}}
	if err := eager.SetSelectionProbe(&probe); err != nil {
		t.Fatal(err)
	}
	requests := [][]byte{
		[]byte("GET /items?x=book&x=123&y=ab%2Bcd&n=220&z=red+blue&other=5&d=ZW50cnk6IHJlY29yZCAxMjM= HTTP/1.1\r\nCookie: a=green; b=orange\r\n\r\n"),
		[]byte("POST /search HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"kind":"red","ids":[1,11,111],"label":"blue &amp; yellow","size":2244,"price":1.005}`),
		regionCookieRequest(69),
	}
	leaf := func(x float64) httpParamNode { return httpParamNode{feature: httpParamLeaf, value: x} }
	for feature := TransitionDimStart - 2; feature < SketchDimStart+SketchDimCount; feature++ {
		switch feature {
		case TransitionDimStart - 2:
			cfg.Ranker = nil
		case TransitionDimStart - 1:
			cfg.Ranker = shared
		default:
			m := &HTTPRegionRanker{httpForest: httpForest{width: 88, trees: [][]httpParamNode{
				{{feature: uint16(feature), left: 1, right: 2, value: math.Nextafter(.125, 0)}, leaf(-1), leaf(2)},
			}}}
			m.bands = compileRankBands(&m.httpForest)
			m.shallow = compileHTTPBlocks(m.trees, 3)
			var v [88]float32
			if _, ok := m.tryBandRank(v[:], true); ok || len(m.bands) != 1 {
				t.Fatal("ranker accepted an unprojected feature", feature)
			}
			cfg.Ranker = m
		}
		for _, k := range []int{1, 3} {
			cfg.Selection = ragel.RegionSelection{MinK: k, MaxK: k}
			for _, raw := range requests {
				a, err := EmbedHTTPMultiInto(raw, cfg, &lazy)
				if err != nil || lazy.delaySpectrum == featureplan.Eager {
					t.Fatal("lazy path", err)
				}
				b, err := EmbedHTTPMultiInto(raw, cfg, &eager)
				if err != nil || eager.delaySpectrum || !reflect.DeepEqual(a, b) {
					t.Fatalf("feature=%d K=%d length=%d mismatch or err %v", feature, k, len(raw), err)
				}
				for i, x := range a.Vector {
					if math.Float32bits(x) != math.Float32bits(b.Vector[i]) {
						t.Fatalf("feature=%d K=%d pool bit mismatch %d", feature, k, i)
					}
				}
			}
		}
	}
}

func TestShortDecimalCompleteDomain(t *testing.T) {
	var global, wantGlobal HTTPGlobalVector
	for _, raw := range []string{"", "-", "-1", "+1", "1e3", "0.01", "12345", " 12", "1\x00", "1\xff"} {
		var v PVec2x
		if projectDecimal([]byte(raw), &v) || v != (PVec2x{}) {
			t.Fatalf("admitted %q", raw)
		}
	}
	var digits [4]byte
	for width, limit := 1, 10; width <= 4; width, limit = width+1, limit*10 {
		for value := range limit {
			q := value
			for i := width - 1; i >= 0; i-- {
				digits[i] = '0' + byte(q%10)
				q /= 10
			}
			raw := digits[:width]
			var got, want PVec2x
			if !projectDecimal(raw, &got) {
				t.Fatalf("rejected %q", raw)
			}
			projectScalar(raw, cleanNumber, &want)
			for i := range got {
				if math.Float32bits(got[i]) != math.Float32bits(want[i]) {
					t.Fatalf("changed %q feature %d", raw, i)
				}
			}
			global.observeDecimal(&got)
			wantGlobal.observe(&want, LocQuery, 0, 0, ragel.SyntaxWindow{})
			if global != wantGlobal {
				t.Fatalf("changed running sums for %q", raw)
			}
		}
	}
}

// A clean-looking alphabet alone is insufficient. Compare every coordinate
// before selection and after deferred materialization on the same scratch.
func TestScannedWordProjection(t *testing.T) {
	checkFieldProjection(t, false)
}

func TestScannedTextProjection(t *testing.T) {
	checkFieldProjection(t, true)
}

func TestRegionEndEvidence(t *testing.T) {
	e := getRulesEngine()
	ws := e.acquireWorkspace()
	defer e.releaseWorkspace(ws)
	r, err := e.prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// Across lane reuse, exercise single and multiple authority separators,
	// a document window, and a suffix visible only after decoding.
	samples := []string{
		"https://shop.example.invalid/detail", "plain", "{{order.total",
		"next=https://shop.example.invalid/?to=https://img.example.invalid/",
		"notes|rev\\N  ", "notes%7Crev%5Cr", "%7B%7Bname", "x",
		base64.StdEncoding.EncodeToString([]byte("https://shop.example.invalid/items")),
		"plain%20value", base64.StdEncoding.EncodeToString([]byte("ordinary catalogue entry")),
	}
	for _, morph := range []bool{true, false} {
		opts := ragel.StreamOptions{
			EnableInlineDecode: true, MaxDecodeBytes: 1024, EnableBase64Peek: true,
			CollectMorphology: morph, SkipLegacyMaterialize: true,
			SkipSubMachines: 1<<e.subs.regexDef | 1<<e.subs.configLog,
		}
		seen := 0
		var decoded, peeked bool
		visit := func(i int, raw []byte, sc *ragel.Scratch) {
			seen++
			decoded = decoded || sc.Stats.HasDecoded
			peeked = peeked || sc.Stats.B64Len > 0
			// Ordinary scans run every registered observer in order.
			if _, err := e.prog.ScanStream(raw, 0, opts, ws.sc); err != nil {
				t.Fatal(err)
			}
			for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
				for id := ragel.FlagID(0); id < ragel.MaxFlags; id++ {
					if sc.TrackHasFlag(tr, id) != ws.sc.TrackHasFlag(tr, id) ||
						sc.TrackHasUnfencedFlag(tr, id) != ws.sc.TrackHasUnfencedFlag(tr, id) {
						t.Fatalf("field %d track %d flag %d differed, morphology %v", i, tr, id, morph)
					}
				}
				for id := ragel.RegID(0); id < ragel.MaxRegs; id++ {
					if sc.TrackReg(tr, id) != ws.sc.TrackReg(tr, id) {
						t.Fatalf("field %d track %d register %d differed, morphology %v", i, tr, id, morph)
					}
				}
				for id := ragel.SlotID(0); id < ragel.MaxSlots; id++ {
					if sc.TrackSlot(tr, id) != ws.sc.TrackSlot(tr, id) {
						t.Fatalf("field %d track %d slot %d differed, morphology %v", i, tr, id, morph)
					}
				}
			}
		}
		if err := r.Begin(0, opts, ragel.RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		// Coprime sample and batch sizes rotate each input through all lanes.
		const passes = 8
		for i := 0; i < passes*len(samples); i++ {
			if ok, err := r.Push(i, []byte(samples[i%len(samples)])); err != nil || !ok {
				t.Fatalf("field %d admitted %v, error %v", i, ok, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != passes*len(samples) {
			t.Fatalf("visited %d fields, error %v", seen, err)
		}
		if !decoded || !peeked {
			t.Fatalf("missing derived tracks, decoded %v, base64 %v", decoded, peeked)
		}
	}
}

func checkFieldProjection(t *testing.T, text bool) {
	t.Helper()
	e := getRulesEngine()
	ws := e.acquireWorkspace()
	defer e.releaseWorkspace(ws)
	w := HTTPRegionWorkspace{engine: e}
	w.embed.sc = ws.sc
	opts := ragel.StreamOptions{
		EnableInlineDecode: true, MaxDecodeBytes: 8192, EnableBase64Peek: true,
		CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true,
		EnableSketch12: true, SkipLegacyMaterialize: true, CollectChainPositions: true,
		SkipSubMachines: 1<<e.subs.regexDef | 1<<e.subs.configLog | 1<<e.subs.regionGrams,
	}
	project := func(raw []byte, v *PVec2x, p *pendingSpectrum) bool { return testMorphology(&w, raw, v, p, !text) }
	check := func(raw []byte) bool {
		t.Helper()
		sc := ws.sc
		if err := e.prog.ScanStreamBatch([][]byte{raw}, 0, opts, []*ragel.Scratch{sc}); err != nil {
			t.Fatal(err)
		}
		var eager, late, want PVec2x
		var p pendingSpectrum
		w.embed.witness = segmentWitness{rawOK: true, ghostOK: true}
		if !project(raw, &eager, nil) {
			return false
		}
		if c := &w.embed.witness; !c.ready || !c.morphologyOnly || c.ghostOK || c.rawOK || c.decodedOK {
			t.Fatal("stale field observation")
		}
		if !project(raw, &late, &p) || p.n != len(raw) || p.normalized != sc.Stats.HasDecoded || p.merge != (sc.Stats.B64Len >= 6) {
			t.Fatal("missing deferred projection")
		}
		p.finish(&late, &sc.Stats)

		var sum segmentSummary
		sp := SegmentSpan{End: len(raw), Kind: SegKindPlain}
		summarizePreScannedSegment(e, ws, raw, sp, 0, &sum)
		ws.witness = w.embed.witness
		fullProjection.projectScannedSegment(e, ws, raw, raw, sp, SensitivityBalanced, sc.Stats.LexUnclosedQuote, sc.Stats.LexBracketImb, false, false, &sum, &want, nil, nil)
		finalizeSingleSegmentGenre(&want, &sum, SensitivityBalanced)
		if ws.witness.morphologyOnly || maxParamSlotAttack(&want) != 0 {
			t.Fatal("stale projection or nonzero risk")
		}
		if text {
			rs, err := e.prog.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer rs.Close()
			if err := rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
				var snap ragel.StreamStats
				st := out.Statistics().Read(&snap)
				acts := out.Actions()
				for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
					trWidth, firstByte, mask := out.Width(), byte(0), &st.RawByteMask
					if trWidth > 0 {
						firstByte = st.RawTrim.FirstByte
					}
					if tr == ragel.TrackDecoded {
						if !st.HasDecoded {
							continue
						}
						trWidth, firstByte, mask = st.NormLen, st.NormTrim.FirstByte, &st.NormByteMask
					}
					if acts.Register(tr, e.regs.attributeEnd) != 0 {
						continue
					}
					for _, loc := range []ParamLocation{LocQuery, LocCookie, LocHeader, LocPath, LocBody} {
						meta := httpFieldMeta{component: httpValueOnly, container: httpJSON}
						if b := (*HTTPRegionWorkspace)(nil).fieldBehaviorOutput(out, st, acts, e, &want, tr, mask, trWidth, firstByte, loc, "part", &meta); b != 0 {
							t.Fatalf("missing %s behavior %d on track %d", loc, b, tr)
						}
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Push(0, raw); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Finish(); err != nil {
				t.Fatal(err)
			}
		}
		for j, x := range want {
			if math.Float32bits(x) != math.Float32bits(eager[j]) || math.Float32bits(x) != math.Float32bits(late[j]) {
				t.Fatalf("%q dim %d eager %v deferred %v full %v", raw, j, eager[j], late[j], x)
			}
		}
		return true
	}
	if text {
		// A completed Base64 track still changes the spectrum and may
		// change encoding and clean-structure coordinates. The raw word
		// shortcut alone cannot supply them.
		encoded := base64.RawURLEncoding.EncodeToString
		const example = "ordinary catalogue entry"
		plain := encoded([]byte(example))
		for _, tc := range []struct {
			raw     string
			size    int
			decoded bool
		}{
			{"OSY-Yf1sTedeX9MN", 12, false},
			{plain, len(example), false},
			{plain + "%20v%201", len(example), true},
		} {
			if !check([]byte(tc.raw)) || ws.sc.Stats.B64Len != tc.size || ws.sc.Stats.HasDecoded != tc.decoded {
				t.Errorf("missing Base64 projection for %q", tc.raw)
			}
		}
		// Chains and the independent binary marker can originate
		// exclusively in the decoded Base64 view.
		chain := encoded([]byte("green garden books and tea"))
		if check([]byte(chain)) || ws.sc.TrackActiveChainMask(ragel.TrackBase64) == 0 {
			t.Error("lost Base64 chain fallback")
		}
		marker := encoded([]byte("the file metadata field in the example fixture includes header bytes: \xac\xed\x00\x05 only"))
		if check([]byte(marker)) || ws.sc.TrackActiveChainMask(ragel.TrackBase64) != 0 || !ws.sc.TrackHasFlag(ragel.TrackBase64, e.flags.javaSerMagic) {
			t.Error("lost Base64 marker fallback")
		}
		// Encoded letters supply prose evidence even without a word hit.
		// Four blanks and a bar isolate that evidence from the separate
		// natural-text score. Eight three-byte letters cross the score gate.
		for _, n := range []int{1, 3, 4, 7, 8, 21, 22} {
			raw := strings.Repeat("%E6%9C%88", n) + "%20%20%20%20%7C"
			if !check([]byte(raw)) {
				t.Errorf("missing decoded letter projection at %d letters", n)
			}
		}
		for _, v := range []string{"view-%E6%9C%88%E4%BB%BD-42", "item-%D0%B4%D0%B5%D0%BD", "val-%CE%BC%CE%B7", "r-%EC%9B%94"} {
			if !check([]byte(v)) {
				t.Errorf("missing decoded letter projection for %q", v)
			}
		}
		for _, v := range []string{"view-%E6%9C", "item-%25E6%259C%2588", "val-%E6%9C%88%25", "e%CC%81", "%E6%9C%88" + strings.Repeat("abc-", 160)} {
			if check([]byte(v)) {
				t.Errorf("missing full projection for field of length %d", len(v))
			}
		}
		for _, v := range []string{"sample%2Cword", "word%20after%2", "field x", "x%09y", "word%2512rest", "abc/def", "hello(1.1)", "v1.0_22%20A"} {
			if !check([]byte(v)) {
				t.Errorf("missing text projection for %q", v)
			}
		}
		// A class prefix followed by ordinary data has no independent
		// score. Compare both projection modes with full field semantics.
		for _, v := range []string{"ref%31item-order.summary", "c:item-order.summary", "region%2Do:details"} {
			if !check([]byte(v)) {
				t.Errorf("missing verified text projection for %q", v)
			}
		}
		for _, v := range []string{`{"@type":"com.example.Book"}`, `%7B%22%40type%22%3A%22com.example.Book%22%7D`} {
			if check([]byte(v)) {
				t.Errorf("lost serialization metadata for %q", v)
			}
		}
		// A structural flag can change URI and clean-structure suppression,
		// including the encoding features when the decoded form is used.
		for _, v := range []string{
			"https://app.example.invalid/help", "https%3A%2F%2Fapp.example.invalid%2Fhelp",
			"ui.link.enabled", "/user/login/details", "menu%2Freturn%2Fhome",
			"/doc/q", "2024-01-17T09:00:00Z", "user@example.invalid",
			"item=gold", "item=a&other=b", "[5]", `{"name":"one","count":1}`,
			"%7B%22name%22%3A%22one%22%7D", "one%3Dtwo%26a%3Db",
		} {
			if !check([]byte(v)) {
				t.Errorf("missing structural projection for %q", v)
			}
		}
		for _, v := range []string{"http://localhost/private", "http%3A%2F%2Flocalhost%2Fprivate", "http%3A%5C%5C3214677542.catalog.example/report"} {
			if check([]byte(v)) {
				t.Errorf("missing authority fallback for %q", v)
			}
		}
		// The same endpoint cue with a redirect argument needs the
		// general projection on either track.
		for _, v := range []string{"/login?goto=/help", "%2Flogin%3Fgoto%3D%2Fhelp"} {
			if check([]byte(v)) {
				t.Errorf("missing redirect argument fallback for %q", v)
			}
		}
		// Even innocuous text can carry an independent encoded-dot flag
		// or a chain hit from the conjunction in the middle of the field.
		for _, v := range []string{"v1%2E2", "green garden books and tea", "word%23", "a# ", "part%00end", "x%2500y", "raw%f0%9f%92%a1", "a/b\\c", "field\x7f", "part--"} {
			if check([]byte(v)) {
				t.Errorf("missing text fallback for %q", v)
			}
		}
		// Alternate raw and normalized punctuation, including controls,
		// quoted prose, a literal percent and all high-byte transitions.
		raw, enc := []byte("abc.ex.8"), []byte("abc%2eex.8")
		const hex = "0123456789ABCDEF"
		for i := 0; i < 256; i++ {
			raw[3] = byte(i)
			enc[4], enc[5] = hex[i>>4], hex[i&15]
			check(raw)
			check(enc)
			nested := []byte("a%2500cb")
			nested[4], nested[5] = enc[4], enc[5]
			check(nested)
		}
		w.refocus = true
		if check([]byte("word%20after")) {
			t.Fatal("focused field used summary shortcut")
		}
		return
	}
	for _, v := range []string{"part--", "OSY-Yf1sTedeX9MN", "v1%2E2", "abc/def", "part\x00", "field x"} {
		if check([]byte(v)) {
			t.Fatalf("missing fallback for %q", v)
		}
	}
	for _, v := range []string{"1.27.85", "v7.2_01", strings.Repeat("rev2.37.", 22)} {
		if !check([]byte(v)) {
			t.Fatalf("did not project %q", v)
		}
	}
	sample := []byte("v7.2001.x")
	for i := 0; i < 256; i++ {
		sample[5] = byte(i)
		check(sample)
	}
}

func TestMorphologyFieldKeyScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const value = "com.example.catalog.Product"
	for _, item := range []struct {
		key   string
		typed bool
	}{
		{"item", false}, {"row.@class", true}, {"record@type", false},
		{"row.inner.@type", true}, {"@type.name", false},
	} {
		raw := []byte("GET /list?" + item.key + "=" + value + " HTTP/1.1\r\nHost: catalog.invalid\r\n\r\n")
		r, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || r.Incomplete || (r.Regions.Stats.SerializedContent&SerializedJavaJSONPoly != 0) != item.typed {
			t.Fatalf("key %q, serialized %v, incomplete %v, err %v", item.key, r.Regions.Stats.SerializedContent, r.Incomplete, err)
		}
	}
}

// A literal percent at EOF can be harmless even when it appears in the
// normalized byte mask. Only a complete single layer may establish that.
func TestFieldPercentEvidence(t *testing.T) {
	e := getRulesEngine()
	ws := e.acquireWorkspace()
	defer e.releaseWorkspace(ws)
	w := HTTPRegionWorkspace{engine: e}
	w.context.screen = true
	sc := ws.sc
	w.embed.sc = sc
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 8192}
	cases := []struct {
		tail  string
		clean bool
	}{
		{"%", true}, {"%2", true}, {"%a", true}, {"%u", true}, {"%20", true}, {"%25", true},
		{"%25c", true}, {"%zz", false}, {"%qs%", false}, {"%25GG", false}, {"%2520", false},
		{"%25C4%2580", false}, {"%u0101", false}, {"%C4%80", false}, {"&#265;", false},
	}
	for _, tc := range cases {
		raw := []byte("blue%20a8%31" + tc.tail)
		for _, lim := range []int{len(raw), len(raw) - 1} {
			w.budget.decodeBytes = lim
			opts.MaxDecodeBytes = lim
			if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			var v PVec2x
			fast := testMorphology(&w, raw, &v, nil, false) && knownPercentLayer(&sc.Stats, w.decodeLimit(), sc.Actions())
			if fast != (tc.clean && lim == len(raw)) {
				t.Errorf("%q at %d got shortcut %v", raw, lim, fast)
			}
			if fast {
				if hit, ok := inspectGhostBitsMasked(raw, false, true, sc.Stats.RawByteMask, len(raw)); ok || hit != (ghostBitsMatch{}) {
					t.Fatalf("lost evidence for %q", raw)
				}
			}
		}
	}
}

// A dotted word followed by a nested escape and a backslash switches
// from morphology to full projection. Reusing the previous field's
// sparse feature assumptions can silently change the rank of i.
func TestHTTPFieldRankReuse(t *testing.T) {
	_, cfg := multiDefaults(t)
	cfg.Selection = ragel.RegionSelection{MinK: 8, MaxK: 8}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, query := range []string{
		`f=chapter.title&g=alphabet[[chapters\indexwords&h=page.next&i=alphabet%252541index\words`,
		"a=book.rev&b=plain&c=12&d=report.2020",
	} {
		raw := []byte("GET /?" + query + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		res, err := EmbedHTTPMultiInto(raw, cfg, &w)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, f := range res.Regions.Fields {
			if f.Identifier || f.Location != LocQuery {
				continue
			}
			v := (*PVec2x)(&f.Vector)
			evidence := httpRegionScore(v, maxParamSlotAttack(v))
			p := float32(sigmoid64(cfg.Ranker.margin(v[:88])))
			want := regionPriority(p, evidence)
			seen++
			if math.Float32bits(f.Rank) != math.Float32bits(want) {
				t.Fatalf("field %q rank %g want %g (evidence %g)", f.Name, f.Rank, want, evidence)
			}
		}
		if seen != 4 {
			t.Fatalf("ranked %d query values, want 4", seen)
		}
	}
}

// Drive the production fact selection independently of the request cursor.
// These tests deliberately reuse a single lane without field identities.
func testMorphology(w *HTTPRegionWorkspace, b []byte, v *PVec2x, p *pendingSpectrum, wordOnly bool) bool {
	if w.refocus || w.audit.contentMin() != 0 {
		return false
	}
	e := w.engine
	if w.effectPlan == nil {
		w.effectPlan = compileHTTPFieldEffects(e)
	}
	rs, err := e.prog.NewRegionScanner()
	if err != nil {
		return false
	}
	defer rs.Close()
	eng := w.engine
	if eng == nil {
		eng = getRulesEngine()
	}
	opts := ragel.StreamOptions{
		CollectMorphology:     true,
		EnableInlineDecode:    true,
		MaxDecodeBytes:        w.decodeLimit(),
		EnableBase64Peek:      true,
		RoleLUT:               &syntaxRoleLUT,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		EnableMorpheme:        true,
		SkipLegacyMaterialize: true,
		CollectChainPositions: true,
		SkipSubMachines:       1<<eng.subs.regexDef | 1<<eng.subs.configLog | 1<<eng.subs.regionGrams,
		NarrowingText:         ghostNarrowText,
		NarrowingMask:         ghostNarrowMask,
	}
	var settled bool
	if err := rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
		var snap ragel.StreamStats
		st := out.Statistics().Read(&snap)
		acts := out.Actions()
		fx := w.fieldEffectsOutput(-1, out)
		c := resolveMorphology(st, fx, out.Width(), w.decodeLimit(), acts)
		if c == 0 || wordOnly && c&projectWordOnly == 0 {
			return
		}
		if !c.complete() {
			s, avail := corroborateMorphologyOutput(out, acts, out.Narrowing(), &e.flags, &e.regs, &e.subs,
				c&projectWordOnly != 0, c&needRawDocument != 0, c&needDerivedDocument != 0,
				c&needNarrowing != 0, c&needRawClassical != 0, c&needDerivedClassical != 0)
			if !(s && avail) {
				return
			}
		}
		w.embed.witness = segmentWitness{ready: true, decodedReady: true, morphologyOnly: true}
		c.project(byteStatistics{stats: st, form: fx.Raw, entropy: rankedEntropy(out, st)}, fx.Decoded, &w.embed.cv, v, p)
		settled = true
	}); err != nil {
		return false
	}
	if _, err := rs.Push(0, b); err != nil {
		return false
	}
	if _, err := rs.Finish(); err != nil {
		return false
	}
	return settled
}
