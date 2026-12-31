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

// A clean-looking alphabet alone is insufficient. Compare every coordinate
// before selection and after deferred materialization on the same scratch.
func TestScannedWordProjection(t *testing.T) {
	checkFieldProjection(t, false)
}

func TestScannedTextProjection(t *testing.T) {
	checkFieldProjection(t, true)
}

func TestRegionEndEvidence(t *testing.T) {
	program, e := declaredPayload()
	r, err := program.NewRegionScanner()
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
		single := contractActions(t, false, opts)
		visit := func(out ragel.RegionOutput) {
			i := out.Index()
			if i != seen {
				t.Fatalf("delivery %d got field %d", seen, i)
			}
			seen++
			st, got := out.BorrowStats(), out.Actions()
			decoded = decoded || st.HasDecoded
			peeked = peeked || st.B64Len > 0
			// Replay the original fixture independently of the batched lane.
			contractScan(t, single, []byte(samples[i%len(samples)]), func(a ragel.FlowActions) {
				ref := a.Results()
				for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
					for id := ragel.FlagID(0); id < ragel.MaxFlags; id++ {
						if got.Flag(tr, id) != ref.Flag(tr, id) ||
							got.Unfenced(tr, id) != ref.Unfenced(tr, id) {
							t.Fatalf("field %d track %d flag %d differed, morphology %v", i, tr, id, morph)
						}
					}
					for id := ragel.RegID(0); id < ragel.MaxRegs; id++ {
						if got.Register(tr, id) != ref.Register(tr, id) {
							t.Fatalf("field %d track %d register %d differed, morphology %v", i, tr, id, morph)
						}
					}
					for id := ragel.SlotID(0); id < ragel.MaxSlots; id++ {
						if got.Slot(tr, id) != ref.Slot(tr, id) {
							t.Fatalf("field %d track %d slot %d differed, morphology %v", i, tr, id, morph)
						}
					}
				}
			})
		}
		if err := r.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, visit); err != nil {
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

// These requests are made after the field has been committed. A general
// vector cannot establish that a morphology-only shortcut was admissible.
func contractMorphologyColumn(t *testing.T, p *morphologyPlan, prog *ragel.Program, input []byte, opts ragel.StreamOptions, sc *ragel.Scratch) morphologyColumn {
	t.Helper()
	opts.NarrowingText, opts.NarrowingMask = ghostNarrowText, ghostNarrowMask
	var sub ragel.ColumnSubscription
	_, a, reader, err := p.reduction.ScanColumn(&sub, prog, segmentLanguages(), input, 0, opts, sc, 0)
	if err != nil || a.Status() != 0 {
		t.Fatalf("morphology delivery: %v, status %v", err, a.Status())
	}
	return p.commit(a, reader.Result(), opts.MaxDecodeBytes)
}

func checkFieldProjection(t *testing.T, text bool) {
	t.Helper()
	program, e := declaredPayload()
	sc, err := program.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	var w HTTPRegionWorkspace
	defer w.Close()
	project, err := morphologySubscription()
	if err != nil {
		t.Fatal(err)
	}
	var full coordinateFacts
	var witness segmentWitness
	opts := ragel.StreamOptions{
		EnableInlineDecode: true, MaxDecodeBytes: 8192, EnableBase64Peek: true,
		CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true,
		EnableSketch12: true, SkipLegacyMaterialize: true, CollectChainPositions: true,
		SkipSubMachines: 1<<e.subs.regexDef | 1<<e.subs.configLog | 1<<e.subs.regionGrams,
	}
	check := func(raw []byte) bool {
		t.Helper()
		facts := contractMorphologyColumn(t, project, program, raw, opts, sc)
		column := facts.actions
		witness = segmentWitness{rawOK: true, ghostOK: true}
		eager, _, admitted := project.project(facts, !text, false, w.refocus, &witness)
		if !admitted {

			return false
		}
		if c := &witness; !c.ready || !c.morphologyOnly || c.ghostOK || c.rawOK || c.decodedOK {
			t.Fatal("stale field observation")
		}
		late, keys, ok := project.project(facts, !text, true, w.refocus, &witness)
		st := column.Statistics()
		if !ok || keys.Width != len(raw) || keys.Normalized != st.HasDecoded || keys.Merge != (st.B64Len >= 6) {
			t.Fatal("missing deferred projection")
		}
		if !keys.Finish(&late, &st) {
			t.Fatal("cannot finish deferred projection")
		}

		sp := SegmentSpan{End: len(raw), Kind: SegKindPlain}
		full.witness = witness
		sum, want := projectTestColumn(t, &full, column, sp, SensitivityBalanced)
		finalizeSingleSegmentGenre(&want, &sum, SensitivityBalanced)
		if full.witness.morphologyOnly || maxParamSlotAttack(&want) != 0 {
			t.Fatal("stale projection or nonzero risk")
		}
		if text {
			rs, err := program.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer rs.Close()
			if err := rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
				st := out.BorrowStats()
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
						if b, known := project.behavior(acts, st, &want, tr, mask, trWidth, firstByte, loc, "part", &meta); !known || b != 0 {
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
			if !check([]byte(tc.raw)) || sc.Stats.B64Len != tc.size || sc.Stats.HasDecoded != tc.decoded {
				t.Errorf("missing Base64 projection for %q", tc.raw)
			}
		}
		// Chains and the independent binary marker can originate
		// exclusively in the decoded Base64 view.
		chain := encoded([]byte("green garden books and tea"))
		if check([]byte(chain)) || sc.TrackActiveChainMask(ragel.TrackBase64) == 0 {
			t.Error("lost Base64 chain fallback")
		}
		marker := encoded([]byte("the file metadata field in the example fixture includes header bytes: \xac\xed\x00\x05 only"))
		if check([]byte(marker)) || sc.TrackActiveChainMask(ragel.TrackBase64) != 0 || !sc.TrackHasFlag(ragel.TrackBase64, e.flags.javaSerMagic) {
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

// A literal percent at EOF can be harmless even when it appears in the
// normalized byte mask. Only a complete single layer may establish that.
func TestFieldPercentEvidence(t *testing.T) {
	program, _ := declaredPayload()
	sc, err := program.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	var w HTTPRegionWorkspace
	defer w.Close()
	w.context.screen = true
	opts := contractColumnOptions()
	proj, err := morphologySubscription()
	if err != nil {
		t.Fatal(err)
	}
	var witness segmentWitness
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
			facts := contractMorphologyColumn(t, proj, program, raw, opts, sc)
			a := facts.actions
			_, _, admitted := proj.project(facts, false, false, w.refocus, &witness)
			single, known := facts.singlePercent()
			if admitted && !known {
				t.Fatalf("unknown encoding proof for %q at %d", raw, lim)
			}
			fast := admitted && single
			if fast != (tc.clean && lim == len(raw)) {
				t.Errorf("%q at %d got shortcut %v", raw, lim, fast)
			}
			if fast {
				if hit, ok := evaluateGhostNarrowing(a.Statistics().Narrowing, false, true); ok || hit != (ghostBitsMatch{}) {
					t.Fatalf("lost evidence for %q", raw)
				}
			}
		}
	}
}
