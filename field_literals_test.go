package secvec

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestLiteralFactsAcrossFieldViews(t *testing.T) {
	e := getRulesEngine()
	all, err := ragel.CompileLiteralMask(fieldLiterals)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		s, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		r := rand.New(rand.NewSource(416))
		for n := 0; n < 300; n++ {
			words := []string{"sample", "Mixed Case", "component", "home.page", "plan%2ename", "蓝色"}
			if n%3 == 0 {
				words = append(words, strings.ToUpper(fieldLiterals[n%len(fieldLiterals)].Text))
			}
			if n%5 == 0 {
				words = append(words, "pr%6ftotype")
			}
			r.Shuffle(len(words), func(i, j int) { words[i], words[j] = words[j], words[i] })
			raw := []byte(strings.Join(words, " "))
			if _, err := p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, s); err != nil {
				t.Fatal(err)
			}
			for i, b := range [][]byte{raw, s.NormBytes()} {
				if len(b) == 0 {
					continue
				}
				f, ok := s.LiteralFacts(ragel.TrackKind(i))
				expect, _ := all.Matches(b)
				if !ok || f != expect {
					t.Fatalf("case %d track %d facts=%x ready=%t expected=%x", n, i, f, ok, expect)
				}
				if b := p.DecisionFlags(e.wordReject); b != e.wordReject {
					t.Fatal("fact bits can reject words")
				}
			}
		}
	}
}

func TestObjectFactsRespectTrimmedField(t *testing.T) {
	p := getRulesEngine().prog
	s, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Some declarations end in whitespace. Compare the old isolated
	// projection with the merged word on both complete and trimmed views.
	for i, lit := range deserLiteralSpecs {
		for _, suffix := range []string{"", " detail", " \r\n"} {
			b := []byte("  " + strings.ToUpper(lit.lit) + suffix)
			if _, err = p.ScanStream(b, 0, ragel.StreamOptions{}, s); err != nil {
				t.Fatal(err)
			}
			facts := trackLiterals(s, ragel.TrackRaw, len(b))
			if !facts.known || trackLiterals(s, ragel.TrackRaw, len(b)-1).known {
				t.Fatal("invalid track size accepted")
			}
			for _, v := range [][]byte{b, trimScalar(b)} {
				m := computeBytePresenceMask(v)
				got, want := facts.objectHits(v, &m), deserScalarLiterals.matchesMasked(v, &m)
				if got != want {
					t.Fatalf("literal %d, lengths %d/%d: got %x want %x", i, len(v), len(b), got, want)
				}
			}
		}
	}
}

func TestFieldScalarRecordPlan(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for i, pat := range scalarRecordSpecs {
			// Include repeated delimiters, raw binary endings, spaces and
			// unrelated negative tracks while reusing one field workspace.
			for _, b := range [][]byte{
				[]byte("a=blue%26b=green\r\n" + pat.lit),
				[]byte("item;&,=" + pat.lit + " file.txt"),
				[]byte("plain"), []byte("%30_blue"),
			} {
				if _, err := p.ScanStream(b, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
					t.Fatal(err)
				}
				for tr, val := range [][]byte{b, sc.NormBytes()} {
					if len(val) == 0 {
						continue
					}
					m := computeBytePresenceMask(val)
					f := trackLiterals(sc, ragel.TrackKind(tr), len(val))
					if got, want := f.scalarRecords(len(val), &m), scalarFacts(scalarRecords.matches(val)); got != want || !got.exact() {
						t.Fatalf("record %d track %d size %d: %x want %x", i, tr, len(val), got, want)
					}
					if got := f.scalarRecords(len(val)-1, &m); got != unknownScalarFacts {
						t.Fatal("record reused on a shorter view")
					}
				}
			}
		}
		sc.Close()
	}
}

func TestFilenameControlTrailingPrefix(t *testing.T) {
	const prefix = "\xf3\xa0\x80"
	for _, tt := range []struct {
		value string
		want  bool
	}{
		{"blue." + prefix, false}, {"blue." + prefix + "\x81", true}, {"blue." + prefix + "0" + prefix, true},
		{"abc" + prefix + ".png", true}, {"blue.png", false}, {"blue%ef%bc%8e.png", false},
		{"blue%ef%bc%8e.png" + prefix, false}, {"blue.\xe2\x81\xa7.png", true},
	} {
		b := []byte(tt.value)
		m := computeBytePresenceMask(b)
		for _, r := range []scalarFacts{unknownScalarFacts, scalarFacts(scalarRecords.matches(b))} {
			if got := r.filenameControl(b, &m); got != tt.want {
				t.Errorf("value %x result %t, want %t", b, got, tt.want)
			}
		}
	}
}

func TestFoldedFactsStayWithinHTTPField(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		observed := 0
		for _, lit := range fieldLiterals {
			for _, text := range []string{"Dir%2F" + strings.ToUpper(lit.Text), "Dir%2FMix+Home", "plain"} {
				raw := []byte(text)
				if _, err = p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				var buf [512]byte
				for _, plan := range []*ragel.PercentPlan{uriProofPlan, formProofPlan} {
					decoded, ok := plan.Decode(buf[:0], raw, nil)
					if !ok {
						continue
					}
					bits, aligned := plan.FoldedLiteralFacts(sc, len(decoded))
					if aligned {
						if text == "plain" || strings.Contains(text, "+") && sc.Stats.QueryPlusDecoded != (plan == formProofPlan) {
							t.Fatal("evidence reused for a different field or plus convention")
						}
						want, _ := fragmentLiterals.Matches(decoded)
						if bits != want {
							t.Fatalf("folded evidence %x, independent %x", bits, want)
						}
						if bits != 0 {
							observed++
						}
					}
				}
			}
		}
		if observed == 0 {
			t.Fatal("no passive literal evidence on aligned views")
		}
	}
}

func TestStreamedHeaderAndUploadLiterals(t *testing.T) {
	for _, p := range []*ragel.Program{getRulesEngine().prog, getRulesEngine().prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		specs := append(append([]miniMaskACPat(nil), encodedBreakSpecs...), uploadExcerptSpecs...)
		for _, item := range specs {
			raw := []byte("a%20b " + strings.ToUpper(item.lit) + " text")
			if _, err = p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			dec := sc.NormBytes()
			for tr, b := range [][]byte{raw, dec} {
				if len(b) == 0 {
					continue
				}
				f := trackLiterals(sc, ragel.TrackKind(tr), len(b))
				m := computeBytePresenceMask(b)
				if !f.known || f.lineFacts(b, &m) != encodedLineFacts(b, &m) {
					t.Fatalf("line projection for %q track %d", item.lit, tr)
				}
				got := f.bits >> factExcerptBase & (1<<upExcerptCount - 1)
				if want := uploadPartExcerptSet.matches(b); got != want {
					t.Fatalf("part projection for %q track %d got %x want %x", item.lit, tr, got, want)
				}
				if g, w := f.uploadExcerpt(b, &m), uploadPartExcerptProofMasked(b, &m); g != w {
					t.Fatalf("part classification for %q track %d", item.lit, tr)
				}
				// A subspan cannot inherit the enclosing field's matches.
				sub := b[len(b)-4:]
				if f.lineFacts(sub, nil) != 0 {
					t.Fatalf("inherited line facts for %q", item.lit)
				}
			}
			rm, dm := &sc.Stats.RawByteMask, &sc.Stats.NormByteMask
			if g, w := (*fieldProjections)(nil).streamedLineProof(sc, raw, dec, false), encodedCRLFTracks(raw, dec, false, rm, dm); g != w {
				t.Fatalf("line classification for %q got %+v want %+v", item.lit, g, w)
			}
		}
	}
}

func TestScalarWindowPositionsAndIndependentSpelling(t *testing.T) {
	for _, p := range []*ragel.Program{getRulesEngine().prog, getRulesEngine().prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			s               string
			head, call, esc bool
		}{
			{"0YSOSERIAL", false, false, false},
			{"ySoSerIaL ", true, false, false},
			{"123456ad(X", false, false, false},
			{"1234567Ad(", false, true, false},
			{"on(aaaaCT(", false, true, false},
			{"x%3Dy%26z", false, false, true},
			{"x%253Dy", false, false, false},
			{"plain", false, false, false},
		} {
			b := []byte(tc.s)
			if _, err := p.ScanStream(b, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			complete := trackLiterals(sc, ragel.TrackRaw, len(b))
			if !complete.known {
				t.Fatal("missing complete facts")
			}
			m := computeBytePresenceMask(b)
			for _, f := range []literalEvidence{complete, {}} {
				if f.objectBoundary(b, true, false) != tc.head || f.objectBoundary(b, false, true) != tc.call ||
					f.escapedSeparator(b, &m) != tc.esc {
					t.Fatalf("window %q known=%v", tc.s, f.known)
				}
			}
			if tc.head && complete.objectBoundary(trimScalar(b), true, false) {
				t.Fatal("outer space reused after trim")
			}
			if tc.s == "x%253Dy" {
				n := sc.NormBytes()
				mask := computeBytePresenceMask(n)
				if string(n) != "x=y" || trackLiterals(sc, ragel.TrackDecoded, len(n)).escapedSeparator(n, &mask) {
					t.Fatal("normalized spelling must not keep the intermediate separator")
				}
				var buf [32]byte
				var pm [4]uint64
				v, ok := uriProofPlan.Decode(buf[:0], b, &pm)
				bits, known := uriProofPlan.FoldedLiteralFacts(sc, len(v))
				first := literalEvidence{bits: bits, known: known, size: len(v)}
				if !ok || string(v) != "x%3Dy" || known || !first.escapedSeparator(v, &pm) {
					t.Fatal("intermediate spelling borrowed a different track's absence")
				}
			}
		}
		sc.Close()
	}
}

// Compare each dictionary with an independent reader on the exact
// spelling. The two trailing-space terms are absent after trimming, even
// when present in the passive stream flags of the parent.
func TestScalarTermGroupsStayLocal(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{
			"Notes ... FrAgMeNt ", "product%20fragment%20", "Component %74ar%20", "SKU: TypEfLaG=1",
			"%%23 ... blue LINKNAME=report", "color%20fragment%20...", "teapot", "plain . title",
			"%20%20", "day №7", "FrAgM%45nt paper ...", "fresh session",
		} {
			raw := []byte(s)
			if _, err := p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			for i, b := range [][]byte{raw, sc.NormBytes()} {
				if len(b) == 0 {
					continue
				}
				facts := trackLiterals(sc, ragel.TrackKind(i), len(b))
				for _, plan := range []termDictionary{archiveTerms, endpointTerms, markupTerms} {
					if _, ok := sc.ObservedMask(ragel.TrackKind(i), plan.LiteralMask); !ok {
						t.Fatal("unbound reader")
					}
					for _, span := range [][]byte{b, trimScalar(b)} {
						mask := computeBytePresenceMask(span)
						want := plan.read(span)
						if got := facts.maskedTerms(plan, span, &mask); got != want {
							t.Fatalf("%q track %d length %d: %x != %x", s, i, len(span), got, want)
						}
						if got := (literalEvidence{}).maskedTerms(plan, span, &mask); got != want {
							t.Fatalf("independent span %q: %x != %x", s, got, want)
						}
					}
				}
			}
		}
	}
}

// One binding produces facts for both readers. Neither an independent
// subrange nor the next field can inherit a positive or a negative.
func TestScalarRecordViewBoundaries(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{
			"Title -- " + strings.ToUpper(upgradeH2First),
			"title -- " + strings.Replace(upgradeWSFirst, ":", "%3A", 1),
			"title -- " + upgradeH2First[:len(upgradeH2First)-1],
			"  " + strings.ToUpper(registryModelKey) + "blue/model-1 ",
			"data " + strings.Replace(registryArtifactKey, "=", "%3D", 1) + "file.txt",
			"one two three", "  note -- " + upgradeWSFirst + "    ", "websocket, h2c",
		} {
			raw := []byte(text)
			_, err = p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc)
			if err != nil {
				t.Fatal(err)
			}
			for i, b := range [][]byte{raw, sc.NormBytes()} {
				if len(b) < 2 {
					continue
				}
				evidence := trackLiterals(sc, ragel.TrackKind(i), len(b))
				for _, part := range [][]byte{b, b[1:], trimScalar(b)} {
					m := computeBytePresenceMask(part)
					facts := evidence.scalarRecords(len(part), &m)
					val := strings.ToLower(string(part))
					reg := strings.Contains(val, registryModelKey) || strings.Contains(val, registryArtifactKey)
					multi := strings.Contains(val, upgradeWSFirst) || strings.Contains(val, upgradeH2First)
					if facts.exact() != (len(part) == len(b)) || facts.exact() && facts.has(sfRegistry) != reg || facts.multiUpgrade(part) != multi {
						t.Fatalf("bad alternatives on track %d, size %d/%d", i, len(part), len(b))
					}
					if got, want := facts.singleLineHeader(part), singleLineHeaderSpoofProof(part); got != want {
						t.Fatalf("header mismatch on track %d, size %d/%d", i, len(part), len(b))
					}
					if got, want := (*referenceField)(nil).resourcePathFacts(part, &m, facts), resourcePathProofMasked(part, &m); got != want {
						t.Fatalf("path mismatch on track %d, size %d/%d", i, len(part), len(b))
					}
				}
			}
		}
		sc.Close()
	}
}
