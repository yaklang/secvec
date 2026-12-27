//go:build minirehs_regions

package secvec

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestRankedDeliveryWithoutFieldSource(t *testing.T) {
	if featureplan.Eager {
		t.Skip("this build explicitly requests all observers")
	}
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		for _, delay := range []bool{false, true} {
			w := HTTPRegionWorkspace{engine: e, effectPlan: compileHTTPFieldEffects(e), delaySpectrum: delay, deferRawSketch: delay, delayKeys: delay, collectGlobal: true, collectWindows: true}
			var err error
			w.scanner, err = p.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer w.scanner.Close()
			w.views.groups = make(map[httpGroup]httpGroupStats)
			w.context.active, w.context.screen = true, true
			w.values.active, w.values.filtering = true, true
			w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
			w.receive = w.receiveField
			w.visit = func(i int, _ []byte, _ *ragel.Scratch) { t.Fatalf("field %d required the live visitor", i) }
			input := []string{"violet", "bronze", "yellow", "indigo", "violet", "bronze", "indigo", "yellow", "violet", "bronze", "indigo", "yellow", "%5B%5D", "7", "zz", "{}", "Q", "cc"}
			if err = w.top.Reset(ragel.RegionSelection{MinK: len(input), MaxK: len(input)}); err != nil {
				t.Fatal(err)
			}
			opt := ragel.StreamOptions{CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true, EnableSyntaxWindow: true}
			if !delay {
				opt.SkipSubMachines = 1 << e.subs.regionGrams
			}
			if err = w.beginFields(opt); err != nil {
				t.Fatal(err)
			}
			for i, s := range input {
				loc := []ParamLocation{LocCookie, LocBody, LocQuery}[i%3]
				w.views.fields = append(w.views.fields, httpFieldMeta{nameBinding: bindingReady, component: httpValueOnly})
				// Deliberately supply no rawSlices. The compatibility field contains
				// a different spelling with the same width. No input is retained.
				w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: loc, name: "palette", value: strings.Repeat(".", len(s))})
				if ok, err := w.scanner.Push(i, []byte(s)); err != nil || !ok {
					t.Fatal(i, err)
				}
			}
			if _, err = w.scanner.Finish(); err != nil {
				t.Fatal(err)
			}
			if w.keptValues != len(input) || w.zeroSignalSkipped != 0 || w.embed.sc != nil || w.context.evidence.Kind != 0 ||
				w.activeCookieValues != 6 || len(w.prefixes) != len(input) || len(w.windows) != len(input) || len(w.values.slots) != len(input) {
				t.Fatalf("unexpected placement: kept=%d late=%d", w.keptValues, len(w.late))
			}
			ref, err := p.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			defer ref.Close()
			opt.SkipSubMachines = 1 << e.subs.regionGrams
			for i, s := range input {
				if _, err = p.ScanStream([]byte(s), 0, opt, ref); err != nil {
					t.Fatal(err)
				}
				var want PVec2x
				byteStatistics{stats: &ref.Stats, form: rawForm(ref.Actions(), &e.flags), entropy: rawHistogramEntropy(ref, len(s))}.projectByteStats(len(s), len(s), 0, &want)
				projectSpectrum(&want, &ref.Stats, len(s), nil, false, nil, nil)
				if i >= 12 {
					ws := e.acquireWorkspace()
					owned := ws.sc
					ws.sc = ref
					var sum segmentSummary
					sp := SegmentSpan{End: len(s), Kind: SegKindPlain}
					raw := []byte(s)
					summarizePreScannedSegment(e, ws, raw, sp, 0, &sum)
					want = PVec2x{}
					fullProjection.projectScannedSegment(e, ws, raw, raw, sp, SensitivityBalanced, ref.Stats.LexUnclosedQuote, ref.Stats.LexBracketImb, false, false, &sum, &want, nil, nil)
					finalizeSingleSegmentGenre(&want, &sum, SensitivityBalanced)
					ws.sc = owned
					e.releaseWorkspace(ws)
				}
				got := w.prefixes[i]
				if delay {
					w.late[i].finish(&got)
				}
				if !reflect.DeepEqual(got[:], want[:88]) || w.windows[i] != ref.Stats.SyntaxWindow {
					t.Fatalf("ranked projection %d mismatch delay=%v", i, delay)
				}
			}
		}
	}
}

func TestRankedMorphologyEffects(t *testing.T) {
	e := getRulesEngine()
	plan := compileHTTPFieldEffects(e)
	samples := []string{"Alice's pencil is blue", "contact@example.org", "/store/catalog/blue", "//store/catalog/blue", "https://example.org/catalog", "ftp://example.org/files", "2030-12-24T01:20:53Z", "{\"name\":\"blue\"}", "[1,2]", "a=b", "a=b&c=d", "file", "blue%20item", "%2Fstore%2Fcatalog", "contact%40example.org", "k%3Dv%26b%3D2", "%7B%22name%22%3A%22blue%22%7D", "end"}
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
		for i, s := range samples {
			if _, err = p.ScanStream([]byte(s), 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			fx := fieldEffects(plan.Project(sc))
			if !fx.Known || fx.HasDecoded != sc.Stats.HasDecoded || fx.Raw>>32 != (textForm(sc.Actions(), ragel.TrackRaw, &e.flags)|rawForm(sc.Actions(), &e.flags))>>32 {
				t.Fatalf("raw effect mismatch at %d", i)
			}
			const both = morphologySchemeStd6 - morphologyStructJSONRich
			if fx.HasDecoded && fx.Decoded&both != textForm(sc.Actions(), ragel.TrackDecoded, &e.flags)&both {
				t.Fatalf("derived effect mismatch at %d", i)
			}
			if !fx.HasDecoded && fx.Decoded != 0 {
				t.Fatalf("stale derived form at %d", i)
			}
		}
	}
}
