//go:build minirehs_regions

package secvec

import (
	"reflect"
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
			w := HTTPRegionWorkspace{engine: e, collectGlobal: true, collectWindows: true}
			var err error
			w.views.groups = make(map[httpGroup]httpGroupStats)
			w.context.active, w.context.screen = true, true
			w.values.active, w.values.filtering = true, true
			w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
			input := []string{"violet", "bronze", "yellow", "indigo", "violet", "bronze", "indigo", "yellow", "violet", "bronze", "indigo", "yellow", "%5B%5D", "7", "zz", "{}", "Q", "cc"}
			if err = w.top.Reset(ragel.RegionSelection{MinK: len(input), MaxK: len(input)}); err != nil {
				t.Fatal(err)
			}
			opt := ragel.StreamOptions{CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true, EnableSyntaxWindow: true}
			if !delay {
				opt.SkipSubMachines = 1 << e.subs.regionGrams
			}
			testRankedFacts(t, p, &w, input, opt, delay, func(i int) ParamLocation { return []ParamLocation{LocCookie, LocBody, LocQuery}[i%3] }, nil)
			if w.keptValues != len(input) || w.zeroSignalSkipped != 0 || w.emitReq != nil || len(w.frame.batch.rawSlices) > 0 || w.context.evidence.Kind != 0 ||
				w.activeCookieValues != 6 || len(w.prefixes) != len(input) || len(w.windows) != len(input) || len(w.values.slots) != len(input) {
				t.Fatalf("unexpected placement: kept=%d delay=%v", w.keptValues, delay)
			}
			ref, err := p.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			defer ref.Close()
			opt.SkipSubMachines = 1 << e.subs.regionGrams
			for i, s := range input {
				column := scanTestColumn(t, p, []byte(s), opt, ref)
				var want PVec2x
				byteStatistics{stats: &ref.Stats, form: rankFormOracle(ref.Actions(), ragel.TrackRaw, &e.flags), entropy: shannonEntropyMasked(&ref.Stats.Freq, &ref.Stats.RawByteMask, len(s))}.projectByteStats(len(s), len(s), 0, &want)
				projectSpectrum(&want, &ref.Stats, len(s), nil, false, nil, nil)
				if i >= 12 {
					var sum segmentSummary
					sp := SegmentSpan{End: len(s), Kind: SegKindPlain}
					sum, want = projectTestColumn(t, nil, column, sp, SensitivityBalanced)
					finalizeSingleSegmentGenre(&want, &sum, SensitivityBalanced)
				}
				got := w.prefixes[i]
				if !reflect.DeepEqual(got[:], want[:88]) || w.windows[i] != ref.Stats.SyntaxWindow {
					t.Fatalf("ranked projection %d mismatch delay=%v", i, delay)
				}
			}
		}
	}
}

func TestRankedMorphologyEffects(t *testing.T) {
	e := getRulesEngine()
	plan, err := compileFormProjection(&e.flags)
	if err != nil {
		t.Fatal(err)
	}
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
			a := sc.Actions().Scalars()
			var fx struct {
				Known, HasDecoded bool
				Raw, Decoded      uint64
			}
			fx.Known, fx.HasDecoded = a.Available(ragel.TrackRaw), a.Available(ragel.TrackDecoded)
			fx.Raw = plan.Project(&a, ragel.TrackRaw)
			fx.Decoded = plan.Project(&a, ragel.TrackDecoded) & textShapeMask
			if !fx.Known || fx.HasDecoded != sc.Stats.HasDecoded || fx.Raw>>32 != rankFormOracle(sc.Actions(), ragel.TrackRaw, &e.flags)>>32 {
				t.Fatalf("raw effect mismatch at %d", i)
			}
			const both = morphologySchemeStd6 - morphologyStructJSONRich
			if fx.HasDecoded && fx.Decoded&both != rankFormOracle(sc.Actions(), ragel.TrackDecoded, &e.flags)&both {
				t.Fatalf("derived effect mismatch at %d", i)
			}
			if !fx.HasDecoded && fx.Decoded != 0 {
				t.Fatalf("stale derived form at %d", i)
			}
		}
	}
}

// Compare the compact flag projection with independent reads of its
// actions, without giving either side the bytes of the input.
func rankFormOracle(a ragel.ActionFacts, tr ragel.TrackKind, f *payloadFlagIDs) uint64 {
	var bits uint64
	for _, term := range [...]ragel.FlagOutput{
		{Flag: f.morphApostropheProse, Bits: morphologyApostropheProse},
		{Flag: f.morphStructJSONRich, Bits: morphologyStructJSONRich},
		{Flag: f.morphStructJSONBare, Bits: morphologyStructJSONBare},
		{Flag: f.morphFormKV, Bits: morphologyFormKV},
		{Flag: f.morphSingleCleanKV, Bits: morphologySingleCleanKV},
		{Flag: f.morphCleanEmail, Bits: morphologyCleanEmail},
		{Flag: f.morphCleanTimestamp, Bits: morphologyCleanTimestamp},
		{Flag: f.uriSchemeHTTP, Bits: morphologySchemeHTTP},
		{Flag: f.cleanSingleSlashPath, Bits: morphologyCleanPath},
		{Flag: f.trimPfxDoubleSlash, Bits: morphologyDoubleSlash},
		{Flag: f.uriSchemeStd6, Bits: morphologySchemeStd6},
		{Flag: f.uriPathLead, Bits: morphologyPathLead},
		{Flag: f.morphBoolLit, Bits: morphologyBoolLit},
		{Flag: f.morphPureInt, Bits: morphologyPureInt},
		{Flag: f.morphPureFloat, Bits: morphologyPureFloat},
		{Flag: f.morphPureAlpha, Bits: morphologyPureAlpha},
		{Flag: f.morphCleanIdent, Bits: morphologyCleanIdent},
		{Flag: f.morphStandardUUID, Bits: morphologyStandardUUID},
		{Flag: f.morphPureHex, Bits: morphologyPureHex},
		{Flag: f.morphTrailingDotJWT, Bits: morphologyTrailingDotJWT},
		{Flag: f.morphJWTBody, Bits: morphologyJWTBody},
	} {
		if a.Flag(tr, term.Flag) {
			bits |= term.Bits
		}
	}
	return bits
}
