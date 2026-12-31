//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Bind the exact storage consumed by the group reducer. Exercise both
// representations with the same independent map as the reference.
func subscribeTestGroups(w *HTTPRegionWorkspace, refs []httpParamRef, rows *[]httpGroupRow) {
	if len(refs) <= httpShortGroupLimit {
		w.short.refs = refs
		w.views.short = &w.short
	} else {
		if w.views.groups == nil {
			w.views.groups = make(map[httpGroup]httpGroupStats)
		}
		w.views.index.begin(refs, rows)
	}
}

func TestRegionGroupCollisions(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	// Identical bucket, different locations, parents and scopes. Alternate
	// shapes and observe slots out of order as scalar and batched scans do.
	for _, n := range []int{64, 1, 63, 65, 1024, 1025, 8192, 65, 32, 0, 64} {
		refs := make([]httpParamRef, n)
		w.frame.batch.slots = refs
		want := httpParamViews{fields: make([]httpFieldMeta, n), groups: make(map[httpGroup]httpGroupStats)}
		w.views.fields = make([]httpFieldMeta, n)
		var storage []httpGroupRow
		subscribeTestGroups(w, refs, &storage)
		if (w.views.short != nil) != (n <= httpShortGroupLimit) {
			t.Fatal("unexpected storage for field count", n)
		}
		var observed, reference httpFieldTotals
		for i := n - 1; i >= 0; i-- {
			j := i % 32
			loc := []ParamLocation{LocQuery, LocCookie}[j%2]
			key := fmt.Sprintf("a%02dz", j/8)
			m := httpFieldMeta{parent: uint64(j/2%2) << 32, scope: j / 4 % 2 * 64, identifier: i%13 == 0, truncated: i%5 == 0}
			refs[i] = httpParamRef{loc: loc, name: key}
			w.views.fields[i], want.fields[i] = m, m
			if m.identifier {
				observed.identifiers++
				reference.identifiers++
				continue
			}
			var v PVec2x
			v[DimNumericPurity+i/32%2] = 1
			observed.observe(&w.views, i, loc, key, &v, .25)
			reference.observe(&want, i, loc, key, &v, .25)
		}
		if observed != reference || observed.groups != len(want.groups) {
			t.Fatalf("n=%d, expected %+v, got %+v", n, reference, observed)
		}
		for i, f := range refs {
			p := ParamSlot{Location: f.loc, Name: f.name}
			var a, b HTTPParamVector
			var hb [40]float32
			var route httpTokenSketch
			count := httpFieldCount(n - observed.identifiers)
			observed.finish(&w.views, i, &p, &hb, &w.frame.batch, &route, count, &a)
			reference.finish(&want, i, &p, &hb, &w.frame.batch, &route, count, &b)
			if a != b {
				t.Fatalf("n=%d i=%d, grouping changed field vector", n, i)
			}
		}
		w.releaseInput()
		if w.views.short != nil || w.short.refs != nil || len(w.views.groups) != 0 ||
			w.views.index.refs != nil || w.views.index.rows != nil {
			t.Fatal("input retained after release")
		}
	}
}

func TestRegionGroupIndexSpill(t *testing.T) {
	const keys = 2 * httpGroupChainLimit
	const n = 3 * keys
	var w HTTPRegionWorkspace
	defer w.Close()
	refs := make([]httpParamRef, n)
	w.views.fields = make([]httpFieldMeta, n)
	for pass := 0; pass < 3; pass++ {
		w.frame.batch.slots = refs
		var storage []httpGroupRow
		subscribeTestGroups(&w, refs, &storage)
		ref := httpParamViews{fields: make([]httpFieldMeta, n), groups: make(map[httpGroup]httpGroupStats)}
		var got, want httpFieldTotals
		for k := 0; k < n; k++ {
			// Use the same name and equal scope and parent to force
			// one bucket. The three visits to each group are a name
			// followed by two values of different types.
			i := (k*5 + pass) % n
			id := k%keys + 1
			m := httpFieldMeta{scope: id, parent: uint64(id), identifier: k < keys}
			f := httpParamRef{name: "shared", loc: []ParamLocation{LocQuery, LocCookie}[id%2]}
			refs[i], w.views.fields[i], ref.fields[i] = f, m, m
			if m.identifier {
				got.identifiers++
				want.identifiers++
				continue
			}
			var v PVec2x
			v[DimNumericPurity+k/keys-1] = 1
			got.observe(&w.views, i, f.loc, f.name, &v, .25)
			want.observe(&ref, i, f.loc, f.name, &v, .25)
		}
		if got != want || got.groups != keys || !got.typeConflict || len(w.views.groups) != keys-httpGroupChainLimit {
			t.Fatalf("pass %d totals %+v, reference %+v, spilled %d", pass, got, want, len(w.views.groups))
		}
		for i, f := range refs {
			var a, b HTTPParamVector
			var hb [40]float32
			var route httpTokenSketch
			slot := ParamSlot{Location: f.loc, Name: f.name}
			got.finish(&w.views, i, &slot, &hb, &w.frame.batch, &route, .5, &a)
			want.finish(&ref, i, &slot, &hb, &w.frame.batch, &route, .5, &b)
			if a != b || a[DimHTTPParamRepeatedTypeConflict] != 1 {
				t.Fatalf("pass %d field %d changed peer features", pass, i)
			}
		}
		w.releaseInput()
		if len(w.views.groups) != 0 || w.views.index.refs != nil || w.views.index.rows != nil {
			t.Fatal("group references retained")
		}
		for _, row := range storage[:n] {
			if row != (httpGroupRow{}) {
				t.Fatal("stale group index")
			}
		}
	}
}

func selectRegions(t testing.TB, input []byte, cfg HTTPRegionConfig, workspace *HTTPRegionWorkspace) HTTPRegionReport {
	t.Helper()
	r, err := SelectHTTPRegionsInto(input, cfg, workspace)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHTTPRegionsWideAndBudgeted(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	// Cross the old cookie count limit and switch from fast scalars to a
	// partial, batched tail. Equal ranks must be tied by wire order.
	raw := []byte("GET /shop HTTP/1.1\r\nCookie: " + strings.Repeat("x=1; ", 1024) + strings.Repeat("y=a%20b; ", 16) + "z=%22\r\n\r\n")
	cfg := HTTPRegionConfig{Selection: ragel.RegionSelection{MaxK: 4}}
	got := selectRegions(t, raw, cfg, &w)
	if len(got.Fields) != 4 || got.Deselected != 1037 || got.Stats.InputFields != 1041 || got.Stats.BatchedFields != 17 || got.Stats.PayloadBatches != 3 || got.Stats.OmittedFields != 0 || got.Stats.FilteredCookies != 0 || got.Stats.Incomplete || len(w.prefixes) > 4 {
		t.Fatalf("unlimited stats %+v, discarded %d", got.Stats, got.Deselected)
	}
	cfg.Limits.MaxRegions = 256
	got = selectRegions(t, raw, cfg, &w)
	if !got.Stats.Incomplete || got.Stats.InputFields != 256 || got.Stats.OmittedFields != 785 || got.Deselected != 252 || got.Stats.PayloadBytes != 256 {
		t.Fatalf("N not enforced: %+v", got.Stats)
	}
	for j, f := range got.Fields {
		if f.Index != j || f.Vector[DimHTTPParamIncomplete] != 1 {
			t.Fatal("lost tie/coverage indicator")
		}
	}
	cfg.Limits = ragel.RegionLimits{MaxBytes: 4, MaxRegions: 2}
	got = selectRegions(t, []byte("GET /?a=long+value&b=22&c=333&d=44&e= HTTP/1.1\r\n\r\n"), cfg, &w)
	if !got.Stats.Incomplete || got.Stats.InputFields != 2 || got.Stats.OmittedFields != 3 || got.Stats.PayloadBytes != 4 || got.Deselected != 0 || got.Fields[0].Name != "b" || got.Fields[1].Name != "d" {
		t.Fatalf("whole field omission: %+v", got.Stats)
	}
	got = selectRegions(t, nil, HTTPRegionConfig{}, &w)
	if got.Stats != (HTTPScanStats{}) || len(got.Fields) != 0 || got.Deselected != 0 || got.LocationMax != ([5]float32{}) {
		t.Fatalf("state leaked to empty input: stats=%+v fields=%d deselected=%d max=%v", got.Stats, len(got.Fields), got.Deselected, got.LocationMax)
	}
	if len(w.frame.batch.slots) > 0 || len(w.views.groups) > 0 || w.emitReq != nil || retainsSpelling(&w.frame.batch) || w.views.index.refs != nil {
		t.Fatal("borrowed state retained")
	}
}

func regionCookieRequest(n int) []byte {
	var b bytes.Buffer
	b.WriteString("GET /shop HTTP/1.1\r\nHost: app.test\r\nCookie: ")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "v%03d=%%7B%%22id%%22%%3A%%22%08d%%22%%2C%%22tab%%22%%3A2%%7D", i, i)
	}
	b.WriteString("\r\n\r\n")
	return b.Bytes()
}

func TestHTTPScalarCandidateBitExact(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := ragel.StreamOptions{
		CollectChainPositions: true,
		EnableSyntaxWindow:    true,
		EnableInlineDecode:    true,
		MaxDecodeBytes:        defaultHTTPScreenDecodeBytes,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		RoleLUT:               &syntaxRoleLUT,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		EnableMorpheme:        true,
		SkipLegacyMaterialize: true,
		SkipSubMachines:       (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog) | (uint64(1) << e.subs.regionGrams),
	}

	samples := []struct {
		raw  string
		kind scalarKind
	}{
		{"a", cleanIdent},
		{"v1", cleanIdent},
		{"true", cleanIdent},
		{"false", cleanIdent},
		{"order_item_2026_v2_extended_token", cleanIdent},
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", cleanIdent},
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", cleanIdent},
		{"123456789012345678901234567890", cleanNumber},
		{strings.Repeat("9876543210", 30), cleanNumber},
		{"-", cleanDotTilde},
		{"3370__1719", cleanDotTilde},
		{"2024-10-11", cleanDotTilde},
		{"v2.0.81", cleanDotTilde},
		{"0.0.475", cleanDotTilde},
		{"461843.4575487955", cleanDotTilde},
		{"GA1.2.123456789.1700000000", cleanDotTilde},
		{"GS1.1.1728877383.1.1.1728877702.0.0.0", cleanDotTilde},
		{"e99583de-1234-4567-89ab-cdef01234567.1663172133.2.1728584708", cleanDotTilde},
		{"ak~12345~token_987654321", cleanDotTilde},
		{"2024-10-11T18:46:28.788Z", cleanTimestamp},
		{"2024-10-11T18:46:28Z", cleanTimestamp},
		{"2024-10-11T18:46:28-05:00", cleanTimestamp},
	}
	for _, n := range []int{1, 2, 3, 4, 15, 16, 23, 24, 31, 32, 33, 47, 48, 63, 64, 65, 128, 254, 255, 256, 257, 384, 511, 512} {
		var b1, b2 strings.Builder
		const pat1 = "AbCdEf98_76-XyZ1"
		const pat2 = "GA1.2.987654321~v2_"
		for i := 0; i < n; i++ {
			b1.WriteByte(pat1[i%len(pat1)])
			c := pat2[i%len(pat2)]
			if (i == 0 || i == n-1) && (c == '.' || c == '~') {
				c = '9'
			}
			b2.WriteByte(c)
		}
		samples = append(samples,
			struct {
				raw  string
				kind scalarKind
			}{b1.String(), cleanIdent},
		)
		if n >= 3 {
			s2 := b2.String()
			if !strings.ContainsAny(s2, ".~") {
				s2 = s2[:1] + "." + s2[2:]
			}
			samples = append(samples,
				struct {
					raw  string
					kind scalarKind
				}{s2, cleanDotTilde},
			)
		}
	}

	for _, tc := range samples {
		raw := []byte(tc.raw)
		a := scanTestColumn(t, e.prog, raw, opts, sc)
		var facts coordinateFacts
		sum, _ := projectTestColumn(t, &facts, a, SegmentSpan{End: len(raw), Kind: SegKindPlain}, SensitivityBalanced)
		want, complete := facts.project()
		finalizeSingleSegmentGenre(&want, &sum, SensitivityBalanced)
		acts := a.Results()
		if !complete || !acts.Available(ragel.TrackRaw) {
			t.Fatalf("morphology projection rejected %q (kind=%d)", tc.raw, tc.kind)
		}
		var gotEager, gotDeferred PVec2x
		projectHTTPScalarCandidate(raw, tc.kind, &gotEager, nil)

		var pending pendingSpectrum
		lane := ragel.NewSketchBuffer12(maxPendingRaw)
		if len(raw) <= maxPendingScalar {
			lane.DeferRegionRawSketch12(len(raw))
		} else {
			lane.DeferRegionCompactSketch12(ragel.TrackRaw, len(raw))
		}
		pending.deferred = lane.View()
		projectHTTPScalarCandidate(raw, tc.kind, &gotDeferred, &pending)
		if pending.n != 0 {
			pending.finish(&gotDeferred, nil)
		}

		for d := 0; d < Dim2xHasHTTPCtx; d++ {
			if math.Float32bits(gotEager[d]) != math.Float32bits(want[d]) {
				t.Fatalf("len=%d kind=%d %q eager dim %d got %g (0x%08x) want %g (0x%08x)",
					len(raw), tc.kind, tc.raw, d, gotEager[d], math.Float32bits(gotEager[d]), want[d], math.Float32bits(want[d]))
			}
			if math.Float32bits(gotDeferred[d]) != math.Float32bits(want[d]) {
				t.Fatalf("len=%d kind=%d %q deferred dim %d got %g (0x%08x) want %g (0x%08x)",
					len(raw), tc.kind, tc.raw, d, gotDeferred[d], math.Float32bits(gotDeferred[d]), want[d], math.Float32bits(want[d]))
			}
		}
		gotWin := httpScalarSyntaxWindow(raw, gotEager[DimSymbolDensity] != 0)
		if gotWin != sc.Stats.SyntaxWindow {
			t.Fatalf("len=%d kind=%d %q SyntaxWindow got %+v want %+v", len(raw), tc.kind, tc.raw, gotWin, sc.Stats.SyntaxWindow)
		}
	}
}
