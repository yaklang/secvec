//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func screenWorker(t *testing.T) (*HTTPFilter, HTTPMultiConfig, *HTTPRegionWorkspace) {
	t.Helper()
	f, err := DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	t.Cleanup(func() { w.Close() })
	return f, cfg, w
}

func scanRegionContext(t *testing.T, p *ragel.Program, e *payloadRulesEngine, opts ragel.StreamOptions, field httpParamRef, meta *httpFieldMeta, base *PVec2x, slot *httpValueSlot, initDelta bool) ragel.ChainPositions {
	t.Helper()
	// The callback exercises the same statistics and ordered chain
	// summaries as the detector. Neither input nor a scan handle is
	// available to the policy after capture.
	var column ragel.ColumnSubscription
	lane, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer lane.Close()
	_, a, err := column.Scan(p, segmentLanguages(), []byte(field.value), 0, opts, lane)
	if err != nil || a.Status() != 0 {
		t.Fatalf("column status=%v err=%v", a.Status(), err)
	}
	var facts valueObservations
	facts.capture(a, true)
	if initDelta {
		facts.measures.delta(&slot.vector)
	}
	meta.admitKey(field.name)
	facts.apply(slot, field.loc, meta, base)
	acts := a.Results()
	pos, _ := acts.ChainPositions(ragel.TrackDecoded)
	return pos
}

func TestScreenDecodedMarkupPair(t *testing.T) {
	// Exercise the span and track guards with inert form controls.
	// Supply the pooled features separately so the test does not depend
	// on a particular classifier or execute any script.
	const start = `"></label>`
	one := url.PathEscape(start + `<input type="text">`)
	pair := one + strings.Repeat("x", 72) + one
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		for _, tc := range []struct {
			raw  string
			loc  ParamLocation
			meta httpFieldMeta
			want bool
		}{
			{pair, LocQuery, httpFieldMeta{}, true},
			{one, LocQuery, httpFieldMeta{}, false},
			{pair, LocBody, httpFieldMeta{container: httpJSON}, true},
			{pair, LocBody, httpFieldMeta{container: httpForm}, true},
			{pair, LocBody, httpFieldMeta{}, false},
			{pair, LocPath, httpFieldMeta{}, false},
			{pair, LocCookie, httpFieldMeta{}, false},
			{pair, LocQuery, httpFieldMeta{truncated: true}, false},
			{pair, LocQuery, httpFieldMeta{identifier: true}, false},
			{pair, LocQuery, httpFieldMeta{invalidEscapes: 1}, false},
			{start + `<input type="text">` + pair, LocQuery, httpFieldMeta{}, false},
		} {
			opts := contractColumnOptions()
			opts.CollectChainPositions = true
			var v httpValueSlot
			for _, d := range []int{DimPrimXSSTagDOM, DimPrimXSSEventProto, Dim2xSubXSSBreakout} {
				v.vector[d] = 1
			}
			field := httpParamRef{loc: tc.loc, value: tc.raw}
			pos := scanRegionContext(t, p, e, opts, field, &tc.meta, &PVec2x{}, &v, true)
			if v.markupPair != tc.want {
				t.Fatalf("%s %d bytes: pair=%v want %v, positions=%+v", tc.loc, len(tc.raw), v.markupPair, tc.want, pos)
			}
			if !tc.want {
				continue
			}
			v.markupPair = false
			scanRegionContext(t, p, e, opts, field, &tc.meta, &PVec2x{Dim2xSuppressSourceCode: 1}, &v, false)
			if v.markupPair {
				t.Fatal("code treated as a scalar")
			}
			opts.CollectChainPositions = false
			scanRegionContext(t, p, e, opts, field, &tc.meta, &PVec2x{}, &v, false)
			if v.markupPair {
				t.Fatal("missing positions treated as disjoint")
			}
		}
	}
}

func TestScreenResolutionRequiresIsolatedCues(t *testing.T) {
	// Use the normal lane capture path with controlled primitives to
	// isolate context policy from changes in the fitted tree thresholds.
	eng := getRulesEngine()
	capture := func(loc ParamLocation, name, raw string, dims ...int) httpValueSlot {
		t.Helper()
		var v httpValueSlot
		for _, d := range dims {
			v.vector[d] = 1
		}
		scanRegionContext(t, eng.prog, eng, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, httpParamRef{loc: loc, name: name, value: raw}, &httpFieldMeta{}, &PVec2x{}, &v, false)
		return v
	}
	const link = "p%3Dhttps%3A%2F%2Fdocs.example%2Fhelp%26lang%3Den"
	url := []int{Dim2xSubOpenRedirect, DimPrimSSRFNetScheme, DimValueDecodedURL, DimValueDecodedPairs}
	if got := capture(LocCookie, "preferences", link, url...); got.resolution != HTTPResolvedMetadataURL {
		t.Fatal("nested URL unresolved")
	}
	for _, key := range []string{"next", "Redirect_URI", "return_url", "callback"} {
		if got := capture(LocQuery, key, link, url...); got.resolution != 0 {
			t.Fatal("resolved navigation target", key)
		}
	}
	for _, d := range []int{DimValueMixed, DimPrimSQLDML, Dim2xSubSQLiUnionStack, DimPrimPathTraversal, Dim2xSubURLAuthorityRisk} {
		if got := capture(LocCookie, "preferences", link, append(url, d)...); got.resolution != 0 {
			t.Fatal("ignored second cue", d)
		}
	}
	for _, raw := range []string{"javascript:void(0)more", "javascript:void(0);other", "javascript:void(0)%00", "javascript:other"} {
		if got := capture(LocBody, "href", raw, DimPrimXSSEventProto); got.resolution != 0 {
			t.Fatal("mistook an arbitrary prefix for a constant")
		}
	}
	if got := capture(LocBody, "href", "javascript:void(0);", DimPrimXSSEventProto); got.resolution != HTTPResolvedInertLink {
		t.Fatal("constant link")
	}
	const item = `theme=blue&href=javascript%3Avoid%280%29`
	for _, x := range []struct {
		value string
		ok    bool
	}{
		{`"` + item + `%3B"`, true},
		{`"` + item + `"`, true},
		{`"` + item + `%22`, false},
		{`"` + item + `%3Bother"`, false},
		{`"` + item + `%253B"`, false},
		{`"` + item + `%00"`, false},
		{`"href=javascript%3Aother&` + item + `"`, false},
	} {
		got := capture(LocCookie, "prefs", x.value, DimPrimXSSEventProto, DimValueDecodedPairs)
		if (got.resolution == HTTPResolvedInertLink) != x.ok {
			t.Errorf("quoted link %q, got %v", x.value, got.resolution)
		}
	}
	array := []int{DimPrimDeserMagic, Dim2xSubDeserPHPPy}
	if got := capture(LocCookie, "view", "a%3A1%3A%7Bi%3A0%3Bi%3A5%3B%7D", array...); got.resolution != HTTPResolvedPreference {
		t.Fatal("numeric array")
	}
	if got := capture(LocCookie, "view", "a%3A1%3A%7Bi%3A0%3Bs%3A3%3A%22abc%22%3B%7D", array...); got.resolution != 0 {
		t.Fatal("non-numeric array")
	}
	if got := capture(LocQuery, "title", "A%20long%20title%20%7C%20Reading%20list", Dim2xSubCMDiUnix); got.resolution != HTTPResolvedTitle {
		t.Fatal("page title")
	}
	if got := capture(LocQuery, "title", "A%20long%20title%20%7C%20Reading%20list", Dim2xSubCMDiUnix, Dim2xSubSQLiTimeError); !got.passive || got.resolution != 0 {
		t.Fatal("two families should still require verification")
	}
	if got := capture(LocCookie, "analytics", "alpha.beta.123", Dim2xSubURLAuthorityRisk, DimValueURLSafe); !got.passive || got.resolution != 0 {
		t.Fatal("ambiguous identifier should require verification")
	}
}

func TestScreenGroupStorageAlternatingRequests(t *testing.T) {
	f, cfg, w := screenWorker(t)
	query := func(n int) []byte {
		return []byte("GET /items?" + strings.Repeat("id=123&", n) + "q=one HTTP/1.1\r\nHost: store.example\r\n\r\n")
	}
	small := query(1)
	medium := query(130)
	for _, n := range []int{1400, 4200, 1400} {
		a, err := f.ScreenInto(query(n), cfg, nil, w)
		if err != nil || a.Incomplete != (n > cfg.Limits.MaxRegions) || a.Incomplete && !a.Review && !a.Alert {
			t.Fatal(n, a.Incomplete, err)
		}
		if w.views.groups == nil || len(w.views.groups) != 0 || w.views.index.rows != nil || w.views.index.refs != nil || w.emitReq != nil {
			t.Fatal("large request storage retained input")
		}
		m, err := f.ScreenInto(medium, cfg, nil, w)
		if err != nil || m.Incomplete || w.views.groups == nil || len(w.views.groups) != 0 || w.views.index.rows != nil || w.views.index.refs != nil || w.emitReq != nil {
			t.Fatal("stale state in medium request", err)
		}
		b, err := f.FilterInto(small, cfg, nil, w)
		if err != nil || b.Incomplete || b.Review || b.Alert || w.short.refs != nil || w.views.short != nil || w.short.first != [httpShortGroupLimit]uint8{} || len(w.views.groups) != 0 || w.views.index.refs != nil || w.views.index.rows != nil || w.emitReq != nil {
			t.Fatal("stale state in legacy request", err)
		}
	}
}

func TestScreenLiteralPlusByLocation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	const value = "first+second%2Btail+end"
	for _, tc := range []struct {
		prefix, suffix string
		form, inferred bool
	}{
		{"GET /?tag=", " HTTP/1.1\r\n\r\n", true, false},
		{"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ntag=", "", true, false},
		{"GET / HTTP/1.1\r\nCookie: tag=", "\r\n\r\n", false, true},
		{"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"tag":"`, `"}`, false, false},
	} {
		// Capture all values, including those below the filter's risk gate.
		for _, screen := range []bool{true, false, true} {
			w.context.screen, w.context.decodeBytes = screen, cfg.MaxDecodeBytes
			w.values.active = true
			r, err := EmbedHTTPMultiInto([]byte(tc.prefix+value+tc.suffix), cfg, w)
			if err != nil || len(r.Regions.Fields) != 1 || len(w.values.slots) != 1 {
				t.Fatal(tc.prefix, err, len(r.Regions.Fields))
			}
			v := w.values.slots[0].vector
			// Raw '+' becomes a form space once. The escaped plus
			// remains data on every track, including the legacy view.
			if v[DimValueDecoded] != 1 || (v[DimValuePlus] > 0) == tc.form || (v[DimValueSpace] > 0) != tc.form ||
				(v[DimValueSpace]+v[DimValueSpaceDelta] > .01) != (tc.form || tc.inferred || !screen) {
				t.Errorf("input %q screen=%v plus=%g space=%g delta=%g", tc.prefix, screen, v[DimValuePlus], v[DimValueSpace], v[DimValueSpaceDelta])
			}
		}
	}
}
