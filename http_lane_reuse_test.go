//go:build minirehs_regions

package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestSharedLaneIdentity(t *testing.T) {
	var w HTTPRegionWorkspace
	b := &w.frame.batch
	b.slots = make([]httpParamRef, 11)
	b.rawSlices = make([][]byte, len(b.slots))
	w.views.fields = make([]httpFieldMeta, len(b.slots))
	for i := range b.slots {
		b.slots[i].loc = LocQuery
		b.rawSlices[i] = []byte("spring gift delivery")
	}
	for i := 1; i < 9; i++ {
		if w.shareLane(0, i) != (i < 8) {
			t.Fatalf("wrong run boundary at %d", i)
		}
	}
	w.batchStart = 9
	if w.shareLane(8, 9) {
		t.Fatal("crossed a batch")
	}
	w.batchStart = 0
	if w.views.fields[0].copies != 7 {
		t.Fatal("wrong run length")
	}
	for _, edit := range []func(){
		func() { w.views.fields[9].container = httpForm },
		func() { b.slots[9].loc = LocCookie },
		func() { w.views.fields[9].quotedRecord = true },
		func() { w.views.fields[9].component = httpPair },
		func() { w.views.fields[9].argument = ragel.SyntaxJSON },
		func() { w.views.fields[9].dotQuote = true },
		func() { w.views.fields[9].identifier = true },
	} {
		w.views.fields[9] = httpFieldMeta{}
		b.slots[9].loc = LocQuery
		b.rawSlices[9] = []byte("spring gift delivery")
		edit()
		if w.shareLane(8, 9) {
			t.Fatal("grouped incompatible fields")
		}
	}
}

func laneParityCheck(t *testing.T) func([]byte, int, string) {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var shared, independent HTTPRegionWorkspace
	t.Cleanup(func() { shared.Close(); independent.Close() })

	// A probe observes candidates before selection and disables reuse.
	if err = independent.SetSelectionProbe(&HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(HTTPSelectionSample) {}}); err != nil {
		t.Fatal(err)
	}
	return func(raw []byte, n int, s string) {
		t.Helper()
		got, tr, sp, err := d.DetectSpanTraceInto(raw, cfg, nil, &shared, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		want, tr2, sp2, err := d.DetectSpanTraceInto(raw, cfg, nil, &independent, nil, nil)
		if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(tr, tr2) || !reflect.DeepEqual(sp, sp2) {
			t.Fatalf("fields=%d value=%.80q trace or evidence diverged: %v", n, s, err)
		}
		a, err := EmbedHTTPMultiInto(raw, cfg, &shared)
		if err != nil {
			t.Fatal(err)
		}
		z, err := EmbedHTTPMultiInto(raw, cfg, &independent)
		if err != nil || !reflect.DeepEqual(a, z) {
			t.Fatalf("fields=%d value=%.80q embedding changed: %v", n, s, err)
		}
		for j, m := range shared.views.fields {
			if m.copies != 0 || m.extraCopies != 0 {
				t.Fatalf("field %d still pending", j)
			}
		}
	}
}

func TestSharedLaneRetainsEveryOccurrence(t *testing.T) {
	check := laneParityCheck(t)
	for _, n := range []int{2, 7, 8, 9, 15, 16, 17, 32, 35, 47, 128, 255, 256, 257, 265, 513} {
		for _, s := range []string{
			"v1.0", "%2B", "/", "red%20blue%20green", "abc%2520def%2526a",
			"daily%00calendar", "day%80%81week%82%83", "Z3JlZW4gYmFza2V0IGxpc3Q=",
			strings.Repeat("z", 63) + ".", strings.Repeat("blue%20item", 16),
		} {
			var b strings.Builder
			b.WriteString("GET /shop?")
			for j := 0; j < n; j++ {
				if j > 0 {
					b.WriteByte('&')
				}
				if n <= 35 && j%9 == 7 || n == 47 && j == 29 || n == 265 && j == 258 {
					b.WriteString("page=34&")
				}
				fmt.Fprintf(&b, "k%d=%s", j%5, s)
			}
			b.WriteString(" HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
			check([]byte(b.String()), n, s)
		}
	}
}

func TestHTTPRecurringValues(t *testing.T) {
	check := laneParityCheck(t)
	// The first, middle and last byte and length of these spellings
	// coincide. Exercise the actual selected fields across the former
	// preview boundary with both adjacent and recurring values.
	for _, n := range []int{8, 15, 16, 24, 25, 48, 96} {
		for _, collision := range []string{"blue", "brue"} {
			var b strings.Builder
			b.WriteString("GET /labels?")
			for i := 0; i < n; i++ {
				if i != 0 {
					b.WriteByte('&')
				}
				label := fmt.Sprintf("item%02d", i)
				switch i {
				case 0, 1, 23, 25, 31, 40, 47, 89:
					label = "blue"
				case 4, 24, 27, 33, 45, 88:
					label = collision
				}
				fmt.Fprintf(&b, "field%d=group%%20%s%%20display", i, label)
			}
			b.WriteString(" HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
			check([]byte(b.String()), n, collision)
		}
	}
}

func TestHTTPFieldGrammarWithRepeatedValues(t *testing.T) {
	check := laneParityCheck(t)
	const filter = "%5B%7B%22filter%22%3A%22color%22%7D%5D"
	for _, pos := range []int{0, 7, 8, 15, 30, 39} {
		for _, period := range []int{1, 3} {
			var cookies []string
			for i := 0; i < 40; i++ {
				value := []string{"red%20car", "blue+item", "wide%252Bfit"}[i%period]
				if i == pos || i == pos+1 {
					value = filter
				}
				cookies = append(cookies, fmt.Sprintf("k%d=%s", i, value))
			}
			req := "GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: " + strings.Join(cookies, "; ") + "\r\n\r\n"
			check([]byte(req), len(cookies), filter)
		}
	}
}

func TestHTTPInterleavedEqualValues(t *testing.T) {
	check := laneParityCheck(t)
	// The same raw field may occupy a query, a cookie and a form slot.
	// Change the name and its peers while moving it through every lane.
	for _, n := range []int{7, 8, 9, 24, 39, 73} {
		for _, values := range [][3]string{
			{"blue.tag", "blue.tog", "blue%2Etag"},
			{"a=b+c%2Bd", "a=b%20c%2Bd", "a=b%2Bc%2Bd"},
			{"weekly%00report", "%2541", "weekly%80report"},
			{"Z3JlZW4gYmFza2V0IGxpc3Q=", "note%20one", "note%20two"},
			{strings.Repeat("blue%20", 20), "id.00017", "id.00018"},
		} {
			var fields []string
			for i := 0; i < n; i++ {
				v := values[i%len(values)]
				switch i % 13 {
				case 3:
					v = "17"
				case 5:
					v = values[(i-1)%len(values)]
				}
				fields = append(fields, fmt.Sprintf("k%d=%s", i%7, v))
			}
			form := strings.Join(fields, "&")
			raw := fmt.Sprintf("POST /save?%s HTTP/1.1\r\nHost: example.invalid\r\nCookie: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
				form, strings.Join(fields, "; "), len(form), form)
			check([]byte(raw), 3*n, values[0])
		}
	}
}

// A scalar following a partial batch runs before its pending visitors.
// Keep such a batch independent, even if all its values are equal.
func TestHTTPRunAtCommitBoundary(t *testing.T) {
	var w HTTPRegionWorkspace
	const n = 300
	w.views.fields = make([]httpFieldMeta, n)
	b := &w.frame.batch
	b.slots = make([]httpParamRef, n)
	b.rawSlices = make([][]byte, n)
	raw := []byte("display%20settings")
	for i := range b.slots {
		b.slots[i].loc = LocQuery
		b.rawSlices[i] = raw
	}
	for head := 0; head < 7; head++ {
		for _, test := range []struct {
			stop  int
			end   int
			final bool
		}{
			{8, 8, false}, {9, 8, false}, {15, 8, false}, {16, 16, false}, {19, 16, false},
			{31, 24, false}, {32, 32, false}, {63, 56, false}, {113, 112, false},
			{9, 9, true}, {15, 15, true}, {17, 17, true}, {255, 255, true}, {256, 256, true},
			{265, 256, false}, {289, 256, true},
		} {
			b.rawSlices = b.rawSlices[:n]
			if test.final {
				b.rawSlices = b.rawSlices[:test.stop]
			} else {
				b.rawSlices[test.stop] = []byte("1")
			}
			m := &w.views.fields[head]
			m.copies = uint8(7 - head)
			w.extendRun(head, 7, raw)
			if int(m.copies) != 7-head || int(m.extraCopies) != test.end-8 {
				t.Fatalf("head=%d stop=%d: first=%d extra=%d", head, test.stop, m.copies, m.extraCopies)
			}
			if end := head + int(m.copies) + int(m.extraCopies) + 1; end != test.end {
				t.Fatalf("head=%d stop=%d final=%v: end=%d want %d", head, test.stop, test.final, end, test.end)
			}
			if !test.final {
				b.rawSlices[test.stop] = raw
			}
		}
	}
	b.rawSlices = b.rawSlices[:n]
	w.views.fields[19].quotedRecord = true
	w.views.fields[0].copies = 7
	w.extendRun(0, 7, raw)
	if w.views.fields[0].copies != 7 || w.views.fields[0].extraCopies != 8 {
		t.Fatal("run included an incompatible field")
	}
}

func TestCookieLaneIdentity(t *testing.T) {
	const value = "green%20filter+wide"
	var w HTTPRegionWorkspace
	b := &w.frame.batch
	b.slots = []httpParamRef{{loc: LocCookie, name: "one", value: value}, {loc: LocCookie, name: "two", value: value}}
	b.rawSlices = [][]byte{[]byte(value), []byte(value)}
	w.views.fields = make([]httpFieldMeta, 2)
	if !w.shareLane(0, 1) {
		t.Fatal("equal cookie values were not grouped")
	}
	for _, m := range []httpFieldMeta{
		{component: httpPair}, {identifier: true}, {broken: true}, {truncated: true}, {conflict: true},
		{overflow: true}, {argument: ragel.SyntaxJSON}, {dotQuote: true}, {quotedRecord: true},
	} {
		for i := 0; i <= 1; i++ {
			clear(w.views.fields)
			w.views.fields[i] = m
			if w.shareLane(0, 1) {
				t.Fatalf("shared incompatible cookie %d with %+v", i, m)
			}
		}
	}
	clear(w.views.fields)
	b.slots[1].value = "partial"
	if w.shareLane(0, 1) {
		t.Fatal("partial value was shared")
	}
}

func TestCookieLaneDetectionParity(t *testing.T) {
	check := laneParityCheck(t)
	for _, n := range []int{2, 7, 8, 9, 16, 65, 257} {
		for _, val := range []string{
			"%20", "x.y", "%252b", "/", "a+b", "界",
			"blue+green%20pink", "a=b+c&group=hello+world", "test%2520label%25",
			"part%00key%80end", "Z3JlZW4gYmFza2V0IGxpc3Q=",
			strings.Repeat("window%20", 16), strings.Repeat("x", 127) + ".",
		} {
			var b strings.Builder
			b.WriteString("GET /test?prefix=green%20filter HTTP/1.1\r\nHost: example.invalid\r\nCookie: ")
			for j := 0; j < n; j++ {
				if j != 0 {
					b.WriteString("; ")
				}
				if j == 17 {
					b.WriteString("page=7; ")
				}
				v := val
				if n == 65 && j%7 >= 3 {
					v = "alt%20value+two"
				}
				fmt.Fprintf(&b, "k%d=%s", j%3, v)
			}
			// The same prefix and length do not prove equality. Retain
			// the distinct final field, even across a full batch.
			b.WriteString("; last=" + val[:len(val)-1] + "!\r\n\r\n")
			check([]byte(b.String()), n, val)
		}
	}
	for _, length := range []int{httpRegionDecodeLimit - 1, httpRegionDecodeLimit, httpRegionDecodeLimit + 1} {
		val := strings.Repeat("display%20", length/10+1)[:length]
		check([]byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: a="+val+"; b="+val+"\r\n\r\n"), 2, val)
	}
}

func TestCookieLaneCompaction(t *testing.T) {
	if featureplan.Eager {
		t.Skip("eager mode deliberately disables sharing")
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	raw := []byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: " +
		"a=blue%20item; b=blue%20item; c=blue%20item; d=wide%20item; " +
		"e=wide%20item; f=wide%20item; g=tall%20item; h=last%20item; " +
		"page=4; i=last%20item\r\n\r\n")
	if _, err := d.DetectInto(raw, cfg, nil, &w); err != nil {
		t.Fatal(err)
	}
	visit := w.visit
	var cookieScans int
	var planned bool
	w.visit = func(i int, b []byte, sc *ragel.Scratch) {
		if i < 0 || len(b) == 0 {
			t.Fatal("empty placeholder reached the scanner")
		}
		if w.frame.batch.slots[i].loc == LocCookie {
			cookieScans++
		}
		planned = planned || w.views.fields[i].privateSyntax
		visit(i, b, sc)
	}
	// Both a long value and a short value that needs scanning use the
	// same logical batch boundary. Scalar fields still run immediately.
	short := []byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: " +
		"a=x.y; b=x.y; c=x.y; d=x.z; e=x.z; f=x.z; g=x.a; h=%2B; page=4; i=%2B\r\n\r\n")
	for _, req := range [][]byte{raw, short} {
		cookieScans = 0
		got, err := d.DetectInto(req, cfg, nil, &w)
		if err != nil {
			t.Fatal(err)
		}
		// The eighth value commits the partial physical batch. The scalar
		// consumes no lane and the ninth value starts the next logical batch.
		stats := got.Regions.Stats
		if cookieScans != 5 || stats.BatchedFields != 9 || stats.PayloadBatches != 2 {
			t.Fatalf("cookie scans=%d, logical fields=%d batches=%d", cookieScans, stats.BatchedFields, stats.PayloadBatches)
		}
	}
	if !reuseNeutralValues && !reuseHTTPValues {
		// The query needs a grammar. The neighboring cookie values do not.
		var req strings.Builder
		req.WriteString("GET /?asset=../images/bg.png HTTP/1.1\r\nHost: example.invalid\r\nCookie: k0=blue%20item")
		for i := 1; i < 32; i++ {
			fmt.Fprintf(&req, "; k%d=blue%%20item", i)
		}
		req.WriteString("\r\n\r\n")
		cookieScans, planned = 0, false
		got, err := d.DetectInto([]byte(req.String()), cfg, nil, &w)
		if err != nil || !planned || cookieScans != 1 || got.Regions.Stats.BatchedFields != 33 {
			t.Fatalf("grammar=%t cookie scans=%d fields=%d err=%v", planned, cookieScans, got.Regions.Stats.BatchedFields, err)
		}
	}
}

// Keep the unique cases next to the favorable runs. All cases measure
// the full decision with the same number of fields and a warm workspace.
func BenchmarkHTTPCookieLanes(b *testing.B) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	const plain = "job-3429877239.feature-AB_431.site."
	const encoded = "%7B%22color%22%3A%22royal%20blue%22%2C%22sort%22%3A%22created%22%7D-"
	for _, tc := range []struct {
		name, prefix string
		run          int
	}{
		{"Unique", plain, 1}, {"Run4", plain, 4},
		{"EncodedUnique", encoded, 1}, {"EncodedRun3", encoded, 3},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var w HTTPRegionWorkspace
			defer w.Close()
			var reqs [256][]byte
			for i := range reqs {
				var buf strings.Builder
				buf.WriteString("GET /service HTTP/1.1\r\nHost: example.test\r\nCookie: ")
				for j := 0; j < 72; j++ {
					if j > 0 {
						buf.WriteString("; ")
					}
					fmt.Fprintf(&buf, "v%d=%s%04d-%03d", j, tc.prefix, i, j/tc.run)
				}
				buf.WriteString("\r\n\r\n")
				reqs[i] = []byte(buf.String())
				r, err := d.DetectInto(reqs[i], cfg, nil, &w)
				wantBatched := 72
				if tc.prefix == plain {
					wantBatched = 0
				}
				if err != nil || r.Incomplete || r.Regions.Stats.InputFields < 72 || r.Regions.Stats.BatchedFields < wantBatched {
					b.Fatalf("warmup: err=%v incomplete=%v input=%d fields=%d", err, r.Incomplete, r.Regions.Stats.InputFields, r.Regions.Stats.BatchedFields)
				}
			}
			b.SetBytes(int64(len(reqs[0])))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, err := d.DetectInto(reqs[i%len(reqs)], cfg, nil, &w)
				if err != nil || r.Incomplete {
					b.Fatalf("err=%v incomplete=%v", err, r.Incomplete)
				}
				regionBenchmarkHit = r.Alert
			}
		})
	}
}

func TestCookieTelemetryFieldLifetime(t *testing.T) {
	for _, program := range []*ragel.Program{getRulesEngine().prog, getRulesEngine().prog.PureGoView()} {
		sc, err := program.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		w := new(HTTPRegionWorkspace)
		w.embed.sc = sc
		b := &w.frame.batch
		b.slots = []httpParamRef{{loc: LocCookie, name: "theme"}, {loc: LocCookie, name: "color"}}
		b.rawSlices = make([][]byte, 2)
		w.views.fields = make([]httpFieldMeta, 2)
		raw := []byte("blue%2Esky")
		b.rawSlices[0] = raw
		b.rawSlices[1] = raw
		scan := func() {
			t.Helper()
			w.resetPostC99Cache(0)
			w.views.fields[0] = httpFieldMeta{component: httpValueOnly}
			if _, err := program.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
				t.Fatal(err)
			}
		}
		scan()
		if !maskHas(&sc.Stats.RawByteMask, '%') || !maskHas(&sc.Stats.NormByteMask, '.') || !sc.Stats.HasDecoded || string(sc.NormBytes()) != "blue.sky" {
			t.Fatal("expected a complete derived view")
		}
		for _, decoded := range []bool{false, true, true, false} {
			if got := w.cookieTelemetry(0, sc, raw, decoded); got != decoded {
				t.Fatalf("decoded %t returned %t", decoded, got)
			}
		}
		if w.postCache.telemetry[ragel.TrackRaw] != cookieTelemetryOther || w.postCache.telemetry[ragel.TrackDecoded] != cookieTelemetryMatch {
			t.Fatal("the two lanes must keep separate outcomes")
		}
		// An independent spelling can have exactly the same width and mask.
		// Only the original slot owns the cached proof.
		copy(raw, "blue.~text")
		scan()
		other := []byte("blue~text.")
		if len(other) != len(raw) || computeBytePresenceMask(other) != sc.Stats.RawByteMask {
			t.Fatal("fixture layout")
		}
		if !w.cookieTelemetry(0, sc, raw, false) || w.cookieTelemetry(0, sc, other, false) || !w.cookieTelemetry(0, sc, raw, false) {
			t.Fatal("foreign same-size view read or replaced a field result")
		}
		// Reusing the slot and the input storage still starts a new field.
		copy(raw, "blue_sky_a")
		scan()
		if w.postCache.telemetry != [2]uint8{} || !w.cookieTelemetry(0, sc, raw, false) {
			t.Fatal("stale field state")
		}
		if w.postCache.telemetry[ragel.TrackRaw] != cookieTelemetryMatch || w.postCache.telemetry[ragel.TrackDecoded] != 0 {
			t.Fatal("raw proof supplied a decoded fact")
		}

		w.resetPostC99Cache(0)
		w.cookieTelemetry(1, sc, raw, false)
		w.cookieTelemetry(0, sc, append([]byte(nil), raw...), false)
		w.cookieTelemetry(0, sc, raw[:len(raw)-1], false)
		w.views.fields[0].truncated = true
		w.cookieTelemetry(0, sc, raw, false)
		w.views.fields[0].truncated = false
		w.embed.sc = nil
		w.cookieTelemetry(0, sc, raw, false)
		if w.postCache.telemetry != [2]uint8{} {
			t.Fatal("cached a different field, partial span, copy or foreign scratch")
		}
	}
}

func TestSharedPostScanPolicyIsolation(t *testing.T) {
	cache := postC99EvalCache{index: 2, destinationChecked: true, destinationRequested: true, obfChecked: true, obfClean: true, morphChecked: true, rawShape: true, telemetry: [2]uint8{1, 2}}
	cache.cookieFacts[0] = cookieViewFacts{assignments: assignmentSimple, fileKnown: true, pathKnown: true, pathEvidence: true}
	cache.nextShared(3)
	if !cache.morphChecked || !cache.rawShape || !cache.cookieFacts[0].fileKnown || cache.cookieFacts[0].assignments != assignmentSimple || cache.cookieFacts[0].pathKnown || cache.obfChecked || cache.destinationChecked || cache.destinationRequested || cache.telemetry != [2]uint8{} {
		t.Fatal("cross-field policy leak or dropped content facts")
	}
	cache.nextShared(5)
	if cache != (postC99EvalCache{index: 5}) {
		t.Fatal("facts persisted outside the shared run")
	}
}

func TestSharedPostScanMixedNames(t *testing.T) {
	check := laneParityCheck(t)
	names := []string{"blue", "green", "lang", "edition", "page", "key", "location", "resource", "target"}
	for _, s := range []string{"summer", "item=small", "hello%20world", "day%3Dmonday", "%7B%22page%22%3A1%7D", "/assets/images/sky.png", "[1,2,3]", "Q2hhcHRlcjE="} {
		for _, n := range []int{3, 19, 41} {
			q, c := make([]string, n), make([]string, n)
			for i := range q {
				q[i] = names[i%len(names)] + fmt.Sprint(i) + "=" + s
				c[i] = q[i]
			}
			q[n-1] = "target=" + s
			check([]byte("GET /?"+strings.Join(q, "&")+" HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), n, s)
			check([]byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: "+strings.Join(c, "; ")+"\r\n\r\n"), n, s)
		}
	}
}

func TestSharedDestinationKeepsPeerRanks(t *testing.T) {
	if featureplan.Eager || reuseNeutralValues || reuseHTTPValues {
		t.Skip("requires sparse lane admission")
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var shared, probe HTTPRegionWorkspace
	defer shared.Close()
	defer probe.Close()
	if err = probe.SetSelectionProbe(&HTTPSelectionProbe{
		Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(HTTPSelectionSample) {},
	}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 4, 9, 35} {
		for _, role := range []string{"target", "out", "label"} {
			fields := make([]string, n)
			for j := range fields {
				fields[j] = fmt.Sprintf("note%d=daily%%20report", j)
			}
			fields[n-1] = role + "=daily%20report"
			form := strings.Join(fields, "&")
			for _, msg := range []string{
				"GET /?" + form + " HTTP/1.1\r\nHost: example.invalid\r\n\r\n",
				fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(form), form),
			} {
				v := []byte(msg)
				a, q, err := d.ShadowInto(v, cfg, nil, &shared, HTTPShadowOptions{Input: HTTPInputComplete})
				if err != nil {
					t.Fatal(err)
				}
				b, q2, err := d.ShadowInto(v, cfg, nil, &probe, HTTPShadowOptions{Input: HTTPInputComplete})
				if err != nil || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(q, q2) {
					t.Fatalf("independent selection changed a result for %d fields ending in %s: %v", n, role, err)
				}
				want := 2
				if role == "label" {
					want = 0
				}
				if len(a.Regions.Fields) != want {
					t.Fatalf("%d fields ending in %s retained %d, want %d", n, role, len(a.Regions.Fields), want)
				}
			}
		}
	}
}
