//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/plans"
)

// The public ranker operates on vectors. These test-owned operands are
// acquired independently. No raw source is passed to the run reducer.
func rankTestKey(w *HTTPRegionWorkspace, inputs [][]byte, i int) rankInputKey {
	b := &w.frame.batch
	f := &b.slots[i]
	m := w.views.fields[i]
	m.rawWidth, m.valueWidth = len(inputs[i]), len(f.value)
	v := EmbedPayload2x(inputs[i])
	return inputForRank(f.loc, &m, &v, 0)
}

func rankTestAdjacent(w *HTTPRegionWorkspace, inputs [][]byte, start, i, first int) bool {
	if i/rankDeliveryGroup != start/rankDeliveryGroup {
		return false
	}
	run := rankRun{key: rankTestKey(w, inputs, start), first: start, count: i - start}
	ok := run.accepts(rankTestKey(w, inputs, i), first, i)
	if ok {
		w.views.fields[start].copies = uint8(run.count)
	}
	return ok
}

func rankTestExtent(w *HTTPRegionWorkspace, inputs [][]byte, head int) {
	b := &w.frame.batch
	key := rankTestKey(w, inputs, head)
	stop := rankDeliveryGroup
	// The inputs are identical aliases except the explicitly changed row.
	// Each distinct input gets its own independently acquired vector.
	v := EmbedPayload2x(inputs[head])
	for ; stop < len(inputs); stop++ {
		m := w.views.fields[stop]
		m.rawWidth = len(inputs[stop])
		if m.rawWidth != key.width || inputForRank(b.slots[stop].loc, &m, &v, 0) != key {
			break
		}
	}
	m := &w.views.fields[head]
	m.extraCopies = uint8(rankExtent(0, stop, stop == len(inputs)) - rankDeliveryGroup)
}

func TestSharedLaneIdentity(t *testing.T) {
	var w HTTPRegionWorkspace
	b := &w.frame.batch
	b.slots = make([]httpParamRef, 11)
	inputs := make([][]byte, len(b.slots))
	w.views.fields = make([]httpFieldMeta, len(b.slots))
	for i := range b.slots {
		b.slots[i].loc = LocQuery
		inputs[i] = []byte("spring gift delivery")
	}
	for i := 1; i < 9; i++ {
		if rankTestAdjacent(&w, inputs, 0, i, 0) != (i < 8) {
			t.Fatalf("wrong run boundary at %d", i)
		}
	}
	first := 9
	if rankTestAdjacent(&w, inputs, 8, 9, first) {
		t.Fatal("crossed a batch")
	}
	first = 0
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
		inputs[9] = []byte("spring gift delivery")
		edit()
		if rankTestAdjacent(&w, inputs, 8, 9, first) {
			t.Fatal("grouped incompatible fields")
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
	inputs := make([][]byte, n)
	raw := []byte("display%20settings")
	for i := range b.slots {
		b.slots[i].loc = LocQuery
		inputs[i] = raw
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
			inputs = inputs[:n]
			if test.final {
				inputs = inputs[:test.stop]
			} else {
				inputs[test.stop] = []byte("1")
			}
			m := &w.views.fields[head]
			m.copies = uint8(7 - head)
			rankTestExtent(&w, inputs, head)
			if int(m.copies) != 7-head || int(m.extraCopies) != test.end-8 {
				t.Fatalf("head=%d stop=%d: first=%d extra=%d", head, test.stop, m.copies, m.extraCopies)
			}
			if end := head + int(m.copies) + int(m.extraCopies) + 1; end != test.end {
				t.Fatalf("head=%d stop=%d final=%v: end=%d want %d", head, test.stop, test.final, end, test.end)
			}
			if !test.final {
				inputs[test.stop] = raw
			}
		}
	}
	inputs = inputs[:n]
	w.views.fields[19].quotedRecord = true
	w.views.fields[0].copies = 7
	rankTestExtent(&w, inputs, 0)
	if w.views.fields[0].copies != 7 || w.views.fields[0].extraCopies != 8 {
		t.Fatal("run included an incompatible field")
	}
}

func TestCookieLaneIdentity(t *testing.T) {
	const value = "green%20filter+wide"
	var w HTTPRegionWorkspace
	b := &w.frame.batch
	b.slots = []httpParamRef{{loc: LocCookie, name: "one", value: value}, {loc: LocCookie, name: "two", value: value}}
	inputs := [][]byte{[]byte(value), []byte(value)}
	w.views.fields = make([]httpFieldMeta, 2)
	if !rankTestAdjacent(&w, inputs, 0, 1, 0) {
		t.Fatal("equal cookie values were not grouped")
	}
	for _, m := range []httpFieldMeta{
		{component: httpPair}, {identifier: true}, {broken: true}, {truncated: true}, {conflict: true},
		{overflow: true}, {argument: ragel.SyntaxJSON}, {dotQuote: true}, {quotedRecord: true},
	} {
		for i := 0; i <= 1; i++ {
			clear(w.views.fields)
			w.views.fields[i] = m
			if rankTestAdjacent(&w, inputs, 0, 1, 0) {
				t.Fatalf("shared incompatible cookie %d with %+v", i, m)
			}
		}
	}
	clear(w.views.fields)
	b.slots[1].value = "partial"
	if rankTestAdjacent(&w, inputs, 0, 1, 0) {
		t.Fatal("partial value was shared")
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
	var cookieDeliveries int
	var planned bool
	w.onRankCommit = func(out rankCommit) {
		if out.Index < 0 || out.Width == 0 {
			t.Fatal("empty placeholder reached the scanner")
		}
		if out.Part == plans.FlowCookieValue && !out.Scalar && !out.Shared {
			cookieDeliveries++
		}
		planned = planned || out.Grammar
	}
	// Both a long value and a short value that needs scanning use the
	// same logical batch boundary. Scalar fields still run immediately.
	short := []byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: " +
		"a=x.y; b=x.y; c=x.y; d=x.z; e=x.z; f=x.z; g=x.a; h=%2B; page=4; i=%2B\r\n\r\n")
	for _, req := range [][]byte{raw, short} {
		cookieDeliveries = 0
		got, err := d.DetectInto(req, cfg, nil, &w)
		if err != nil {
			t.Fatal(err)
		}
		// The eighth value commits the partial physical batch. The scalar
		// consumes no lane and the ninth value starts the next logical batch.
		stats := got.Regions.Stats
		if cookieDeliveries != 5 || stats.BatchedFields != 9 || stats.PayloadBatches != 2 {
			t.Fatalf("cookie deliveries=%d logical fields=%d batches=%d", cookieDeliveries, stats.BatchedFields, stats.PayloadBatches)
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
		cookieDeliveries, planned = 0, false
		got, err := d.DetectInto([]byte(req.String()), cfg, nil, &w)
		if err != nil || !planned || cookieDeliveries != 1 || got.Regions.Stats.BatchedFields != 33 {
			t.Fatalf("grammar=%t cookie deliveries=%d batches=%d fields=%d err=%v", planned, cookieDeliveries, got.Regions.Stats.PayloadBatches, got.Regions.Stats.BatchedFields, err)
		}
	}
}

func TestCookieTelemetryFieldLifetime(t *testing.T) {
	for _, program := range []*ragel.Program{getRulesEngine().prog, getRulesEngine().prog.PureGoView()} {
		rs, err := program.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		w := new(HTTPRegionWorkspace)
		w.engine = getRulesEngine()
		b := &w.frame.batch
		b.slots = []httpParamRef{{loc: LocCookie, name: "theme"}, {loc: LocCookie, name: "color"}}
		w.views.fields = make([]httpFieldMeta, 2)
		var binding memberBinding
		runTel := func(raw []byte, fn func(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts)) {
			t.Helper()
			binding.bind(0, false)
			w.views.fields[0] = httpFieldMeta{component: httpValueOnly}
			if err := rs.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
				st := out.BorrowStats()
				binding.content.raw = spellingFact{width: st.BytesTotal, mask: st.RawByteMask, complete: true}
				binding.content.canonical = spellingFact{width: st.NormLen, mask: st.NormByteMask, complete: st.HasDecoded}
				fn(out, st, out.Actions())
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
		classify := func(i int, decoded bool) bool {
			s := binding.content.raw
			if decoded {
				s = binding.content.canonical
			}
			return binding.policy.labels.classify(i, &w.views.fields[0], s, decoded)
		}
		reported := func() (r [2]uint8) {
			for i, ok := range binding.policy.labels.observed {
				if ok {
					r[i] = 1
					if binding.policy.labels.labels[i] {
						r[i] = 2
					}
				}
			}
			return
		}
		raw := []byte("blue%2Esky")
		runTel(raw, func(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) {
			if !maskHas(&st.RawByteMask, '%') || !maskHas(&st.NormByteMask, '.') || !st.HasDecoded || st.NormLen != len("blue.sky") {
				t.Fatal("expected a complete derived view")
			}
			for _, decoded := range []bool{false, true, true, false} {
				if got := classify(0, decoded); got != decoded {
					t.Fatalf("decoded %t returned %t", decoded, got)
				}
			}
			if reported()[ragel.TrackRaw] != 1 || reported()[ragel.TrackDecoded] != 2 {
				t.Fatal("the two lanes must keep separate outcomes")
			}
			// An independent slot or truncated field must not populate slot 0 telemetry cache.
			binding.bind(0, false)
			classify(1, false)
			w.views.fields[0].truncated = true
			classify(0, false)
			w.views.fields[0].truncated = false
			if reported() != [2]uint8{} {
				t.Fatal("cached a different field or truncated span")
			}
		})
		// Reusing the slot starts a new field.
		runTel([]byte("blue_sky_a"), func(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) {
			if reported() != [2]uint8{} || !classify(0, false) {
				t.Fatal("stale field state")
			}
			if reported()[ragel.TrackRaw] != 2 || reported()[ragel.TrackDecoded] != 0 {
				t.Fatal("raw proof supplied a decoded fact")
			}
		})
	}
}

func TestSharedPostScanPolicyIsolation(t *testing.T) {
	run := memberBinding{
		content: memberContent{analyzed: true, rawShape: true, filenameKnown: true, assigned: true},
		policy:  memberDecision{path: true, destination: true, obfuscated: true, labels: memberTrackLabels{index: 2, observed: [2]bool{true, true}, labels: [2]bool{false, true}}},
	}
	before := run.content
	run.bind(3, true)
	if run.content != before || run.policy != (memberDecision{labels: memberTrackLabels{index: 3}}) {
		t.Fatal("cross-field policy leak or dropped content facts")
	}
	run.bind(5, true)
	if run != (memberBinding{policy: memberDecision{labels: memberTrackLabels{index: 5}}}) {
		t.Fatal("facts persisted outside the shared run")
	}
}
