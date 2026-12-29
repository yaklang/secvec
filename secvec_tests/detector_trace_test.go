//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"reflect"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

type worker struct {
	d      *sv.HTTPDetector
	c      sv.HTTPMultiConfig
	w      *sv.HTTPRegionWorkspace
	trace  []sv.HTTPFieldTrace
	source sv.HTTPSourceMap
}

func detector(t *testing.T) *worker {
	t.Helper()
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	c, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	x := &worker{d: d, c: c, w: new(sv.HTTPRegionWorkspace)}
	t.Cleanup(func() {
		if err := x.w.Close(); err != nil {
			t.Error(err)
		}
	})
	return x
}

func (x *worker) run(t *testing.T, wire string) sv.HTTPDetection {
	t.Helper()
	r, trace, err := x.d.DetectSourceTraceInto([]byte(wire), x.c, nil, x.w, x.trace, &x.source)
	if err != nil {
		t.Fatal(err)
	}
	x.trace = trace
	if len(trace) != len(x.source.Fields) || r.Alert && r.Review || r.Regions.Refocused != 0 {
		t.Fatalf("trace=%d spans=%d alert=%t review=%t refocused=%d", len(trace), len(x.source.Fields), r.Alert, r.Review, r.Regions.Refocused)
	}
	ranks := make([]int, len(trace))
	for j, k := range r.Regions.Fields {
		i := k.Index
		if i < 0 || i >= len(trace) || ranks[i] != 0 {
			t.Fatalf("invalid selected index %d", i)
		}
		ranks[i] = j + 1
		if k.Location != trace[i].Location || k.Name != trace[i].Name || k.Rank != trace[i].RankScore {
			t.Fatalf("selected field %d and trace do not refer to the same slot: rank=%g vs %g", i, k.Rank, trace[i].RankScore)
		}
	}
	for i, f := range trace {
		if f.Rank != ranks[i] {
			t.Errorf("trace[%d].Rank=%d want %d", i, f.Rank, ranks[i])
		}
	}
	return r
}

func (x *worker) assertSource(t *testing.T, wire string, index int, want string, at int) {
	t.Helper()
	f := x.trace[index]
	span := x.source.Fields[index].Wire
	if span.Start != at || span.End != at+len(want) || f.Bytes != len(want) || span.Start < 0 || span.End > len(wire) || wire[span.Start:span.End] != want {
		t.Fatalf("field %d component=%s bytes=%d span=%+v want [%d,%d)", index, f.Component, f.Bytes, span, at, at+len(want))
	}
	if len(want) > 1 {
		window := sv.HTTPFieldSpan{Start: 1, End: len(want)}
		ranges, ok := x.source.WireRangesInto(index, window, nil)
		if !ok || len(ranges) != 1 || ranges[0] != (sv.HTTPFieldSpan{Start: at + 1, End: at + len(want)}) {
			t.Errorf("field %d window %+v ok=%t", index, ranges, ok)
		}
	}
}

// Reuse one workspace across repeated values, different containers and a
// shorter message. These are distinct occurrences even if lanes are shared.
func TestFeatureRetainedFieldIdentity(t *testing.T) {
	const val = "price(sum(item))"
	const slots = "note=" + val + "&note=blue&note=" + val
	const q = "GET /?" + slots + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
	const cookie = "GET / HTTP/1.1\r\nCookie: note=" + val + "; note=blue\r\nCookie: note=" + val + "\r\n\r\n"
	x, plain := detector(t), detector(t)
	for _, tc := range []struct {
		name, wire, container string
		loc                   sv.ParamLocation
	}{
		{"query", q, "query", sv.LocQuery},
		{"form", post(formType, slots), "form", sv.LocBody},
		{"cookie", cookie, "cookie", sv.LocCookie},
		{"json", post("application/json", "{\"note\":\""+val+"\",\"note\":\"blue\",\"note\":\""+val+"\"}"), "json", sv.LocBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := x.run(t, tc.wire)
			other, err := plain.d.DetectInto([]byte(tc.wire), plain.c, nil, plain.w)
			if err != nil || !reflect.DeepEqual(other, r) {
				t.Errorf("source tracing changed the result or coverage, err=%v", err)
			}
			if r.Incomplete || r.Alert {
				t.Errorf("ordinary input alert=%t incomplete=%t base=%t behavior=%+v attribution=%+v signals=%x", r.Alert, r.Incomplete, r.BaseAlert, r.Evidence, r.Attribution, r.Signals)
			}
			pos := []int{strings.Index(tc.wire, val), strings.Index(tc.wire, "blue"), strings.LastIndex(tc.wire, val)}
			values := []string{val, "blue", val}
			count := 0
			for i, f := range x.trace {
				if f.Location != tc.loc || f.Name != "note" || f.Component == "name" {
					continue
				}
				if count >= 3 || f.Occurrence != count || f.Container != tc.container || f.Component != "value" {
					t.Fatalf("slot=%d occurrence=%d container=%s component=%s", count, f.Occurrence, f.Container, f.Component)
				}
				x.assertSource(t, tc.wire, i, values[count], pos[count])
				count++
			}
			if count != 3 {
				t.Fatalf("retained %d/3 physical values, total trace=%d", count, len(x.trace))
			}
			stats := r.Regions.Stats
			if tc.loc == sv.LocCookie {
				c := stats.CookieText
				if stats.CookieDuplicates != 2 || c.Fields != 6 || c.RawBytes != 48 || c.Calls != 2 || c.DerivedCalls != 0 || c.MatcherSteps != c.RawBytes || c.SharedBytes != 36 {
					t.Errorf("cookie duplicates=%d coverage=%+v", stats.CookieDuplicates, c)
				}
			}
			if tc.container == "form" || tc.container == "query" {
				p := stats.ParameterText
				if p.Fields != 6 || p.RawBytes != 48 || p.Calls != 2 || p.DerivedCalls != 0 || p.MatcherSteps != 48 || p.SharedBytes != 48 {
					t.Errorf("parameter coverage %+v", p)
				}
			}
			empty := x.run(t, "GET / HTTP/1.1\r\n\r\n")
			if len(x.source.Chunks) != 0 || x.source.EntityBytes != 0 || empty.Regions.Stats.CookieText.Fields != 0 || empty.Regions.Stats.ParameterText.Fields != 0 {
				t.Fatal("workspace retained prior message state")
			}
		})
	}
}

func TestFeatureSourceAcrossChunks(t *testing.T) {
	const head = "POST / HTTP/1.1\r\nContent-Type: " + formType + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	const first = "5\r\nnote=\r\n4\r\nblue"
	const gap = "\r\n5\r\n"
	const wire = head + first + gap + "berry\r\n0\r\n\r\n"
	x := detector(t)
	r := x.run(t, wire)
	if r.Incomplete || !x.source.Dechunked || len(x.source.Chunks) != 3 || x.source.EntityBytes != 14 || x.source.ChunkMapLimited {
		t.Fatalf("incomplete=%t chunks=%d entity=%d", r.Incomplete, len(x.source.Chunks), x.source.EntityBytes)
	}
	count := 0
	for i, f := range x.trace {
		if f.Container != "form" || f.Component != "value" || f.Name != "note" {
			continue
		}
		count++
		obj := x.source.Fields[i]
		if obj.Entity != (sv.HTTPFieldSpan{Start: 5, End: 14}) || obj.Wire != (sv.HTTPFieldSpan{}) {
			t.Fatalf("false contiguous association %+v", obj)
		}
		parts, ok := x.source.WireRangesInto(i, sv.HTTPFieldSpan{Start: 2, End: 7}, nil)
		bound := len(head) + len(first)
		want := []sv.HTTPFieldSpan{{Start: bound - 2, End: bound}, {Start: bound + len(gap), End: bound + len(gap) + 3}}
		if !ok || !reflect.DeepEqual(parts, want) {
			t.Fatalf("chunk ranges=%+v want %+v ok=%t", parts, want, ok)
		}
		for _, bad := range []sv.HTTPFieldSpan{{Start: -1, End: 1}, {Start: 4, End: 3}, {Start: 2, End: 10}} {
			if _, ok := x.source.WireRangesInto(i, bad, nil); ok {
				t.Fatalf("accepted nonlocal window %+v", bad)
			}
		}
	}
	if count != 1 {
		t.Fatalf("form values=%d", count)
	}
}

// Patch b255751. A delayed scalar is normalized once, including near the
// historical size boundaries. Compare actual float32 bits, including zeros.
func TestFeatureScalarBitsByRole(t *testing.T) {
	for _, n := range []int{48, 64, 65, 127, 128, 255, 256, 257, 384, 511, 512, 513, 2047, 2048} {
		const motif = "blueGreen19"
		value := strings.Repeat(motif, 1+n/len(motif))[:n]
		ref := sv.EmbedPayload2xString(value)
		for _, tc := range []struct {
			loc  sv.ParamLocation
			wire string
		}{
			{sv.LocQuery, "GET /?note=" + value + " HTTP/1.1\r\n\r\n"},
			{sv.LocCookie, "GET / HTTP/1.1\r\nCookie: note=" + value + "\r\n\r\n"},
			{sv.LocBody, post(formType, "note="+value)},
		} {
			fd, params := sv.DissectHTTPParamsInto([]byte(tc.wire), nil, nil)
			found := 0
			for i, f := range fd.Params {
				if f.Location != tc.loc || f.Value != value {
					continue
				}
				found++
				for j := 0; j < sv.Dim2xHasHTTPCtx; j++ {
					want := math.Float32bits(ref[j])
					if math.Float32bits(f.Vec2x[j]) != want || math.Float32bits(params[i][j]) != want {
						t.Fatalf("role=%s length=%d d%d payload=%08x field=%08x slot=%08x", tc.loc, n, j, want, math.Float32bits(f.Vec2x[j]), math.Float32bits(params[i][j]))
					}
				}
			}
			if found != 1 {
				t.Fatalf("role=%s length=%d fields=%d", tc.loc, n, found)
			}
		}
	}
}

// A physical header ending is owned by the envelope, not by the key or
// value grammar. Count CRLF separately from optional padding inside a value.
func TestFeatureCookieFramingCost(t *testing.T) {
	x := detector(t)
	const first = "GET / HTTP/1.1\r\nCookie: note=blue"
	for _, tc := range []struct {
		name, tail          string
		raw, values, fields int
	}{
		{"one", "\r\n\r\n", 8, 4, 2},
		{"same-line", "; theme=mint\r\n\r\n", 17, 8, 4},
		{"two-lines", "\r\nCookie: theme=mint\r\n\r\n", 17, 8, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := x.run(t, first+tc.tail).Regions.Stats.CookieText
			if s.Fields != tc.fields || s.RawBytes != tc.raw || s.MatcherSteps != tc.raw || s.SharedBytes != tc.values || s.DerivedBytes != tc.values {
				t.Errorf("expected key/value bytes=%d values=%d got fields=%d raw=%d matcher=%d derived=%d shared=%d", tc.raw, tc.values, s.Fields, s.RawBytes, s.MatcherSteps, s.DerivedBytes, s.SharedBytes)
			}
		})
	}
}

func TestFeatureDetectorBudgetAndReuse(t *testing.T) {
	x := detector(t)
	full := x.c
	const wire = "GET /?a=red&b=green&c=blue&d=gold HTTP/1.1\r\n\r\n"
	x.c.Limits.MaxRegions = 2
	short := x.run(t, wire)
	if !short.Incomplete || !short.Review && !short.Alert || short.Regions.Stats.OmittedFields == 0 {
		t.Errorf("limit lost coverage: incomplete=%t review=%t alert=%t omitted=%d", short.Incomplete, short.Review, short.Alert, short.Regions.Stats.OmittedFields)
	}
	x.c = full
	got := x.run(t, wire)
	if got.Incomplete || got.Alert || got.Review || got.Regions.Stats.OmittedFields != 0 || got.Regions.Stats.ParameterText.Fields != 8 {
		t.Fatalf("incomplete state retained: incomplete=%t review=%t alert=%t omitted=%d fields=%d", got.Incomplete, got.Review, got.Alert, got.Regions.Stats.OmittedFields, got.Regions.Stats.ParameterText.Fields)
	}
	raw := []byte(wire)
	// Keep offline trace storage out of the steady-state detector contract.
	const runs = 16
	var err error
	var r sv.HTTPDetection
	detect := func() { r, err = x.d.DetectInto(raw, x.c, nil, x.w) }
	detect()
	if err != nil || r.Alert || r.Incomplete || r.Review {
		t.Fatal("unexpected warmup result", err)
	}
	if n := testing.AllocsPerRun(runs, detect); n != 0 {
		t.Errorf("warm detector allocations=%g want 0", n)
	}
	if err != nil || r.Alert || r.Incomplete || r.Review || r.Regions.Stats.ParameterText.Fields != 8 {
		t.Fatal("steady-state detection or coverage changed", err)
	}
}

// Original fixtures TestHTTPPositionRoles and TestMultipartFieldBoundaries.
// Content-Disposition metadata must not take ownership of a sibling part.
func TestFeatureMultipartOwnership(t *testing.T) {
	const part1 = "--paper\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"index.txt\"\r\n\r\nfile sample\r\n"
	const part2 = "--paper\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nordinary\r\n"
	const body = part1 + part2 + "--paper--\r\n"
	x := detector(t)
	wire := post("multipart/form-data; boundary=paper", body)
	r := x.run(t, wire)
	if r.Incomplete || r.Alert {
		t.Errorf("ordinary attachment: alert=%t incomplete=%t", r.Alert, r.Incomplete)
	}
	type expected struct{ value, role string }
	want := []expected{{"index.txt", "filename"}, {"file sample", "file_content"}, {"ordinary", ""}}
	j := 0
	for i, f := range x.trace {
		if f.Container != "multipart" {
			continue
		}
		if j >= len(want) || f.PositionRole != want[j].role || f.Location != sv.LocBody {
			t.Fatalf("part %d role=%s loc=%s", j, f.PositionRole, f.Location)
		}
		v := want[j].value
		x.assertSource(t, wire, i, v, strings.Index(wire, v))
		j++
	}
	if j != len(want) {
		t.Errorf("multipart entries=%d want %d", j, len(want))
	}
	// Check a fresh worker independently. Identical traces on these two
	// workers identify a media-selection difference, not stale state.
	text := post("text/plain", body)
	fresh := detector(t)
	newResult := fresh.run(t, text)
	reused := x.run(t, text)
	if !reflect.DeepEqual(newResult, reused) || !reflect.DeepEqual(fresh.trace, x.trace) || !reflect.DeepEqual(fresh.source, x.source) {
		t.Error("prior multipart input changed the text trace, source or decision")
	}
	for i, f := range x.trace {
		if f.Container == "multipart" || f.PositionRole == "file_content" || f.PositionRole == "filename" {
			t.Errorf("declared text field %d inferred container=%s role=%s", i, f.Container, f.PositionRole)
		}
	}
}

// TestVerifiedReadRequiresSelectionCoverage and TestSentinelDoesNotCertifyFullInspection.
// Full transport coverage, selection and the bounded omission check are
// three independently observable contracts.
func TestFeatureSelectionCoverage(t *testing.T) {
	const wire = "GET /cart?size=2048&colour=blue&caption=green&format=book HTTP/1.1\r\n\r\n"
	x := detector(t)
	full := x.c
	x.c.Selection.MinK, x.c.Selection.MaxK, x.c.Selection.ExpandAt = 1, 1, 0
	r := x.run(t, wire)
	if !r.Regions.SelectionCapped || !r.Incomplete || !r.Regions.Stats.VerifiedBusinessRead() || r.Regions.VerifiedBusinessRead() ||
		r.Regions.CoverageIssues()&sv.HTTPSelectionLimit == 0 || len(r.Regions.Fields) != 1 || len(x.trace) < 4 {
		t.Fatalf("top-k coverage capped=%t incomplete=%t scan=%t verified=%t selected=%d trace=%d", r.Regions.SelectionCapped, r.Incomplete, r.Regions.Stats.VerifiedBusinessRead(), r.Regions.VerifiedBusinessRead(), len(r.Regions.Fields), len(x.trace))
	}
	ex, err := x.d.AnalyzeExchangeInto([]byte(wire), nil, x.c, nil, x.w)
	if err != nil || ex.VerifiedRead || ex.Request.Coverage.Issues&sv.HTTPSelectionLimit == 0 {
		t.Fatalf("lost expected selection gap in exchange, err=%v", err)
	}
	x.c = full
	x.c.Limits.MaxRegions = 1
	limited := x.run(t, wire)
	coverage := limited.Regions.Stats
	if !limited.Incomplete || coverage.VerifiedBusinessRead() || limited.Regions.VerifiedBusinessRead() || coverage.OmittedFields == 0 || coverage.SentinelSwept() && coverage.SentinelCapped {
		t.Fatalf("omission incorrectly certified: incomplete=%t omitted=%d swept=%t", limited.Incomplete, coverage.OmittedFields, coverage.SentinelSwept())
	}
	x.c = full
	normal := x.run(t, wire)
	if !normal.Regions.VerifiedBusinessRead() || normal.Regions.CoverageIssues() != 0 || normal.Incomplete || normal.Regions.Stats.SentinelSwept() {
		t.Errorf("previous limits retained after reset: issues=%x", normal.Regions.CoverageIssues())
	}
}

func TestFeatureBoundedSourceMapping(t *testing.T) {
	// TestHTTPSourceChunkBounds at its exact documented map capacity.
	const head = "POST /note HTTP/1.1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
	const piece = "1\r\na\r\n"
	const capacity = 256
	x := detector(t)
	for _, n := range []int{capacity - 1, capacity, capacity + 1, capacity + 2, 1} {
		wire := head + strings.Repeat(piece, n) + "0\r\n\r\n"
		r := x.run(t, wire)
		m := &x.source
		if r.Incomplete || m.ChunkMapLimited != (n > capacity) || len(m.Chunks) != min(n, capacity) || m.EntityBytes != n {
			t.Fatalf("pieces=%d mapped=%d limited=%t entity=%d incomplete=%t", n, len(m.Chunks), m.ChunkMapLimited, m.EntityBytes, r.Incomplete)
		}
		id := -1
		for i, f := range x.trace {
			if f.Location == sv.LocBody && f.Component == "value" {
				id = i
			}
		}
		if id < 0 {
			t.Fatalf("no committed body at n=%d", n)
		}
		for i, c := range m.Chunks {
			if c.WireStart != len(head)+len(piece)*i+3 || c.TransferStart != i || c.Bytes != 1 {
				t.Fatalf("chunk %d coordinates %+v", i, c)
			}
		}
		prefix := []sv.HTTPFieldSpan{{Start: 7, End: 9}}
		spans, ok := m.WireRangesInto(id, sv.HTTPFieldSpan{Start: 0, End: n}, prefix)
		if n <= capacity {
			if !ok || len(spans) != n+1 || spans[0] != prefix[0] {
				t.Errorf("mapped ranges=%d want %d, ok=%t", len(spans), n+1, ok)
			}
		} else if ok || !reflect.DeepEqual(spans, prefix) {
			t.Error("unmapped tail was returned as a complete wire range")
		}
		if parts, ok := m.WireRangesInto(id, sv.HTTPFieldSpan{Start: 0, End: 1}, nil); !ok || len(parts) != 1 || parts[0].Start != len(head)+3 {
			t.Error("earlier mapped extent was lost")
		}
	}
	x.c.MaxDecodeBytes = 5
	r := x.run(t, head+"8\r\nbluebird\r\n0\r\n\r\n")
	if !r.Incomplete || r.Regions.CoverageIssues()&sv.HTTPBodyDecodeLimit == 0 || x.source.ChunkMapLimited || len(x.source.Chunks) != 1 || x.source.Chunks[0].Bytes != 5 || x.source.EntityBytes != 5 {
		t.Errorf("decode limit confused with source map exhaustion: issues=%x chunks=%d entity=%d", r.Regions.CoverageIssues(), len(x.source.Chunks), x.source.EntityBytes)
	}
}
