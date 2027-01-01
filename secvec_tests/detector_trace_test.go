//go:build minirehs_regions

package secvec_tests

import (
	"math"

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
