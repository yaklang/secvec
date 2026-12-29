//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	sv "github.com/yaklang/secvec"
)

// Each row follows the frozen slot order. Trace indices can skip physical
// fields (a bare Cookie member, a duplicate length header). The offsets
// below are half-open wire coordinates, including for chunked entities.
type origin struct {
	index, start, end                    int
	occurrence, normalizedBytes          int
	layers                               uint8
	pair, formPlus, inferredPlus, broken bool
}

var origins = map[string][]origin{
	"spa": {{index: 0, start: 77, end: 105}},
	"path": {
		{index: 0, start: 18, end: 20},
		{index: 1, start: 26, end: 33},
		{index: 2, start: 39, end: 41},
	},
	"separators": {
		{index: 0, start: 7, end: 18, pair: true, formPlus: true},
		{index: 1, start: 19, end: 28, formPlus: true},
		{index: 2, start: 33, end: 36},
		{index: 3, start: 0, end: 0},
		{index: 4, start: 66, end: 73},
		{index: 5, start: 79, end: 82},
		{index: 7, start: 92, end: 93},
		{index: 8, start: 148, end: 155, formPlus: true},
		{index: 9, start: 158, end: 159},
	},
	"broken_json": {
		{index: 0, start: 57, end: 63, broken: true},
	},
	"bad_escape": {
		{index: 0, start: 9, end: 10},
		{index: 1, start: 17, end: 20},
	},
	"mislabeled": {
		{index: 0, start: 71, end: 73},
	},
	"peer": {
		{index: 0, start: 9, end: 11},
		{index: 1, start: 17, end: 26, layers: 1, normalizedBytes: 7},
	},
	"duplicate_length": {
		{index: 0, start: 16, end: 17},
		{index: 2, start: 70, end: 71},
	},
	"layers": {
		{index: 0, start: 73, end: 83, formPlus: true},
		{index: 1, start: 88, end: 96},
		{index: 2, start: 102, end: 107, layers: 2, normalizedBytes: 1},
	},
	"mixed": {
		{index: 0, start: 9, end: 29, layers: 1, normalizedBytes: 16},
		{index: 1, start: 52, end: 70, layers: 1, normalizedBytes: 16, inferredPlus: true},
		{index: 2, start: 116, end: 137, layers: 1, normalizedBytes: 16},
	},
	"siblings": {
		{index: 0, start: 56, end: 57},
		{index: 1, start: 58, end: 59, occurrence: 1},
		{index: 2, start: 60, end: 61, occurrence: 2},
		{index: 3, start: 78, end: 80},
		{index: 4, start: 88, end: 90, occurrence: 1},
		{index: 5, start: 106, end: 107, occurrence: 2},
		{index: 6, start: 114, end: 117, occurrence: 3},
	},
	"cookie": {
		{index: 0, start: 48, end: 51},
		{index: 1, start: 59, end: 64},
	},
	"text": {
		{index: 0, start: 109, end: 114},
	},
	"chunked": {
		{index: 0, start: 80, end: 83},
	},
	"dashboard": {
		{index: 0, start: 23, end: 24},
		{index: 1, start: 70, end: 94},
	},
	"residual": {
		{index: 0, start: 17, end: 31, layers: 1, normalizedBytes: 12},
		{index: 1, start: 76, end: 93, layers: 2, normalizedBytes: 11},
		{index: 2, start: 98, end: 115, layers: 2, normalizedBytes: 11},
		{index: 3, start: 122, end: 139, layers: 2, normalizedBytes: 13},
	},
	"rpc": {
		{index: 0, start: 65, end: 68},
		{index: 1, start: 80, end: 83},
		{index: 2, start: 96, end: 100},
	},
	"parts": {
		{index: 0, start: 154, end: 158},
		{index: 1, start: 223, end: 231},
		{index: 2, start: 262, end: 270},
	},
	"report": {
		{index: 0, start: 4, end: 19},
		{index: 1, start: 23, end: 24},
	},
	"well_known": {
		{index: 0, start: 25, end: 26},
	},
	"protocol_header": {
		{index: 0, start: 60, end: 72},
	},
	"numeric_fields": {
		{index: 0, start: 9, end: 11},
		{index: 1, start: 32, end: 33},
		{index: 2, start: 37, end: 40, occurrence: 1, layers: 1, normalizedBytes: 1},
		{index: 3, start: 44, end: 45},
		{index: 4, start: 119, end: 122},
	},
	"article": {
		{index: 0, start: 9, end: 39, layers: 1, normalizedBytes: 24},
		{index: 1, start: 90, end: 114},
	},
}

func TestFrozenFieldOrigins(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	for i := range flows {
		tc := &flows[i]
		if tc.req == "" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			var src sv.HTTPSourceMap
			_, trace, err := d.DetectSourceTraceInto([]byte(tc.req), cfg, nil, &w, nil, &src)
			if err != nil {
				t.Fatal(err)
			}
			rows := origins[tc.name]
			if len(rows) != len(tc.fields) {
				t.Fatalf("%d origins for %d frozen slots", len(rows), len(tc.fields))
			}
			for j, want := range rows {
				if want.index >= len(trace) || want.index >= len(src.Fields) {
					t.Fatalf("slot %d lost trace index %d", j, want.index)
				}
				f, got := &tc.fields[j], trace[want.index]
				component, text := "value", f.value
				if want.pair {
					component, text = "pair", f.name+"="+text
				}
				if got.Location != f.loc || got.Name != f.name || got.Component != component || got.Occurrence != want.occurrence || got.Bytes != len(text) {
					t.Fatalf("slot %d changed identity, component, occurrence or width at trace %d", j, want.index)
				}
				if got.Layers != want.layers || got.FormPlus != want.formPlus || got.InferredPlus != want.inferredPlus || got.NormalizedBytes != want.normalizedBytes || got.Broken != want.broken || got.Truncated {
					t.Errorf("slot %d layers=%d normalized=%d plus=%t inferred=%t broken=%t truncated=%t, want %+v", j, got.Layers, got.NormalizedBytes, got.FormPlus, got.InferredPlus, got.Broken, got.Truncated, want)
				}
				ranges, ok := src.WireRangesInto(want.index, sv.HTTPFieldSpan{End: got.Bytes}, nil)
				if text == "" {
					if ok || len(ranges) != 0 || src.Fields[want.index].Wire != (sv.HTTPFieldSpan{}) {
						t.Errorf("empty slot %d has wire evidence", j)
					}
					continue
				}
				span := sv.HTTPFieldSpan{Start: want.start, End: want.end}
				if !ok || len(ranges) != 1 || ranges[0] != span || tc.req[want.start:want.end] != text {
					t.Errorf("slot %d wire spans=%v want %v with the original spelling", j, ranges, span)
				}
			}
		})
	}
}
