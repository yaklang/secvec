//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"testing"
)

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
