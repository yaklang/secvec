//go:build minirehs_regions

package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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

func TestSharedLaneRetainsEveryOccurrence(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var shared, independent HTTPRegionWorkspace
	defer shared.Close()
	defer independent.Close()
	// A probe observes candidates before selection and disables reuse.
	if err = independent.SetSelectionProbe(&HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(HTTPSelectionSample) {}}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 7, 8, 9, 15, 16, 17, 32, 35, 47, 128, 255, 256, 257, 265, 513} {
		for _, s := range []string{"red%20blue%20green", "abc%2520def%2526a", "daily%00calendar", "day%80%81week%82%83", "Z3JlZW4gYmFza2V0IGxpc3Q=", strings.Repeat("z", 63) + "."} {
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
			raw := []byte(b.String())
			got, tr, sp, err := d.DetectSpanTraceInto(raw, cfg, nil, &shared, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			want, tr2, sp2, err := d.DetectSpanTraceInto(raw, cfg, nil, &independent, nil, nil)
			if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(tr, tr2) || !reflect.DeepEqual(sp, sp2) {
				t.Fatalf("fields=%d value=%q trace or evidence diverged: %v", n, s, err)
			}
			a, err := EmbedHTTPMultiInto(raw, cfg, &shared)
			if err != nil {
				t.Fatal(err)
			}
			z, err := EmbedHTTPMultiInto(raw, cfg, &independent)
			if err != nil || !reflect.DeepEqual(a, z) {
				t.Fatalf("fields=%d value=%q embedding changed: %v", n, s, err)
			}
			for j, m := range shared.views.fields {
				if m.copies != 0 || m.extraCopies != 0 {
					t.Fatalf("field %d still pending", j)
				}
			}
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
