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
	for _, n := range []int{2, 7, 8, 9, 15, 16, 17, 32, 35} {
		for _, s := range []string{"red%20blue%20green", "abc%2520def%2526a", "daily%00calendar", "day%80%81week%82%83", "Z3JlZW4gYmFza2V0IGxpc3Q=", strings.Repeat("z", 63) + "."} {
			var b strings.Builder
			b.WriteString("GET /shop?")
			for j := 0; j < n; j++ {
				if j > 0 {
					b.WriteByte('&')
				}
				if j%9 == 7 {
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
				if m.copies != 0 {
					t.Fatalf("field %d still pending", j)
				}
			}
		}
	}
}
