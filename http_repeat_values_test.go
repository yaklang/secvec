//go:build minirehs_regions && secvec_repeat_values

package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestRepeatedValueAdmission(t *testing.T) {
	for _, test := range []struct {
		value                string
		quoted, broken, want bool
	}{
		{"tea%20leaves", false, false, true},
		{"tea%20+leaves", false, false, false},
		{"tea%20leaves", true, false, false},
		{"tea%20leaves", false, true, false},
		{strings.Repeat("x", 65), false, false, false},
	} {
		var w HTTPRegionWorkspace
		var plan httpRepeatPlan
		var opts ragel.StreamOptions
		for i := 0; i < 2; i++ {
			w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: LocBody, value: test.value})
			w.frame.batch.rawSlices = append(w.frame.batch.rawSlices, []byte(test.value))
			w.views.fields = append(w.views.fields, httpFieldMeta{container: httpJSON, component: httpValueOnly, quotedRecord: test.quoted, broken: test.broken})
			if plan.admit(&w, i, []byte(test.value), &opts) != (i == 1 && test.want) {
				t.Fatalf("admission mismatch at %d for %+v", i, test)
			}
		}
	}
}

func TestRepeatedHTTPValuesAcrossBatches(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w, independent HTTPRegionWorkspace
	defer w.Close()
	defer independent.Close()
	if err = independent.SetSelectionProbe(&HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(HTTPSelectionSample) {}}); err != nil {
		t.Fatal(err)
	}
	for n, values := range [][2]string{
		{"region_us/product", "region_eu/product"},
		{"red%20team", "daily%00calendar"},
		{"red%2520team", "day%80%81week%82%83"},
		{"blue+sky%20day", "Z3JlZW4gYmFza2V0IGxpc3Q="},
		{strings.Repeat("z", 63) + ".", "window%20size"},
	} {
		for _, kind := range []string{"query", "form", "json"} {
			var b strings.Builder
			switch kind {
			case "query":
				b.WriteString("GET /catalog?")
			case "form":
				b.WriteString("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n")
			case "json":
				b.WriteString("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{")
			}
			for j := 0; j < 81; j++ {
				val := values[j%2]
				if j >= 45 && j < 56 {
					val = values[1]
				}
				if kind == "json" {
					if j != 0 {
						b.WriteByte(',')
					}
					fmt.Fprintf(&b, "%q:%q", fmt.Sprintf("item%d", j), val)
				} else {
					if j != 0 {
						b.WriteByte('&')
					}
					fmt.Fprintf(&b, "item%d=%s", j, val)
				}
			}
			if kind == "json" {
				b.WriteByte('}')
			} else if kind == "query" {
				b.WriteString(" HTTP/1.1\r\nHost: test.invalid\r\n\r\n")
			}
			raw := []byte(b.String())
			for _, limit := range []int{0, 17} {
				c := cfg
				c.MaxDecodeBytes = limit
				c.Selection = ragel.RegionSelection{MaxK: 1 + n*3}
				got, tr, sp, e := d.DetectSpanTraceInto(raw, c, nil, &w, nil, nil)
				want, tr2, sp2, e2 := d.DetectSpanTraceInto(raw, c, nil, &independent, nil, nil)
				if e != nil || e2 != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(tr, tr2) || !reflect.DeepEqual(sp, sp2) {
					t.Fatalf("trace %s case=%d limit=%d: %v %v", kind, n, limit, e, e2)
				}
				x, e := EmbedHTTPMultiInto(raw, c, &w)
				y, e2 := EmbedHTTPMultiInto(raw, c, &independent)
				if e != nil || e2 != nil || !reflect.DeepEqual(x, y) {
					t.Fatalf("projection %s case=%d limit=%d: %v %v", kind, n, limit, e, e2)
				}
				if !featureplan.Eager && n == 0 && (w.repeats == nil || w.repeats.slots[1].sc == nil) {
					t.Fatal("test failed to exercise both scratches")
				}
				if w.repeats != nil {
					for j := range w.repeats.slots {
						s := &w.repeats.slots[j]
						if !reflect.DeepEqual(*s, httpRepeatedValue{sc: s.sc}) {
							t.Fatal("value escaped its request")
						}
					}
				}
				if independent.repeats != nil {
					t.Fatal("probe reused a field")
				}
			}
		}
	}
}
