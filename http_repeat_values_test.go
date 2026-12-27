//go:build minirehs_regions && secvec_repeat_values

package secvec

import (
	"fmt"
	"math/bits"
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
		m := httpFieldMeta{container: httpJSON, component: httpValueOnly, quotedRecord: test.quoted, broken: test.broken}
		v := ragel.ViewProfile{Width: len(test.value)}
		for _, c := range []byte(test.value) {
			v.Mask[c>>6] |= 1 << (c & 63)
		}
		if canShareProjection(&m, LocBody, len(test.value), 512, v) != test.want {
			t.Fatalf("admission mismatch at width %d", v.Width)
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
				if !featureplan.Eager && n == 0 && (w.sharedPrefixes == nil || w.sharedPrefixes.reused < 2 || bits.OnesCount16(w.sharedPrefixes.slotMask) < 2) {
					t.Fatalf("test did not reuse both source slots: %s limit=%d", kind, limit)
				}
				if w.sharedPrefixes != nil {
					if w.sharedPrefixes.active {
						t.Fatal("projection table escaped message")
					}
					for i := range w.sharedPrefixes.slots {
						if !reflect.DeepEqual(w.sharedPrefixes.slots[i], sharedProjection{}) {
							t.Fatal("retained a field")
						}
					}
				}
				if independent.sharedPrefixes != nil {
					t.Fatal("probe reused a field")
				}
			}
		}
	}
}
