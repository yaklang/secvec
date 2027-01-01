//go:build minirehs_regions && secvec_accuracy_wip

package secvec

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPValueSlotReplacement(t *testing.T) {
	m, cfg := multiDefaults(t)
	var all, top HTTPRegionWorkspace
	defer all.Close()
	defer top.Close()
	raw := []byte("GET /?n=1&n=9 HTTP/1.1\r\nCookie: " + strings.Repeat("v=ab%2Fcd; ", 17) + "v=onload=done; v=last%2Bvalue\r\n\r\n")
	full := cfg
	full.Selection = ragel.RegionSelection{}
	ref, e := m.InspectValuesInto(raw, full, nil, &all)
	if e != nil || len(ref.Values) != 21 || ref.Regions.Stats.PayloadBatches < 2 {
		t.Fatal(e, ref.Regions.Stats)
	}
	for _, k := range []int{1, 4, 12, 2, 1} {
		cfg.Selection = ragel.RegionSelection{MaxK: k}
		r, e := m.InspectValuesInto(raw, cfg, nil, &top)
		if e != nil || len(r.Values) != k || !slices.Equal(r.Values, ref.Values[:k]) || r.Regions.Refocused != 0 || r.Regions.Stats != ref.Regions.Stats {
			t.Fatal("rank/slot drift", k, e)
		}
		for i, field := range r.Regions.Fields {
			if field != ref.Regions.Fields[i] {
				t.Fatal("field drift", i)
			}
		}
	}
	raw = []byte("GET / HTTP/1.1\r\nCookie: long=" + strings.Repeat("abc%2F", 1500) + "\r\n\r\n")
	r, e := m.InspectValuesInto(raw, full, nil, &top)
	if e != nil || !r.Incomplete || len(r.Values) != 1 || r.Values[0][DimValueDecoded] != 0 || r.Regions.Refocused != 0 {
		t.Fatal("partial decoder stats used as complete", e)
	}
	if _, e = m.InspectValuesInto(nil, cfg, nil, &top); e == nil || top.values.active || top.context.active {
		t.Fatal("error leaked capture state")
	}
	if _, e = m.InspectValuesInto(raw, cfg, nil, nil); e == nil {
		t.Fatal("nil workspace")
	}
}
