//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

func checkObservationBits(t *testing.T, kind string, got, want []float32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s length %d want %d", kind, len(got), len(want))
	}
	for i, x := range got {
		if math.Float32bits(x) != math.Float32bits(want[i]) {
			t.Fatalf("%s d%d got %08x want %08x", kind, i, math.Float32bits(x), math.Float32bits(want[i]))
		}
	}
}

func TestHTTPInspectionFactsDetached(t *testing.T) {
	m, err := sv.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	var absent sv.HTTPInspectionFacts
	guard := sv.HTTPMultiVector{17}
	if absent.ProjectInto(&guard) || guard[0] != 17 {
		t.Fatal("missing aggregate was published")
	}
	if _, _, err = m.InspectFactsInto(nil, cfg, nil, &w); err == nil {
		t.Fatal("empty request accepted")
	}
	budget := cfg
	budget.Limits.MaxRegions, budget.Limits.MaxBytes = 7, 200
	budget.Selection.MinK, budget.Selection.MaxK = 1, 2
	dense := cfg
	dense.DisableWindows, dense.DisableSparseActive = true, true
	var samples, unselected, incomplete int
	for _, raw := range []string{
		"GET / HTTP/1.1\r\n\r\n",
		"GET /user/7?x=&x&X=3&n=10&n=13&title=red+and+blue HTTP/1.1\r\nHost: test.invalid\r\nCookie: k=42; k=44; season=summer; theme=blue\r\n\r\n",
		"POST /items HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" + strings.Repeat("k=blue%20sky&c=42&q=dry+day&", 40) + "item=last",
		"POST /rows HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"items":[{"name":"first","n":2},{"name":"second","n":4}],"more":{"values":["a","b"]}}`,
		"POST /rows HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"a":"abc","b":[1,2,"unfinished`,
		"POST /items HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=demo\r\n\r\n--demo\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nblue\r\n--demo--\r\n",
		"GET /items?" + strings.Repeat("key=blue&count=42&", 25) + "last=123 HTTP/1.1\r\nHost: test.invalid\r\n\r\n",
	} {
		for _, c := range []sv.HTTPMultiConfig{cfg, dense, budget} {
			var oracle sv.HTTPRegionWorkspace
			expect, err := m.InspectValuesInto([]byte(raw), c, nil, &oracle)
			if err != nil {
				t.Fatal(err)
			}
			req := []byte(raw)
			r, borrowed, err := m.InspectFactsInto(req, c, nil, &w)
			if err != nil {
				t.Fatal(err)
			}
			checkObservationBits(t, "live", r.Vector[:], expect.Vector[:])
			if r.Incomplete != expect.Incomplete || r.Alert != expect.Alert || r.Review != expect.Review || len(r.Regions.Fields) != len(expect.Regions.Fields) || len(r.Values) != len(expect.Values) {
				t.Fatal("observation changed selection or verdict")
			}
			if r.Incomplete {
				incomplete++
			}
			if r.Regions.Deselected > 0 {
				unselected++
			}
			f := borrowed.Capture()
			clear(req)
			clear(r.Vector[:])
			clear(r.Values)
			clear(r.Regions.Fields)
			if _, _, err = m.InspectFactsInto([]byte("GET /?other=app HTTP/1.1\r\n\r\n"), cfg, nil, &w); err != nil {
				t.Fatal(err)
			}
			var v sv.HTTPMultiVector
			g := sv.HTTPGlobalVector{1, 2, 3, 127: 4}
			if !f.ProjectInto(&v) || !f.Global.ProjectInto(&g) {
				t.Fatal("unavailable aggregate")
			}
			checkObservationBits(t, "multi", v[:], expect.Vector[:])
			checkObservationBits(t, "global", g[:], expect.Vector[:128])
			if f.FieldCount() != len(expect.Regions.Fields) || f.ValueCount() != len(expect.Values) {
				t.Fatal("missing rank")
			}
			for j := f.FieldCount() - 1; j >= 0; j-- {
				ref := &expect.Regions.Fields[j]
				score, window, name, ok := f.Selection(j)
				p, found := f.Parameter(j)
				i, known := p.Index()
				var x sv.HTTPParamVector
				if !ok || !found || !known || i != ref.Index || math.Float32bits(score) != math.Float32bits(ref.Rank) || window != ref.Window || name != ref.Identifier || !p.ProjectInto(&x) {
					t.Fatalf("rank %d lost its field", j)
				}
				checkObservationBits(t, "parameter", x[:], ref.Vector[:])
				samples++
			}
			for j := f.ValueCount() - 1; j >= 0; j-- {
				val, ok := f.Value(j)
				n, known := val.Index()
				var x sv.HTTPValueVector
				if !ok || !known || n != expect.Regions.Fields[j].Index || !val.ProjectInto(&x) {
					t.Fatalf("value %d missing", j)
				}
				checkObservationBits(t, "value", x[:], expect.Values[j][:])
			}
			if _, ok := f.Value(f.ValueCount()); ok {
				t.Fatal("extra value")
			}
			if _, ok := f.Parameter(-1); ok {
				t.Fatal("negative field")
			}
		}
	}
	if samples == 0 || unselected == 0 || incomplete == 0 {
		t.Fatalf("insufficient coverage %d/%d/%d", samples, unselected, incomplete)
	}
}
