//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestScreenComputation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const list = "SELECT count(x) AS count_x, sum(y) AS total_y FROM products"
	wire := func(value, extra string) []byte {
		uri := strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
		return []byte("GET /reports?metric=" + uri + extra + " HTTP/1.1\r\nHost: public.example\r\n\r\n")
	}
	m, err := secvec.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := wire(list, "")
	old, err := f.FilterInto(raw, cfg, nil, w)
	if err != nil || !old.BaseAlert || !old.Alert || old.Resolution != 0 {
		t.Fatal("legacy confirmation", old, err)
	}
	ref, err := m.InspectValuesInto(raw, cfg, nil, w)
	if err != nil || len(ref.Values) == 0 {
		t.Fatal("missing values", err)
	}
	want := append([]secvec.HTTPValueVector(nil), ref.Values...)
	for _, o := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{MaxTokens: 3}}} {
		if err := w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		r, err := f.ScreenInto(raw, cfg, nil, w)
		if err != nil || !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Resolution != secvec.HTTPResolvedReportQuery || r.ScoredValues != 1 || r.ValueTrees == 0 || r.Attribution != (secvec.HTTPAttribution{}) {
			t.Fatalf("mode %d resolution: %+v %v", o.Mode, r, err)
		}
		found := false
		for i := 0; ; i++ {
			slot, ok := w.RankedValue(i)
			if !ok {
				if i != len(want) {
					t.Fatal("rank count", i, len(want))
				}
				break
			}
			if !slot.ComputedList {
				continue
			}
			if found || slot.Vector[secvec.Dim2xMultiPrimConfirm] == 0 || slot.Vector != want[i] {
				t.Fatal("stored vector changed")
			}
			found = true
		}
		if !found {
			t.Fatal("missing column relation")
		}
		for _, tc := range []struct{ query, extra string }{
			{list, "&metric=books"}, {list, "&METRIC=books"}, {list, "&%6Detric=books"}, {list, "&q=..%2f..%2fprivate%2fnotes"},
			{list, "%"}, {list, "%00"}, {list, "+suffix"}, {list, "&second=" + url.QueryEscape(list)},
			{list + "; SELECT y FROM products", ""}, {list + " -- title", ""},
			{list + " WHERE x = 2", ""}, {list + "; ;", ""}, {list + "\n", ""},
			{strings.Replace(list, "count(x)", "count(*)", 1), ""}, {strings.Replace(list, "count(x)", "count(2)", 1), ""},
			{strings.Replace(list, "count(x)", "count(2x)", 1), ""}, {strings.Replace(list, "sum(y)", "sum('y')", 1), ""},
			{strings.Replace(list, "sum(y)", "sum(round(y))", 1), ""}, {strings.Replace(list, "sum(y)", "sum (y)", 1), ""},
			{strings.Replace(list, "sum(y)", "sum(y+1)", 1), ""}, {strings.Replace(list, "sum(y)", "custom(y)", 1), ""},
			{strings.Replace(list, "AS total_y", "AS total.y", 1), ""}, {strings.Replace(list, "products", "store.products", 1), ""},
			{strings.Replace(list, "products", "_private", 1), ""}, {strings.Replace(list, "products", "", 1), ""},
			{strings.Replace(list, "SELECT ", "SELECT\t", 1), ""},
		} {
			r, err := f.ScreenInto(wire(tc.query, tc.extra), cfg, nil, w)
			if err != nil || r.Resolution == secvec.HTTPResolvedReportQuery {
				t.Errorf("unexpected resolution %q + %q: %v", tc.query, tc.extra, err)
			}
			if strings.HasPrefix(tc.extra, "&q=") && !r.Alert {
				t.Error("unrelated evidence lost")
			}
		}
	}
	cfg.Limits.MaxBytes = 16
	r, err := f.ScreenInto(raw, cfg, nil, w)
	if err != nil || !r.Incomplete || r.Resolution != 0 || !r.Alert && !r.Review {
		t.Fatal("limited request", r, err)
	}
}

// A complete relation does not supersede independent local evidence.
func TestComputationLocalVote(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const raw = "GET /reports?metric=SELECT%20round%28cost%2C%202%29%20FROM%20products HTTP/1.1\r\nHost: public.example\r\n\r\n"
	r, err := f.ScreenInto([]byte(raw), cfg, nil, w)
	if err != nil || !r.Alert || r.Resolution != 0 || r.ScoredValues != 1 || r.Attribution.Source != secvec.HTTPAlertConfirmation {
		t.Fatal(r, err)
	}
}
