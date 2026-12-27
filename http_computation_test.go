//go:build minirehs_regions

package secvec

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestScreenComputation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const list = "SELECT count(x) AS count_x, sum(y) AS total_y FROM products"
	wire := func(value, extra string) []byte {
		uri := strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
		return []byte("GET /reports?metric=" + uri + extra + " HTTP/1.1\r\nHost: public.example\r\n\r\n")
	}
	m, err := DefaultHTTPMultiModel()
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
	want := append([]HTTPValueVector(nil), ref.Values...)
	for _, o := range []HTTPStructureOptions{{}, {Mode: HTTPStructureAdaptive}, {Mode: HTTPStructureAll}, {Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{MaxTokens: 3}}} {
		if err := w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		r, err := f.ScreenInto(raw, cfg, nil, w)
		if err != nil || !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Resolution != HTTPResolvedReportQuery || r.ScoredValues != 1 || r.ValueTrees == 0 || r.Attribution != (HTTPAttribution{}) {
			t.Fatalf("mode %d resolution: %+v %v", o.Mode, r, err)
		}
		found := false
		for i, rank := range w.top.Finish() {
			slot := &w.values.slots[rank.Slot]
			if !slot.computed {
				continue
			}
			if found || slot.vector[Dim2xMultiPrimConfirm] == 0 || slot.vector != want[i] {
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
			if err != nil || r.Resolution == HTTPResolvedReportQuery {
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
	if err != nil || !r.Alert || r.Resolution != 0 || r.ScoredValues != 1 || r.Attribution.Source != HTTPAlertConfirmation {
		t.Fatal(r, err)
	}
}

func TestReportKeyIsolation(t *testing.T) {
	var w HTTPRegionWorkspace
	add := func(loc ParamLocation, name string, identifier bool) {
		w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: loc, name: name})
		w.views.fields = append(w.views.fields, httpFieldMeta{identifier: identifier})
	}
	add(LocQuery, "total_1", false)
	add(LocQuery, "total_1", true)
	add(LocQuery, "unit", false)
	add(LocHeader, "total_1", false)
	if !w.uniqueReportKey(0) {
		t.Fatal("independent fields")
	}
	for _, n := range []string{"Total_1", "total_1", "total%5f1", "total_1[]", "total.1", "", strings.Repeat("y", 65)} {
		w.frame.batch.slots[2].name = n
		if w.uniqueReportKey(0) {
			t.Fatal("ambiguous key", n)
		}
	}
	w.frame.batch.slots[2].name = "unit"
	for len(w.frame.batch.slots) < httpShortGroupLimit {
		add(LocHeader, "item", false)
	}
	if !w.uniqueReportKey(0) {
		t.Fatal("short table boundary")
	}
	add(LocQuery, "item", false)
	if w.uniqueReportKey(0) {
		t.Fatal("unbounded alias check")
	}
}

func FuzzReportComputation(f *testing.F) {
	// Check containment in an independent syntax envelope. The production
	// reducer also requires a known operation and a column in each call.
	const name = `[a-z][a-z0-9_]{0,62}`
	const atom = `(?:` + name + `|[0-9]+)`
	const call = `[a-z]+\( *` + atom + `(?: *, *` + atom + `)* *\)(?: +as +` + name + `)?`
	re := regexp.MustCompile(`(?i)^select +` + call + `(?: *, *` + call + `)* +from +` + name + `(?: *;)?$`)
	for _, v := range []string{"SELECT count(x) AS count_x, sum(y) AS total_y FROM products", "select round(x,2) from totals;", "select avg(x), max(y) from results", "select abs(x) from events order by date", "select count(*) from products", "select count(x) from 123a"} {
		f.Add(v, uint16(8))
	}
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, nil)
	if err != nil {
		f.Fatal(err)
	}
	s.SetTokenReducer(reduceSQLArgument)
	f.Fuzz(func(t *testing.T, text string, n uint16) {
		if len(text) > fieldplan.MaxArgumentBytes {
			return
		}
		i := int(n) % (len(text) + 1)
		s.Reset()
		s.Push([]byte(text[:i]))
		s.Push([]byte(text[i:]))
		v := s.Finish()
		a := completedArgument(v, s.Reduction())
		if a == nil || a.at(0) != argSelect || !a.gap(1) || a[argFacts]&argControl != 0 || v.Status.Incomplete() || v.Tabs != 0 || a[argEnd] != v.Bytes {
			return
		}
		state := byte(a[argFacts] >> computationShift)
		if (state == computeEnd || state == computeTerminated) && !re.MatchString(text) {
			t.Fatalf("expression escaped its envelope, chunk at %d of %d bytes", i, len(text))
		}
	})
}
