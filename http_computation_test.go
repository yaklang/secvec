//go:build minirehs_regions

package secvec

import (
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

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
