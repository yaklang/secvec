//go:build minirehs_regions

package secvec

import (
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// The proof uses the spelling and location of each physical occurrence.
// In particular, a matching hash alone cannot establish key isolation.
func TestReportKeyIsolation(t *testing.T) {
	var group []reportOccurrence
	add := func(loc ParamLocation, name string, identifier bool) {
		group = append(group, reportOccurrence{location: loc, identifier: identifier, key: vecplan.ReportNameEvidence(name)})
	}
	unique := func() bool { return independentReportKey(group, 0) }
	add(LocQuery, "total_1", false)
	add(LocQuery, "total_1", true)
	add(LocQuery, "unit", false)
	add(LocHeader, "total_1", false)
	if !unique() {
		t.Fatal("independent fields")
	}
	for _, n := range []string{"Total_1", "total_1", "total%5f1", "total_1[]", "total.1", "", strings.Repeat("y", 65)} {
		group[2].key = vecplan.ReportNameEvidence(n)
		if unique() {
			t.Fatal("ambiguous key", n)
		}
	}
	group[2].key = vecplan.ReportNameEvidence("unit")
	for len(group) < httpShortGroupLimit {
		add(LocHeader, "item", false)
	}
	if !unique() {
		t.Fatal("short table boundary")
	}
	add(LocQuery, "item", false)
	if unique() {
		t.Fatal("unbounded alias check")
	}
}

// Accepted is a completed computation or its semicolon-terminated form.
// It includes the SELECT gap, control, tab, EOF and completeness guards.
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
	plan, err := reportProjectionPlan()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, text string, n uint16) {
		if len(text) > fieldplan.MaxArgumentBytes {
			return
		}
		i := int(n) % (len(text) + 1)
		var s ragel.FlowCursor
		var result reportProjection
		if err := s.Reset(plan, plans.FlowPayload, 0, &result); err != nil {
			t.Fatal(err)
		}
		if n, err := s.Feed([]byte(text[:i]), false); err != nil || n != i {
			t.Fatalf("first chunk %d/%d: %v", n, i, err)
		}
		if n, err := s.Feed([]byte(text[i:]), true); err != nil || n != len(text)-i {
			t.Fatalf("last chunk %d/%d: %v", n, len(text)-i, err)
		}
		count := result.observed
		if len(text) == 0 && count == 0 {
			return
		}
		if count != 1 || !s.Done() || result.start != 0 || result.end != len(text) {
			t.Fatalf("report field at %d: count=%d span=%d..%d width=%d", i, count, result.start, result.end, len(text))
		}
		accepted, known := result.matched, result.known
		if !known {
			t.Fatalf("no report termination facts for %d bytes at %d", len(text), i)
		}
		if accepted && !re.MatchString(text) {
			t.Fatalf("expression escaped its envelope, chunk at %d of %d bytes", i, len(text))
		}
	})
}
