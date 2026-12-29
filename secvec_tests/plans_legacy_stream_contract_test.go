package secvec_tests

import (
	"math/rand"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Capture borrowed outputs at commit, including the owner and the exact list
// item. The caller can overwrite each input buffer before the next feed.
type legacyStreamField struct {
	id             ragel.FlowIdentity
	facts          ragel.FieldFacts
	item           ragel.ListEvent
	hasItem, alias bool
}

type legacyStreamTrace struct {
	fields []legacyStreamField
	events []ragel.GrammarEvent
	stats  ragel.FlowStats
	status ragel.GrammarStatus
}

func (s *legacyStreamTrace) CommitField(o ragel.FlowOutput) {
	item, ok := o.Item()
	s.fields = append(s.fields, legacyStreamField{o.Identity(), o.Facts(), item, ok, o.Alias()})
}

type legacyStreamCase struct {
	kind          ragel.FlowKind
	base          int
	message, rest string
}

func (m legacyStreamCase) read(t *testing.T, plan *ragel.FlowPlan, c *ragel.FlowCursor, cuts ...int) legacyStreamTrace {
	t.Helper()
	var x legacyStreamTrace
	if err := c.Reset(plan, m.kind, m.base, &x); err != nil {
		t.Fatal(err)
	}
	if err := c.ObserveGrammar(func(e ragel.GrammarEvent) { x.events = append(x.events, e) }); err != nil {
		t.Fatal(err)
	}
	input := m.message + m.rest
	buf := make([]byte, len(input))
	at := 0
	for j := 0; j <= len(cuts) && !c.Done(); j++ {
		final := j == len(cuts)
		end := len(input)
		if !final {
			end = cuts[j]
		}
		part := buf[:copy(buf, input[at:end])]
		n, err := c.Feed(part, final)
		clear(part)
		if err != nil || n != min(end, len(m.message))-at {
			t.Fatalf("feed [%d,%d), final %v: used %d of %d, want boundary %d, err %v", at, end, final, n, len(part), len(m.message), err)
		}
		at += n
		if !c.Done() && at < end {
			t.Fatalf("stopped without a boundary at %d", at)
		}
	}
	x.stats, x.status = c.Stats(), c.Status()
	if !c.Done() || at != len(m.message) || x.stats.WireBytes != at || input[at:] != m.rest {
		t.Fatalf("done %t used %d of %d bytes, status %d stats %+v", c.Done(), at, len(m.message), x.status, x.stats)
	}
	for i, f := range x.fields {
		v := f.facts
		if f.id.Input != m.kind || f.id.Ordinal != i || v.RawStart < m.base || v.RawEnd > m.base+at || v.RawStart > v.RawEnd ||
			!f.id.Discontinuous && v.RawEnd-v.RawStart != v.Raw.Bytes {
			t.Fatalf("field %d identity %+v span [%d,%d) width %d outside [%d,%d)", i, f.id, v.RawStart, v.RawEnd, v.Raw.Bytes, m.base, m.base+at)
		}
		if f.hasItem && (f.item.Start < m.base || f.item.End > m.base+at || f.item.Start > f.item.End) {
			t.Fatalf("item %d outside message: [%d,%d)", i, f.item.Start, f.item.End)
		}
	}
	return x
}

func (m legacyStreamCase) invariant(t *testing.T, plan *ragel.FlowPlan) legacyStreamTrace {
	t.Helper()
	var c ragel.FlowCursor
	want := m.read(t, plan, &c)
	check := func(cuts ...int) {
		t.Helper()
		got := m.read(t, plan, &c, cuts...)
		if got.status != want.status || got.stats != want.stats || len(got.fields) != len(want.fields) {
			t.Fatalf("cuts %v: status %d/%d fields %d/%d stats %+v/%+v", cuts, got.status, want.status, len(got.fields), len(want.fields), got.stats, want.stats)
		}
		for i := range got.fields {
			if !reflect.DeepEqual(got.fields[i], want.fields[i]) {
				t.Fatalf("cuts %v: field %d changed, part %d", cuts, i, got.fields[i].id.Part)
			}
		}
		if !reflect.DeepEqual(got.events, want.events) {
			t.Fatalf("cuts %v: grammar events differ (%d/%d)", cuts, len(got.events), len(want.events))
		}
	}
	n := len(m.message) + len(m.rest)
	for cut := 0; cut <= n; cut++ {
		check(cut, cut)
	}
	one := make([]int, n)
	for i := range one {
		one[i] = i + 1
	}
	check(one...)
	rng := rand.New(rand.NewSource(310))
	for range 12 {
		var cuts []int
		for i := 0; i < n; i += rng.Intn(9) + 1 {
			cuts = append(cuts, i)
		}
		check(cuts...)
	}
	return want
}

// Check the independent expected spellings in order, including empty
// values. This selects only a named child role, never a total event count.
func (m legacyStreamCase) fields(t *testing.T, x legacyStreamTrace, part ragel.FlowPart, want ...string) []legacyStreamField {
	t.Helper()
	var got []legacyStreamField
	for _, f := range x.fields {
		if f.id.Part != part {
			continue
		}
		v := f.facts
		spelling := m.message[v.RawStart-m.base : v.RawEnd-m.base]
		i := len(got)
		if i >= len(want) || spelling != want[i] || f.id.Discontinuous {
			t.Fatalf("part %d index %d: span [%d,%d) spelling %q, expected sequence %q", part, i, v.RawStart, v.RawEnd, spelling, want)
		}
		got = append(got, f)
	}
	if len(got) != len(want) {
		t.Fatalf("part %d: got %d fields, want %q", part, len(got), want)
	}
	return got
}

func TestLegacyStreamRequestScopes(t *testing.T) {
	const head = "POST /colors?shade=bl%75e&n=&n=3&note=a+b HTTP/1.1\r\n" +
		"Cookie: shade=bl%75e; width=87; empty=\r\nX-Note:  blue sky   \r\n" +
		"CoOkIe: shade=青; Shade=green\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\n\r\n"
	m := legacyStreamCase{plans.FlowRequest, 131, head + "color=soft+x", "GET /next HTTP/1.1\r\n\r\n"}
	x := m.invariant(t, legacyFlowPlan(t, 0))
	if x.status != 0 {
		t.Fatal("complete request", x.status)
	}
	m.fields(t, x, plans.FlowQueryName, "shade", "n", "n", "note")
	query := m.fields(t, x, plans.FlowQueryValue, "bl%75e", "", "3", "a+b")
	m.fields(t, x, plans.FlowCookieName, "shade", "width", "empty", "shade", "Shade")
	values := m.fields(t, x, plans.FlowCookieValue, "bl%75e", "87", "", "青", "green")
	for i, f := range values {
		v := f.facts
		if !f.hasItem || f.id.Property.Role != plans.HeaderCookie || f.item.Duplicate != (i == 3) || f.item.DuplicateUnknown ||
			f.item.Equal+1 != v.RawStart || f.item.End != v.RawEnd || f.item.First != (i == 0 || i == 3) {
			t.Fatalf("cookie %d: owner %+v, item %+v", i, f.id, f.item.ListPair)
		}
	}
	m.fields(t, x, plans.FlowSetCookieName)
	m.fields(t, x, plans.FlowHeaderValue, "blue sky", "application/x-www-form-urlencoded", "12")
	m.fields(t, x, plans.FlowFormName, "color")
	form := m.fields(t, x, plans.FlowFormValue, "soft+x")[0].facts
	if form.RawStart != m.base+len(head+"color=") || form.RawEnd != m.base+len(m.message) ||
		query[3].facts.Derived.View != ragel.PercentView || !query[3].facts.Derived.ContainsByte('+') || query[3].facts.Derived.ContainsByte(' ') ||
		form.Derived.View != ragel.FormView || form.Derived.ContainsByte('+') || !form.Derived.ContainsByte(' ') {
		t.Fatal("query/form spelling or scope")
	}
}

func TestLegacyStreamResponseScopes(t *testing.T) {
	const raw = "HTTP/1.1 204 All Fine\r\nSet-Cookie: shade=青; Path=/one; Secure; HttpOnly\r\n" +
		"X-Note: shade=green; Path=/other\r\nSet-Cookie: shade=; Path=/two; Secure\r\n\r\n"
	m := legacyStreamCase{plans.FlowResponse, 219, raw, "HTTP/1.1 204 Done\r\n\r\n"}
	x := m.invariant(t, legacyFlowPlan(t, 0))
	if x.status != 0 {
		t.Fatal("complete response", x.status)
	}
	m.fields(t, x, plans.FlowStatusCode, "204")
	m.fields(t, x, plans.FlowReason, "All Fine")
	m.fields(t, x, plans.FlowCookieName)
	m.fields(t, x, plans.FlowCookieValue)
	m.fields(t, x, plans.FlowHeaderValue, "shade=green; Path=/other")
	m.fields(t, x, plans.FlowSetCookieName, "shade", "shade")
	m.fields(t, x, plans.FlowSetCookieValue, "青", "")
	m.fields(t, x, plans.FlowAttributeName, "Path", "Secure", "HttpOnly", "Path", "Secure")
	m.fields(t, x, plans.FlowAttributeValue, "/one", "/two")
	for i, f := range x.fields {
		if f.hasItem {
			t.Fatalf("field %d acquired a request ledger", i)
		}
		switch f.id.Part {
		case plans.FlowSetCookieName, plans.FlowSetCookieValue, plans.FlowAttributeName, plans.FlowAttributeValue:
			if f.id.Property.Role != plans.HeaderSetCookie {
				t.Fatalf("field %d has wrong parent %+v", i, f.id)
			}
		}
	}
}
