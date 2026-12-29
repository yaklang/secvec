package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	cookieplan "github.com/yaklang/secvec/plans/cookie"
)

// The physical cookie list records quotation at the value edges. Unlike
// the HTTP machine's quoted field production, it still records the raw ';'
// as a boundary. These are the byte offsets from cookie_plan_test.go with
// the declaration-specific orphan prefix omitted.
func TestLegacyCookiePhysicalSpans(t *testing.T) {
	raw := []byte(" A_A=ab%3Bcd%3D+== ;  ;q=\"hi\";\tmissing ; =no; a=; q=\"a;b\"; a \t= v\t  ;")
	type pair struct {
		start, equal, end                  int
		quoted, unbalanced, bad, duplicate bool
	}
	want := []pair{
		{1, 4, 18, false, false, false, false},
		{23, 24, 29, true, false, false, false},
		{31, -1, 38, false, false, true, false},
		{41, 41, 44, false, false, true, false},
		{46, 47, 48, false, false, false, false},
		{50, 51, 54, false, true, false, true},
		{55, -1, 57, false, false, true, false},
		{59, 62, 65, false, false, true, false},
	}
	for _, tc := range []struct {
		name string
		plan *ragel.ListProgram
	}{{"fields", cookieplan.Fields()}, {"screen", cookieplan.ScreenFields()}} {
		t.Run(tc.name, func(t *testing.T) {
			for cut := 0; cut <= len(raw); cut++ {
				var space [32]byte
				var names ragel.ListNameStore
				names.Reset(space[:])
				reader := tc.plan.Reader(&names)
				count := 0
				for i, part := range [][]byte{raw[:cut], nil, raw[cut:]} {
					for {
						var e ragel.ListEvent
						n, ok := reader.Next(part, i == 2, false, &e)
						if n < 0 || n > len(part) || !ok && n != len(part) {
							t.Fatalf("cut %d: consumed %d/%d", cut, n, len(part))
						}
						if !ok {
							break
						}
						got := pair{e.Start, e.Equal, e.End, e.Quoted, e.Unbalanced, e.BadName, e.Duplicate}
						if count >= len(want) || got != want[count] || e.First != (count == 0) || e.DuplicateUnknown {
							t.Fatalf("cut %d, item %d: %+v, first %v, unknown %v", cut, count, got, e.First, e.DuplicateUnknown)
						}
						if e.Equal < 0 && e.NameKnown || e.Equal >= 0 && e.FragmentWords|e.FragmentFacts != 0 {
							t.Fatalf("cut %d: provisional facts leaked on item %d", cut, count)
						}
						count++
						part = part[n:]
					}
				}
				if count != len(want) {
					t.Fatalf("cut %d: committed %d/%d items", cut, count, len(want))
				}
			}
		})
	}
}

// A consumer may stop after one item. Closing still commits the physical
// line, including any unobserved NUL, without eating the next header.
func TestLegacyCookieCloseEarly(t *testing.T) {
	const start = "GET / HTTP/1.1\r\n"
	const next = "Note: next\r\n\r\n"
	for _, tc := range []struct {
		name, value, ending, suffix string
		nul                         bool
		status                      ragel.GrammarStatus
	}{
		{"crlf", "x=one; y=two; z=three", "\r\n", next, false, 0},
		{"nul", "x=one; y=\x00", "\r\n", next, true, ragel.Invalid | ragel.Recovered},
		{"bare-lf", "x=one; y=two", "\n", next, false, ragel.Invalid | ragel.Recovered},
		{"eof", "x=one; y=two", "", "", false, ragel.Partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prefix = "CoOkIe:  "
			text := prefix + tc.value + " \t"
			raw := []byte(start + text + tc.ending + tc.suffix)
			var h plans.Head
			var row plans.StartLine
			var key ragel.PropertyLine
			var ctl plans.Control
			var c ragel.ListCursor
			c.Reset(cookieplan.ScreenFields())
			var buf [32]byte
			run := func() {
				_, b := h.SplitStart(plans.RequestHead(), raw, &row)
				line, rest, lower := h.OpenHeader(b, buf[:], true, &key, &ctl, &c)
				if !c.Active() || line != nil || rest != nil || lower != nil || key.Role != plans.HeaderCookie || h.Next != len(start) {
					t.Fatalf("list ownership missing: key %+v, next %d", key, h.Next)
				}
				var e ragel.ListEvent
				if !c.Next(&e, nil, false) || e.Start != 2 || e.Equal != 3 || e.End != 7 {
					t.Fatalf("first item [%d,%d), equal %d", e.Start, e.End, e.Equal)
				}
				line, rest = h.CloseCookie(b, &key, &c)
				if c.Active() || string(line) != text || string(rest) != tc.suffix || (rest == nil) != (tc.ending == "") ||
					string(key.Value(line)) != tc.value || key.HasNUL != tc.nul || h.Next != len(raw)-len(tc.suffix) || h.Status != tc.status {
					t.Fatalf("close: key %+v, next %d, status %d, rest %q", key, h.Next, h.Status, rest)
				}
				if tc.suffix != "" {
					line, rest, _ = h.OpenHeader(rest, buf[:], false, &key, &ctl, &c)
					if c.Active() || string(key.Value(line)) != "next" || string(rest) != "\r\n" {
						t.Fatal("list cursor crossed into next field")
					}
				}
			}
			if n := testing.AllocsPerRun(32, run); n != 0 {
				t.Fatalf("early close allocated %g times", n)
			}
		})
	}
}
