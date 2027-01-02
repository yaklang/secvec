package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Subscribe to the public productions without a model or a private protocol
// parser. Several ports (notably trailers) can share a projection.
func legacyFlowPlan(t *testing.T, maxNameBytes int) *ragel.FlowPlan {
	t.Helper()
	s := ragel.FlowSchema{Sources: plans.Sources()}
	seen := make(map[ragel.FlowPart]bool)
	for i, src := range s.Sources {
		if src.Kind == plans.FlowRequest || src.Kind == plans.FlowCookie {
			s.Sources[i].MaxNameBytes = maxNameBytes
		}
		for _, port := range src.Bindings {
			if !seen[port.Part] {
				s.Bindings = append(s.Bindings, ragel.FlowBinding{Part: port.Part, Role: port.Role})
				seen[port.Part] = true
			}
		}
	}
	p, err := ragel.CompileFlow(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type legacyField struct {
	id    ragel.FlowIdentity
	facts ragel.FieldFacts
}

type legacyFields []legacyField

func (s *legacyFields) CommitField(o ragel.FlowOutput) {
	*s = append(*s, legacyField{o.Identity(), o.Facts()})
}

// The value span excludes outer whitespace, even when the last whitespace
// and the line ending are delivered separately (flow_http_test.go).
func TestLegacyFlowHeaderValueSpan(t *testing.T) {
	const prefix = "GET / HTTP/1.1\r\nOther:  "
	const value = "blue sky"
	const base = 31
	packet := []byte(prefix + value + "   \r\n\r\n")
	p := legacyFlowPlan(t, 0)
	var c ragel.FlowCursor
	var fields legacyFields
	for cut := 0; cut <= len(packet); cut++ {
		fields = fields[:0]
		if err := c.Reset(p, plans.FlowRequest, base, &fields); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Feed(packet[:cut], false); err != nil || n != cut {
			t.Fatalf("cut %d: prefix consumed %d, err %v", cut, n, err)
		}
		if n, err := c.Feed(packet[cut:], true); err != nil || n != len(packet)-cut || !c.Done() || c.Status() != 0 {
			t.Fatalf("cut %d: suffix consumed %d, status %d, err %v", cut, n, c.Status(), err)
		}
		var count int
		for _, f := range fields {
			if f.id.Part != plans.FlowHeaderValue {
				continue
			}
			count++
			const start = base + len(prefix)
			if v := f.facts; v.RawStart != start || v.RawEnd != start+len(value) || v.Raw.Bytes != len(value) {
				t.Fatalf("cut %d: value [%d,%d), %d bytes, want [%d,%d), %d bytes", cut, v.RawStart, v.RawEnd, v.Raw.Bytes, start, start+len(value), len(value))
			}
		}
		if count != 1 {
			t.Fatalf("cut %d: got %d header values, want 1", cut, count)
		}
	}
}

// A list subscription commits only at the end of a pair or a bare item.
// Keep snapshots, never the borrowed FlowOutput or a reference to a chunk.
type legacyItems struct {
	items [8]ragel.ListEvent
	ids   [8]ragel.FlowIdentity
	n     int
}

func (s *legacyItems) CommitField(o ragel.FlowOutput) {
	if item, ok := o.Item(); ok {
		if s.n < len(s.items) {
			s.items[s.n], s.ids[s.n] = item, o.Identity()
		}
		s.n++
	}
}

func TestLegacyFlowCookieLedger(t *testing.T) {
	const base = 7
	packet := []byte("GET / HTTP/1.1\r\nCookie: n=20\r\nOther: n=1\r\nCookie: n=30; N=49; xyz=1\r\n\r\n")
	// The first n and N fit. The repeated n consumes no additional space.
	p := legacyFlowPlan(t, 3)
	var c ragel.FlowCursor
	var sink legacyItems
	run := func() {
		sink.n = 0
		if err := c.Reset(p, plans.FlowRequest, base, &sink); err != nil {
			t.Fatal(err)
		}
		for i := range packet {
			if n, err := c.Feed(packet[i:i+1], i+1 == len(packet)); n != 1 || err != nil {
				t.Fatalf("byte %d: consumed %d, err %v", i, n, err)
			}
		}
		if !c.Done() || sink.n != 4 || c.Stats().WireBytes != len(packet) {
			t.Fatalf("done %v, items %d, stats %+v", c.Done(), sink.n, c.Stats())
		}
	}
	run()
	for i, pair := range []string{"n=20", "n=30", "N=49", "xyz=1"} {
		e, id := sink.items[i], sink.ids[i]
		if e.Start < base || e.End > base+len(packet) || e.End-e.Start != len(pair) ||
			string(packet[e.Start-base:e.End-base]) != pair || e.Equal != e.Start+strings.IndexByte(pair, '=') {
			t.Errorf("item %d: span [%d,%d), equal %d", i, e.Start, e.End, e.Equal)
		}
		if e.Duplicate != (i == 1) || e.DuplicateUnknown != (i == 3) {
			t.Errorf("item %d: duplicate %v, unknown %v", i, e.Duplicate, e.DuplicateUnknown)
		}
		if id.Input != plans.FlowRequest || id.Part != plans.FlowCookieValue || id.Property.Role != plans.HeaderCookie {
			t.Errorf("item %d: lost enclosing Cookie identity: %+v", i, id)
		}
	}
	if sink.items[3].Status&ragel.Overflow == 0 || c.Status()&ragel.Overflow == 0 {
		t.Errorf("name budget must surface on both item and message: item %d, message %d", sink.items[3].Status, c.Status())
	}
	if n := testing.AllocsPerRun(32, run); n != 0 {
		t.Errorf("reused byte-wise request allocated %g times", n)
	}
	sink.n = 0
	reply := []byte("HTTP/1.1 204 Empty\r\nSet-Cookie: n=2\r\n\r\n")
	if err := c.Reset(p, plans.FlowResponse, base+len(packet), &sink); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Feed(reply, true); err != nil || n != len(reply) || !c.Done() || sink.n != 0 || c.Status() != 0 {
		t.Fatalf("request state leaked into response: used %d, items %d, status %d, err %v", n, sink.n, c.Status(), err)
	}
}

func TestLegacyFlowStandaloneCookie(t *testing.T) {
	const base = 23
	raw := []byte("a=b; a=; plain; Name=abc%34; KEY=a=\"bb\"; c=hello there")
	want := []string{"a=b", "a=", "plain", "Name=abc%34", "KEY=a=\"bb\"", "c=hello there"}
	p := legacyFlowPlan(t, 0)
	var c ragel.FlowCursor
	var sink legacyItems
	for cut := 0; cut <= len(raw); cut++ {
		sink.n = 0
		if err := c.Reset(p, plans.FlowCookie, base, &sink); err != nil {
			t.Fatal(err)
		}
		for i, part := range [][]byte{raw[:cut], nil, raw[cut:]} {
			if n, err := c.Feed(part, i == 2); err != nil || n != len(part) {
				t.Fatalf("cut %d part %d: consumed %d/%d, err %v", cut, i, n, len(part), err)
			}
		}
		if !c.Done() || sink.n != len(want) || c.Stats().WireBytes != len(raw) {
			t.Fatalf("cut %d: got %d items, stats %+v", cut, sink.n, c.Stats())
		}
		at := base
		for i, text := range want {
			e, id := sink.items[i], sink.ids[i]
			equal, part := strings.IndexByte(text, '='), plans.FlowCookieValue
			if equal >= 0 {
				equal += at
			} else {
				part = plans.FlowCookieName
			}
			if id.Part != part || id.Input != plans.FlowCookie || id.Bare != (equal < 0) || id.Property.Role != 0 ||
				e.Start != at || e.End != at+len(text) || e.Equal != equal || e.First != (i == 0) || e.Duplicate != (i == 1) {
				t.Fatalf("cut %d item %d: %+v, span [%d,%d), equal %d, first %v, duplicate %v", cut, i, id, e.Start, e.End, e.Equal, e.First, e.Duplicate)
			}
			at += len(text) + len("; ")
		}
	}
}

func TestLegacyFlowRequestThenResponse(t *testing.T) {
	const request = "GET /list?n=2 HTTP/1.1\r\nCookie: n=23\r\n\r\n"
	const reply = "HTTP/1.1 200 OK\r\nSet-Cookie: mode=clean; Secure\r\nContent-Length: 2\r\n\r\nok"
	const base = 23
	p := legacyFlowPlan(t, 0)
	var c ragel.FlowCursor
	both := []byte(request + reply)
	req, resp := make(legacyFields, 0, 8), make(legacyFields, 0, 10)
	run := func() {
		req = req[:0]
		resp = resp[:0]
		if err := c.Reset(p, plans.FlowRequest, base, &req); err != nil {
			t.Fatal(err)
		}
		n, err := c.Feed(both, true)
		if n != len(request) || err != nil || !c.Done() || c.Status() != 0 || c.Stats().WireBytes != n || len(req) != 8 {
			t.Fatalf("request: %d bytes, %d fields, status %d, err %v", n, len(req), c.Status(), err)
		}
		if err := c.Reset(p, plans.FlowResponse, base+n, &resp); err != nil {
			t.Fatal(err)
		}
		m, err := c.Feed(both[n:], true)
		if m != len(reply) || err != nil || !c.Done() || c.Status() != 0 || c.Stats().WireBytes != m || len(resp) != 10 {
			t.Fatalf("response: %d bytes, %d fields, status %d, err %v", m, len(resp), c.Status(), err)
		}
	}
	if n := testing.AllocsPerRun(32, run); n != 0 {
		t.Errorf("request/response cursor reuse allocated %g times", n)
	}
	for _, tc := range []struct {
		fields legacyFields
		at     int
		part   ragel.FlowPart
		text   string
		role   ragel.Role
	}{
		{req, 6, plans.FlowCookieName, "n", plans.HeaderCookie},
		{req, 7, plans.FlowCookieValue, "23", plans.HeaderCookie},
		{resp, 1, plans.FlowStatusCode, "200", 0},
		{resp, 2, plans.FlowReason, "OK", 0},
		{resp, 4, plans.FlowSetCookieName, "mode", plans.HeaderSetCookie},
		{resp, 5, plans.FlowSetCookieValue, "clean", plans.HeaderSetCookie},
		{resp, 6, plans.FlowAttributeName, "Secure", plans.HeaderSetCookie},
		{resp, 8, plans.FlowHeaderValue, "2", plans.HeaderContentLength},
		{resp, 9, plans.FlowBody, "ok", 0},
	} {
		f := tc.fields[tc.at]
		a, b := f.facts.RawStart-base, f.facts.RawEnd-base
		if f.id.Part != tc.part || f.id.Property.Role != tc.role || a < 0 || b < a || b > len(both) || string(both[a:b]) != tc.text {
			t.Errorf("field %d (%q): identity %+v, span [%d,%d), want part %d, enclosing role %d", tc.at, tc.text, f.id, a, b, tc.part, tc.role)
		}
	}
}

// The list reducer reports a malformed fragment at its own boundary. The
// enclosing input keeps that status even if the next item is well formed.
func TestLegacyFlowCookieRecovery(t *testing.T) {
	const recovered = ragel.Invalid | ragel.Recovered
	raw := []byte("plain; k=q")
	var c ragel.FlowCursor
	var sink legacyItems
	if err := c.Reset(legacyFlowPlan(t, 0), plans.FlowCookie, 0, &sink); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Feed(raw, true); n != len(raw) || err != nil || !c.Done() || sink.n != 2 {
		t.Fatalf("used %d, items %d, err %v", n, sink.n, err)
	}
	if !sink.ids[0].Bare || sink.items[0].Status&recovered != recovered || sink.items[1].Status != 0 ||
		sink.items[1].Start != len("plain; ") || c.Status()&recovered != recovered {
		t.Fatalf("bare %t, item statuses %d and %d, next start %d, message status %d",
			sink.ids[0].Bare, sink.items[0].Status, sink.items[1].Status, sink.items[1].Start, c.Status())
	}
}
