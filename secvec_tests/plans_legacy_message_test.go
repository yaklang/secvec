package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Inputs from http_reader_test.go. The expected boundary is set by each
// fixture, independently of how many bytes the cursor says it consumed.
func TestLegacyMessageBoundary(t *testing.T) {
	const (
		request = "POST /catalog?a=b HTTP/1.1\r\n"
		reply   = "HTTP/1.1 200 OK\r\n"
		fixed   = "Content-Length: 5\r\n\r\n"
		chunked = "Transfer-Encoding: chunked\r\n\r\n"
		chunks  = "2\r\nab\r\n3\r\ncde\r\n0\r\nNotes: ok\r\n\r\n"
		next    = "GET / HTTP/1.1\r\n\r\n"
		partial = ragel.Invalid | ragel.Partial
		base    = 317
	)
	p := legacyFlowPlan(t, 0)
	for _, tc := range []struct {
		name                string
		kind                ragel.FlowKind
		message, rest, body string
		gap                 bool
		status              ragel.GrammarStatus
	}{
		{"fixed", plans.FlowRequest, request + fixed + "hello", next, "hello", false, 0},
		{"chunked", plans.FlowRequest, request + chunked + chunks, next, "abcde", true, 0},
		{"reply-chunked", plans.FlowResponse, reply + chunked + chunks, next, "abcde", true, 0},
		{"reply-until-eof", plans.FlowResponse, reply + "\r\nbody", "", "body", false, 0},
		{"no-content", plans.FlowResponse, "HTTP/1.1 204 OK\r\n\r\n", next, "", false, 0},
		{"spaced-status", plans.FlowResponse, "HTTP/1.1   204 No Content\r\n\r\n", next, "", false, 0},
		{"recovered-header", plans.FlowRequest, request + "Notes\r\n" + fixed + "hello", next, "hello", false, ragel.Invalid | ragel.Recovered},
		{"short-fixed", plans.FlowRequest, request + fixed + "ab", "", "ab", false, partial},
		{"short-chunk", plans.FlowRequest, request + chunked + "3\r\nab", "", "ab", false, partial},
		{"open-header", plans.FlowRequest, request + "Notes: open", "", "", false, partial},
		{"missing-end", plans.FlowRequest, request + "Notes: open\r\n", "", "", false, partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := []byte(tc.message + tc.rest)
			var c ragel.FlowCursor
			var fields legacyFields
			for cut := 0; cut <= len(wire); cut++ {
				fields = fields[:0]
				if err := c.Reset(p, tc.kind, base, &fields); err != nil {
					t.Fatal(err)
				}
				n, err := c.Feed(wire[:cut], false)
				if err != nil || n != min(cut, len(tc.message)) {
					t.Fatalf("cut %d: first feed used %d, err %v", cut, n, err)
				}
				if !c.Done() {
					k, err := c.Feed(wire[n:], true)
					if err != nil {
						t.Fatalf("cut %d: final feed: %v", cut, err)
					}
					n += k
				}
				if !c.Done() || n != len(tc.message) || c.Stats().WireBytes != n || string(wire[n:]) != tc.rest {
					t.Fatalf("cut %d: consumed %d, want %d, stats %+v", cut, n, len(tc.message), c.Stats())
				}
				if k, err := c.Feed(wire[n:], true); err == nil || k != 0 {
					t.Fatalf("cut %d: stale cursor consumed %d, err %v", cut, k, err)
				}
				count, width := 0, 0
				for i, f := range fields {
					v := f.facts
					if f.id.Input != tc.kind || f.id.Ordinal != i || v.RawStart < base || v.RawEnd > base+n || v.RawStart > v.RawEnd {
						t.Fatalf("cut %d: invalid field %+v, [%d,%d)", cut, f.id, v.RawStart, v.RawEnd)
					}
					if f.id.Part != plans.FlowBody {
						continue
					}
					count++
					width += v.Raw.Bytes
					if f.id.Discontinuous != tc.gap {
						t.Fatalf("cut %d: discontinuous=%v", cut, f.id.Discontinuous)
					}
					if tc.gap {
						start := base + len(tc.message) - len(chunks) + len("2\r\n")
						if v.RawStart != start || v.RawEnd != start+len("ab\r\n3\r\ncde") || v.Raw.ContainsByte('\r') || v.Raw.ContainsByte('\n') {
							t.Fatalf("cut %d: framing in entity or wrong envelope [%d,%d)", cut, v.RawStart, v.RawEnd)
						}
						for _, b := range []byte(tc.body) {
							if !v.Raw.ContainsByte(b) {
								t.Fatalf("cut %d: missing entity byte %q", cut, b)
							}
						}
					} else if string(wire[v.RawStart-base:v.RawEnd-base]) != tc.body {
						t.Fatalf("cut %d: incorrect entity [%d,%d)", cut, v.RawStart, v.RawEnd)
					}
				}
				if count > 1 || (count == 0) != (tc.body == "") || width != len(tc.body) ||
					c.Status()&tc.status != tc.status || tc.status == 0 && c.Status() != 0 {
					t.Fatalf("cut %d: status %d, body fields %d, bytes %d; want status %d, bytes %d", cut, c.Status(), count, width, tc.status, len(tc.body))
				}
			}
		})
	}
}

// The first byte of "blue" is tentatively retained as the first hex
// digit. Recovery must restore its actual position after the chunk header.
func TestLegacyMessageRecoveredEscape(t *testing.T) {
	const base = 31
	const prefix = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n3\r\ns=%\r\n5\r\n"
	raw := []byte(prefix + "blue!\r\n0\r\n\r\n")
	var c ragel.FlowCursor
	var fields legacyFields
	if err := c.Reset(legacyFlowPlan(t, 0), plans.FlowRequest, base, &fields); err != nil {
		t.Fatal(err)
	}
	var spans []ragel.GrammarSpan
	if err := c.ObserveGrammar(func(e ragel.GrammarEvent) {
		if e.Kind == ragel.GrammarIdentifier && e.Role == plans.FormValue && e.View == ragel.FormView {
			spans = append(spans, e.GrammarSpan)
		}
	}); err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		if n, err := c.Feed(raw[i:i+1], i+1 == len(raw)); n != 1 || err != nil {
			t.Fatalf("byte %d: used %d, err %v", i, n, err)
		}
	}
	if !c.Done() || len(fields) == 0 || c.Status()&ragel.Recovered == 0 {
		t.Fatalf("unfinished recovery: status %d fields %d", c.Status(), len(fields))
	}
	f := fields[len(fields)-1]
	if f.id.Part != plans.FlowFormValue || !f.id.Discontinuous || f.facts.Derived.Bytes != 6 || f.facts.Derived.Transform&ragel.Recovered == 0 {
		t.Fatalf("field %+v: derived bytes %d, transform status %d", f.id, f.facts.Derived.Bytes, f.facts.Derived.Transform)
	}
	const word = base + len(prefix)
	want := ragel.GrammarSpan{RawStart: word, RawEnd: word + 4, Start: 1, End: 5}
	if len(spans) != 1 || spans[0] != want {
		t.Fatalf("recovered identifier spans %+v, want %+v", spans, want)
	}
}

// An invalid size after a valid segment terminates that entity. The
// remainder after the bad size line has independent opaque provenance.
func TestLegacyMessageChunkRecovery(t *testing.T) {
	const base = 17
	const head = "POST /catalog HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n"
	const prefix = head + "a\r\ninvalid\r\n"
	raw := []byte(prefix + "text")
	p := legacyFlowPlan(t, 0)
	var c ragel.FlowCursor
	var fields legacyFields
	for cut := 0; cut <= len(raw); cut++ {
		fields = fields[:0]
		if err := c.Reset(p, plans.FlowRequest, base, &fields); err != nil {
			t.Fatal(err)
		}
		for i, part := range [][]byte{raw[:cut], raw[cut:]} {
			if n, err := c.Feed(part, i == 1); err != nil || n != len(part) {
				t.Fatalf("cut %d: consumed %d/%d, err %v", cut, n, len(part), err)
			}
		}
		const recovered = ragel.Invalid | ragel.Recovered
		if !c.Done() || c.Status()&recovered != recovered || c.Stats().WireBytes != len(raw) {
			t.Fatalf("cut %d: status %d, stats %+v", cut, c.Status(), c.Stats())
		}
		var body, opaque int
		for _, f := range fields {
			v := f.facts
			switch f.id.Part {
			case plans.FlowBody:
				body += v.Raw.Bytes
				if v.RawStart != base+len(head) || v.RawEnd != base+len(head)+1 || f.id.Discontinuous {
					t.Errorf("cut %d: entity [%d,%d), want only the byte before the malformed size", cut, v.RawStart, v.RawEnd)
				}
			case plans.FlowOpaque:
				opaque += v.Raw.Bytes
				if v.RawStart != base+len(prefix) || v.RawEnd != base+len(raw) || f.id.Discontinuous {
					t.Errorf("cut %d: opaque [%d,%d), want only final text", cut, v.RawStart, v.RawEnd)
				}
			}
		}
		if body != 1 || opaque != 4 {
			t.Fatalf("cut %d: entity %d, opaque %d bytes, want 1 and 4", cut, body, opaque)
		}
	}
}
