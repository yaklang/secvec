package secvec_tests

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Each interval is a run of actual entity bytes, relative to the message.
// A projected field may span multiple runs. Framing between them contributes
// to its source envelope but never to its content or byte count.
type legacyStreamRun struct{ start, end int }

func (m legacyStreamCase) plainBody(t *testing.T, x legacyStreamTrace, runs ...legacyStreamRun) {
	t.Helper()
	owned := make([]bool, len(m.message))
	for _, r := range runs {
		for i := r.start; i < r.end; i++ {
			owned[i] = true
		}
	}
	for _, field := range x.fields {
		if field.id.Part != plans.FlowBody {
			continue
		}
		f := field.facts
		a, b := f.RawStart-m.base, f.RawEnd-m.base
		var present [256]bool
		width := 0
		for _, r := range runs {
			for i := max(r.start, a); i < min(r.end, b); i++ {
				if !owned[i] {
					t.Fatalf("body byte %d assigned twice", i)
				}
				owned[i] = false
				present[m.message[i]] = true
				width++
			}
		}
		if width != f.Raw.Bytes || field.id.Discontinuous != (width != b-a) {
			t.Fatalf("body envelope [%d,%d) width %d, expected %d, discontinuous %t", a, b, f.Raw.Bytes, width, field.id.Discontinuous)
		}
		for i, want := range present {
			if f.Raw.ContainsByte(byte(i)) != want {
				t.Fatalf("body [%d,%d) byte %02x membership, want %t", a, b, i, want)
			}
		}
	}
	for pos, left := range owned {
		if left {
			t.Fatalf("entity byte %d never committed", pos)
		}
	}
}

func TestLegacyStreamLengthBoundaries(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	const next = "GET /next HTTP/1.1\r\n\r\n"
	for _, dir := range []struct {
		name, start string
		kind        ragel.FlowKind
	}{
		{"request", "POST /memo HTTP/1.1\r\n", plans.FlowRequest},
		{"response", "HTTP/1.1 200 OK\r\n", plans.FlowResponse},
	} {
		for _, body := range []string{"", "x", "\r\n", "青色!", "01234567", "012345678", strings.Repeat("a", 15), strings.Repeat("b", 16), strings.Repeat("c", 17), "line 1\r\n\r\nline 2\x00"} {
			t.Run(fmt.Sprintf("%s/%d", dir.name, len(body)), func(t *testing.T) {
				head := dir.start + fmt.Sprintf("Content-Type: text/plain\r\nContent-Length: %d\r\n\r\n", len(body))
				m := legacyStreamCase{dir.kind, 61, head + body, next}
				x := m.invariant(t, p)
				if x.status != 0 {
					t.Fatalf("valid %d-byte entity: status %d", len(body), x.status)
				}
				m.plainBody(t, x, legacyStreamRun{len(head), len(m.message)})
				m.fields(t, x, plans.FlowHeaderValue, "text/plain", fmt.Sprint(len(body)))
			})
		}
		const body = "ab蓝xy"
		for n := 0; n < len(body); n++ {
			t.Run(fmt.Sprintf("%s/short-%d", dir.name, n), func(t *testing.T) {
				head := dir.start + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body))
				m := legacyStreamCase{dir.kind, 73, head + body[:n], ""}
				x := m.invariant(t, p)
				const incomplete = ragel.Invalid | ragel.Partial
				if x.status&incomplete != incomplete {
					t.Fatalf("short entity %d/%d: status %d", n, len(body), x.status)
				}
				m.plainBody(t, x, legacyStreamRun{len(head), len(m.message)})
			})
		}
	}
}

func TestLegacyStreamCloseAndBodyless(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	const header = "HTTP/1.1 200 OK\r\nX-Note: body\r\n\r\n"
	const next = "HTTP/1.1 204 Done\r\n\r\n"
	for _, tc := range []struct{ name, head, body, rest string }{
		{"close", header, "轻舟\r\nlast", ""},
		{"no-content", "HTTP/1.1 204 No Content\r\nX-Note: body\r\n\r\n", "", next},
		{"not-modified", "HTTP/1.1 304 Not Modified\r\nX-Note: body\r\n\r\n", "", next},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := legacyStreamCase{plans.FlowResponse, 17, tc.head + tc.body, tc.rest}
			x := m.invariant(t, p)
			if x.status != 0 {
				t.Fatal("status", x.status)
			}
			m.plainBody(t, x, legacyStreamRun{len(tc.head), len(m.message)})
		})
	}
}

func TestLegacyStreamChunkedOctets(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	const text = "茶"
	for _, tc := range []struct {
		name, start string
		kind        ragel.FlowKind
	}{
		{"request", "POST /note HTTP/1.1\r\n", plans.FlowRequest},
		{"response", "HTTP/1.1 200 OK\r\n", plans.FlowResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.start + "Transfer-Encoding: chunked\r\n\r\n"
			var runs []legacyStreamRun
			for _, chunk := range []string{"A", text[:1], text[1:] + "b", "D"} {
				msg += fmt.Sprintf("%x;ok\r\n", len(chunk))
				runs = append(runs, legacyStreamRun{len(msg), len(msg) + len(chunk)})
				msg += chunk + "\r\n"
			}
			m := legacyStreamCase{tc.kind, 53, msg + "0\r\nCheck: clear\r\n\r\n", "GET /after HTTP/1.1\r\n\r\n"}
			x := m.invariant(t, p)
			if x.status != 0 {
				t.Fatal("valid chunk sequence", x.status)
			}
			m.plainBody(t, x, runs...)
			m.fields(t, x, plans.FlowCookieName)
			m.fields(t, x, plans.FlowSetCookieName)
		})
	}
}

func TestLegacyStreamChunkedFormOrigins(t *testing.T) {
	const head = "POST /notes HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
	p := legacyFlowPlan(t, 0)
	for _, split := range []int{1, 2} {
		t.Run(fmt.Sprint(split), func(t *testing.T) {
			left := "x=bl" + "%75"[:split]
			right := "%75"[split:] + "e&y=%E8%8C%B6&z=te+a"
			prefix := head + fmt.Sprintf("%x\r\n", len(left))
			middle := prefix + left + fmt.Sprintf("\r\n%x\r\n", len(right))
			m := legacyStreamCase{plans.FlowRequest, 47, middle + right + "\r\n0\r\n\r\n", "GET / HTTP/1.1\r\n\r\n"}
			x := m.invariant(t, p)
			if x.status != 0 {
				t.Fatal("valid split escape", x.status)
			}
			m.fields(t, x, plans.FlowFormName, "x", "y", "z")
			start, end := m.base+len(prefix)+len("x="), m.base+len(middle)+len("%75"[split:]+"e")
			seen := 0
			for _, f := range x.fields {
				if f.id.Part != plans.FlowFormValue {
					continue
				}
				v := f.facts
				if v.Derived.View != ragel.FormView || v.Derived.Transform&ragel.Recovered != 0 {
					t.Fatalf("form %d: view %d transform %d", seen, v.Derived.View, v.Derived.Transform)
				}
				switch seen {
				case 0:
					if !f.id.Discontinuous || v.RawStart != start || v.RawEnd != end || v.Raw.Bytes != len("bl%75e") || v.Derived.Bytes != 4 ||
						!v.Derived.ContainsByte('u') || v.Derived.ContainsByte('%') || v.Raw.ContainsByte('\r') {
						t.Fatalf("split escape [%d,%d) bytes %d/%d", v.RawStart, v.RawEnd, v.Raw.Bytes, v.Derived.Bytes)
					}
				case 1:
					if f.id.Discontinuous || v.RawStart != end+len("&y=") || v.Raw.Bytes != 9 || v.Derived.Bytes != len("茶") {
						t.Fatal("non-ASCII form origin")
					}
				case 2:
					if f.id.Discontinuous || v.RawStart != end+len("&y=%E8%8C%B6&z=") || !v.Derived.ContainsByte(' ') || v.Derived.ContainsByte('+') {
						t.Fatal("following form boundary")
					}
				}
				seen++
			}
			if seen != 3 {
				t.Fatal("form values", seen)
			}
			var spans []ragel.GrammarSpan
			for _, e := range x.events {
				if e.Kind == ragel.GrammarIdentifier && e.Role == plans.FormValue && e.View == ragel.FormView && e.RawStart == start {
					spans = append(spans, e.GrammarSpan)
				}
			}
			if len(spans) != 1 || spans[0] != (ragel.GrammarSpan{RawStart: start, RawEnd: end, End: 4}) {
				t.Fatalf("identifier provenance: %+v", spans)
			}
		})
	}
}
