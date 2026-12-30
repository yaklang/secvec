package secvec_tests

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// This is solely an offline reference. The candidate is never given a
// second input after the framing cursor has committed a field.
func TestTextFieldFacts(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		kind                     ragel.FlowKind
		part                     ragel.FlowPart
		wire, physical, semantic string
	}{
		{"query_name", plans.FlowQuery, plans.FlowQueryName, "unit%20cost=42", "unit%20cost", "unit cost"},
		{"query_expr", plans.FlowQuery, plans.FlowQueryValue, "name=price%28units%2C3%29", "price%28units%2C3%29", "price(units,3)"},
		{"query_plus", plans.FlowQuery, plans.FlowQueryValue, "a%2Bb=Q%26A+7", "Q%26A+7", "Q&A+7"},
		{"query_literal", plans.FlowQuery, plans.FlowQueryValue, "x=red%253Drose", "red%253Drose", "red%3Drose"},
		{"form", plans.FlowForm, plans.FlowFormValue, "a=one+cup+%2B+tea", "one+cup+%2B+tea", "one cup + tea"},
		{"form_key", plans.FlowForm, plans.FlowFormName, "a+b%26c=x", "a+b%26c", "a b&c"},
		{"cookie", plans.FlowCookie, plans.FlowCookieValue, "setting=A+B-19.2", "A+B-19.2", "A+B-19.2"},
		{"request", plans.FlowRequest, plans.FlowCookieValue, "GET / HTTP/1.1\r\nCookie: name=smoke.gray_248\r\n\r\n", "smoke.gray_248", "smoke.gray_248"},
		{"json", plans.FlowRequest, plans.FlowJSONString, "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"note\":\"red\\u0020blue\"}", "red\\u0020blue", "red blue"},
		{"encoded_cookie", plans.FlowCookie, plans.FlowCookieValue, "token=part%20two", "part%20two", "part two"},
		{"response", plans.FlowResponse, plans.FlowSetCookieValue, "HTTP/1.1 200 OK\r\nSet-Cookie: theme=dark.v2; Path=/\r\n\r\n", "dark.v2", "dark.v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := sv.CompileTextFields(tc.part)
			if err != nil {
				t.Fatal(err)
			}
			var session, solo sv.FieldSession
			var want sv.FieldResult
			if err := solo.ResetPayloadFacts(0, func(f sv.FieldResult) { want = f }); err != nil {
				t.Fatal(err)
			}
			if _, err := solo.Feed([]byte(tc.semantic), true); err != nil {
				t.Fatal(err)
			}
			gold, ok := want.Vector4x()
			if !ok {
				t.Fatal("no reference", want.State)
			}
			off := strings.Index(tc.wire, tc.physical)
			for _, step := range []int{len(tc.wire), 1, 3, 7} {
				var got sv.FieldResult
				var saved sv.PayloadObservation
				var content sv.ContentObservation
				fields, events := 0, 0
				emit := func(f sv.FieldResult) {
					if f.Identity.Part == tc.part {
						fields++
						got = f
					}
				}
				if err := session.ResetTextFacts(plan, tc.kind, 107, emit); err != nil {
					t.Fatal(err)
				}
				if err := session.ObserveActions(func(f sv.FieldActionFacts) {
					events++
					if f.Identity.Part != tc.part || !saved.Capture(f) || !f.HasSource || !content.Capture(f.Source, sv.ContentDecodeLimit) {
						t.Fatalf("capture part=%d state=%d status=%d bytes=%d", f.Identity.Part, f.State, f.Actions.Status(), f.Actions.Statistics().BytesTotal)
					}
				}); err != nil {
					t.Fatal(err)
				}
				data := []byte(tc.wire)
				for len(data) > 0 {
					take := min(len(data), step)
					n, err := session.Feed(data[:take], take == len(data))
					if err != nil || n != take {
						t.Fatal(n, err)
					}
					clear(data[:take])
					data = data[take:]
				}
				cov := session.Coverage()
				if events != 1 || fields != 1 || got.Facts.RawStart != 107+off || got.Facts.RawEnd != 107+off+len(tc.physical) || !cov.Done || cov.Flow.ActionStarts != 1 || cov.Flow.ActionBytes != len(tc.semantic) || cov.Flow.Dropped != 0 {
					t.Fatalf("step=%d fields=%d actions=%d range=%d..%d flow=%+v", step, fields, events, got.Facts.RawStart, got.Facts.RawEnd, cov.Flow)
				}
				if err := session.Reset(plans.FlowPayload, 0, func(sv.FieldResult) {}); err != nil {
					t.Fatal(err)
				}
				session.Feed([]byte("other message"), true)
				a, b, spelling, ready := saved.Origin()
				if !ready || a != 107+off || b != a+len(tc.physical) || spelling.SourceWidth != len(tc.semantic) {
					t.Fatal("origin", a, b, spelling)
				}
				actual, ok := got.Vector4x()
				detached, ready := saved.Vector4x()
				if !ok || !ready || actual != gold || detached != gold {
					for j := range gold {
						if gold[j] != actual[j] || gold[j] != detached[j] {
							t.Fatalf("state=%v ok=%v ready=%v d%d live=%v detached=%v want=%v", got.State, ok, ready, j, actual[j], detached[j], gold[j])
						}
					}
					t.Fatalf("unavailable ready=%v ok=%v", ready, ok)
				}
			}
		})
	}
}

func TestTextFieldScope(t *testing.T) {
	for _, part := range []ragel.FlowPart{ragel.FlowContent, plans.FlowHeaderValue, plans.FlowAttributeName, plans.FlowOpaque, 255} {
		if _, err := sv.CompileTextFields(part); err == nil {
			t.Fatal("invalid role", part)
		}
	}
	p, err := sv.CompileTextFields(plans.FlowQueryValue, plans.FlowQueryValue)
	if err != nil {
		t.Fatal(err)
	}
	var session sv.FieldSession
	var prior sv.FieldActionFacts
	var snapshots []sv.PayloadObservation
	var rows []sv.FieldResult
	init := func() {
		if err := session.ResetTextFacts(p, plans.FlowQuery, 11, func(f sv.FieldResult) { rows = append(rows, f) }); err != nil {
			t.Fatal(err)
		}
		if err := session.ObserveActions(func(f sv.FieldActionFacts) {
			if f.Identity.Part != plans.FlowQueryValue {
				t.Fatal("unexpected plan", f.Identity)
			}
			prior = f
			var s sv.PayloadObservation
			ok := s.Capture(f)
			if ok != (f.State == sv.FieldReady) {
				t.Fatal("capture not tied to readiness", f.State)
			}
			if ok {
				a, b, valid := f.ActionRawSpan(1, 2)
				if !valid || a != f.Start+1 || b != f.Start+4 {
					t.Fatal("raw span", a, b, f.Start, f.End)
				}
				snapshots = append(snapshots, s)
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{"a=r%65d&b=&c=g%6Fld", "a=%4&b&c=g%6Fld", "d=r%65d"} {
		rows, snapshots = rows[:0], snapshots[:0]
		init()
		b := []byte(query)
		n, err := session.Feed(b, true)
		clear(b)
		cov := session.Coverage()
		if n != len(b) || err != nil || !cov.Done {
			t.Fatal(n, err, cov)
		}
		var copy sv.PayloadObservation
		if copy.Capture(prior) {
			t.Fatal("expired observation still usable")
		}
		if _, _, valid := prior.ActionRawSpan(1, 2); valid {
			t.Fatal("expired coordinates")
		}
		if query[0] == 'd' {
			if len(snapshots) != 1 || cov.Status != 0 || cov.Flow.ActionStarts != 1 || cov.Flow.ActionBytes != 3 {
				t.Fatal("stale computation", cov)
			}
		} else if strings.Contains(query, "%4") {
			if len(snapshots) != 1 || rows[1].State != sv.FieldIncomplete || cov.Status&ragel.Invalid == 0 {
				t.Fatal("invalid field published", cov)
			}
		} else if len(snapshots) != 2 || len(rows) != 6 || rows[3].State != sv.FieldEmpty || cov.Status != 0 || cov.Flow.ActionStarts != 2 || cov.Flow.ActionBytes != 7 {
			t.Fatal("empty handling", cov)
		}
	}
}

func TestTextFieldFactsReuse(t *testing.T) {
	p, err := sv.CompileTextFields(plans.FlowFormValue)
	if err != nil {
		t.Fatal(err)
	}
	var session sv.FieldSession
	var captured sv.PayloadObservation
	n := 0
	emit := func(r sv.FieldResult) {
		if r.Identity.Part == plans.FlowFormValue {
			n++
		}
	}
	take := func(f sv.FieldActionFacts) {
		if !captured.Capture(f) {
			t.Fatal("unavailable")
		}
	}
	data := []byte("k=red+blue+%2B+green&k=paper%2Fwhite")
	if alloc := testing.AllocsPerRun(20, func() {
		if err := session.ResetTextFacts(p, plans.FlowForm, 0, emit); err != nil {
			t.Fatal(err)
		}
		if err := session.ObserveActions(take); err != nil {
			t.Fatal(err)
		}
		if _, err := session.Feed(data, true); err != nil {
			t.Fatal(err)
		}
	}); alloc != 0 || n < 40 {
		t.Fatal("warm allocations or missing field", alloc, n)
	}
}

func TestTextFieldProjectionBoundaries(t *testing.T) {
	p, err := sv.CompileTextFields(plans.FlowQueryValue)
	if err != nil {
		t.Fatal(err)
	}
	var session, reference sv.FieldSession
	for _, width := range []int{47, 48, 127, 319, 320, 512, 640, 1024, 2047, 2048, 2049, 8192, 16387} {
		suffix := strings.Repeat("q", width-len("January report 01;  ")-len("; ledger(end)")) + "; ledger(end)"
		wire := []byte("entry=January%20report%2001%3B%20%20" + suffix)
		logical := []byte("January report 01;  " + suffix)
		var actual sv.PayloadObservation
		var ref sv.FieldResult
		if err := reference.ResetPayloadFacts(0, func(f sv.FieldResult) { ref = f }); err != nil {
			t.Fatal(err)
		}
		if _, err := reference.Feed(logical, true); err != nil {
			t.Fatal(err)
		}
		gold, ok := ref.Vector4x()
		if !ok {
			t.Fatal(width, ref.State)
		}
		if err := session.ResetTextFacts(p, plans.FlowQuery, 0, func(sv.FieldResult) {}); err != nil {
			t.Fatal(err)
		}
		if err := session.ObserveActions(func(f sv.FieldActionFacts) {
			if !actual.Capture(f) {
				t.Fatal(width, f.State, f.Missing)
			}
		}); err != nil {
			t.Fatal(err)
		}
		for len(wire) != 0 {
			take := min(len(wire), 11)
			if n, err := session.Feed(wire[:take], take == len(wire)); n != take || err != nil {
				t.Fatal(n, err)
			}
			clear(wire[:take])
			wire = wire[take:]
		}
		got, ready := actual.Vector4x()
		if !ready || got != gold {
			t.Fatal("reduced field", width, ready)
		}
	}
}

func TestTextFieldChunkedCoordinates(t *testing.T) {
	p, err := sv.CompileTextFields(plans.FlowFormValue)
	if err != nil {
		t.Fatal(err)
	}
	const body = "key=ice%20cream+cup"
	const head = "POST /list HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n"
	want := sv.EmbedPayload4xString("ice cream cup")
	var s sv.FieldSession
	for cut := 1; cut < len(body); cut++ {
		prefix := fmt.Sprintf("%x\r\n", cut)
		mid := fmt.Sprintf("\r\n%x\r\n", len(body)-cut)
		wire := head + prefix + body[:cut] + mid + body[cut:] + "\r\n0\r\n\r\n"
		rawStart := func(i int) int {
			pos := 77 + len(head) + len(prefix) + i
			if cut <= i {
				pos += len(mid)
			}
			return pos
		}
		var saved sv.PayloadObservation
		var field sv.FieldResult
		if err := s.ResetTextFacts(p, plans.FlowRequest, 77, func(r sv.FieldResult) {
			if r.Identity.Part == plans.FlowFormValue {
				field = r
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.ObserveActions(func(a sv.FieldActionFacts) {
			if !saved.Capture(a) {
				t.Fatalf("cut %d state %d status %v", cut, a.State, a.Actions.Status())
			}
			for _, span := range [][4]int{{0, 3, 4, 7}, {3, 4, 7, 10}, {4, 9, 10, 15}, {9, 10, 15, 16}, {10, 13, 16, 19}} {
				left, right, ok := a.ActionRawSpan(span[0], span[1])
				if !ok || left != rawStart(span[2]) || right != rawStart(span[3]-1)+1 {
					t.Fatalf("cut %d expected [%d,%d) got [%d,%d) ok=%v", cut, rawStart(span[2]), rawStart(span[3]-1)+1, left, right, ok)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(wire); i++ {
			b := []byte{wire[i]}
			if n, err := s.Feed(b, i+1 == len(wire)); err != nil || n != 1 {
				t.Fatal(i, n, err)
			}
			clear(b)
		}
		got, ok := saved.Vector4x()
		if !ok || got != want || field.Identity.Discontinuous != (cut > 4) || s.Coverage().Flow.ActionBytes != 13 || s.Coverage().Status != 0 {
			t.Fatal(cut, field.State, s.Coverage())
		}
	}
}
