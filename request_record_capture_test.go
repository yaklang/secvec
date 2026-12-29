package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Compare the exact view passed to protocol policy, even if the
// request profile rejected a truncated line or stopped framing earlier.
func TestRequestCaptureAgreement(t *testing.T) {
	for _, s := range []string{
		"GET /notes?day=May HTTP/1.1\r\nHost: docs.example.test\r\nNote: Monday   \r\n\r\n",
		"GET /notes?q=green tea\nHost: docs.example.test\n\nMay\r\n\r\nJune",
		"PROPFIND /agenda HTTP/1.1\nHost: docs.example.test\nDepth: 1\nDestination: /calendar\n\n",
		"POST /notes HTTP/1.1\r\nHost: docs.example.test\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nJune",
		":method: GET\n:path: /notes?day=May\n:authority: docs.example.test\n\n",
		"Content-Type: text/plain\r\nDate: June\r\n\r\n  May  \n",
		"GET /notes HTTP/1.1\nHost: docs.example.test\n" + strings.Repeat("Note: Monday\n", recordHeaderLimit+1),
	} {
		for n := 0; n <= len(s); n++ {
			raw := []byte(s[:n])
			mode, _, active := requestRecordMode(raw)
			if !active {
				continue
			}
			f := requestRecordFrame{mode: mode}
			f.read(raw)
			c := &f.capture
			b := trimScalar(raw)
			var lines [recordHeaderLimit]ragel.RecordHTTPLine
			var members [recordMemberLimit]ragel.RecordHTTPMember
			want := capturedRecordPlan.Read(b, false, lines[:], members[:])
			if c.End != len(b) || c.RecordHTTPFacts != want {
				t.Fatalf("different capture for %q", raw)
			}
			for i := 0; i < want.Lines; i++ {
				h, w := c.Line(f.fields[:], i), &lines[i]
				if h.PropertyEvent != w.PropertyEvent || h.ValueClass != w.ValueClass || h.Parameter != w.Parameter {
					t.Fatalf("different field %d for %q", i, raw)
				}
			}
			for _, allow := range []bool{false, true} {
				var deferred scalarProof
				var slot *scalarProof
				if allow {
					slot = &deferred
				}
				got := embeddedHTTPProtocolFromCapture(raw, raw[:c.End], c, f.fields[:], f.members[:], slot)
				if want := embeddedHTTPProtocolOrHeaderProofMode(raw, allow); got != want {
					t.Fatalf("%q: %+v want %+v", raw, got, want)
				}
			}
		}
	}
}

func TestRequestCaptureFieldIsolation(t *testing.T) {
	const head = "POST /notes HTTP/1.1\r\nHost: docs.example.test\r\n"
	const ct = "Content-Type: application/json; charset=us-ascii"
	var f requestRecordFrame
	b := []byte(head + ct + "   \r\n\r\n")
	r, ok := f.read(b)
	if !ok || f.kind != recordJSON || string(r.media) != "application/json" || !f.facts.Separated || f.capture.Separated {
		t.Fatal("request and capture have distinct closures", f.facts, f.capture)
	}
	final := f.capture.Line(f.fields[:], 1)
	if final.End != len(head+ct) || final.Terminated || final.ValueClass&recordJSON != 0 || final.ValueClass&recordJSONEssence == 0 {
		t.Fatal("media essence changed the whole-value class", final)
	}
	if last := f.headers()[1]; last.End != len(head+ct)+3 || !last.Terminated || f.foldStart != 2 {
		t.Fatal("raw closure was overwritten", last)
	}
	b = []byte(head + "Via: 1.1 calendar\n Monday\n\n")
	if _, ok := f.read(b); ok || f.foldStart != 2 || !f.headers()[2].Continuation || f.headers()[1].Role != requestVia ||
		f.kind != 0 || requestRecordProtocolProof(b, &f, &scalarProof{}).family != "" {
		t.Fatal("continuation or stale field state", f.facts)
	}
	deferred := scalarProof{"example", "previous"}
	if m := requestRecordDecision([]byte("  Note: morning\nDate: May  "), &deferred); m.family != "" || deferred != (scalarProof{}) {
		t.Fatal("padded standalone record inherited a decision")
	}
}

func TestRequestCaptureStorage(t *testing.T) {
	for _, s := range []string{
		"GET /notes HTTP/1.1\r\nHost: docs.example.test\r\n\r\n",
		"GET /notes HTTP/1.1\nHost: docs.example.test\n\nMay\r\n\r\nJune",
		"GET /notes HTTP/1.1\r\nHost: docs.example.test\r\nNote: May   ",
	} {
		b := []byte(s)
		if n := testing.AllocsPerRun(5, func() {
			var deferred scalarProof
			_ = requestRecordDecision(b, &deferred)
		}); n != 0 {
			t.Fatalf("%q: request projection allocated %v times", s, n)
		}
	}
}

func TestSingleRecordProjection(t *testing.T) {
	for _, s := range []string{
		"", "  \t\r", "Host: notes.example.test", "   GET /notes HTTP/1.1   ",
		"Date: Monday\rNote: read later", "~~~ Host: calendar.example.test ~~~",
		"application/json", "apr\u2028may", "June \x00 2026", strings.Repeat("b", 3*maxProofBytes+1),
	} {
		raw := []byte(s)
		if p, q := singleRecordLine(raw), embeddedHTTPProtocolOrHeaderProof(raw); p != q {
			t.Fatalf("line length %d got %+v want %+v", len(s), p, q)
		}
		var da, db scalarProof
		x, y := requestRecordView(raw, &da, true), requestRecordDecision(raw, &db)
		if x != y || da != db {
			t.Fatalf("record length %d differed", len(raw))
		}
	}
}

func TestFormSuffixLineProjection(t *testing.T) {
	var buf [96]byte
	var v fieldProjections
	for _, s := range []string{"q=may%0Ajune", "q=april+may", "q=oct%0d01", "q=one%250A", "q=\n", "q=two%", "q=abc%0a"} {
		for _, shared := range []bool{true, false} {
			raw := []byte(s)
			v.reset()
			a := assignmentInput{}
			if shared {
				v.origin = ragel.IdentifyField(raw)
				a = v.assignments(false)
			}
			spelling, noLF := a.formLine(raw, 2, buf[:])
			if string(spelling) != string(urlUnquoteLoose(raw[2:], true, make([]byte, 0, len(raw)))) || noLF == strings.Contains(string(spelling), "\n") {
				t.Fatalf("line projection on %q shared %t", s, shared)
			}
		}
	}
}
