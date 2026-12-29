package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// http_start_test.go used the same start-line contract for the borrowed
// message and for a row arriving in pieces at a non-zero stream offset.
func TestLegacyStartLineCuts(t *testing.T) {
	const recovered = ragel.Invalid | ragel.Recovered
	for _, tc := range []struct {
		name, row, ending string
		reply             bool
		code              int
		status            ragel.GrammarStatus
	}{
		{"absolute", "Get HTTPS://docs.example?q=/path%20name HTTP/1.1", "\r\n", false, 0, 0},
		{"bare-lf", "GET /plain HTTP/1.0", "\n", false, 0, 0},
		{"alternate", "get\t/a HTTP/1.1", "\n", false, 0, recovered},
		{"extra-cr", "GET /a HTTP/1.1", "\r\r\n", false, 0, recovered},
		{"embedded-cr", "GET /part\r\rway HTTP/1.1", "\r\n", false, 0, 0},
		{"reason", "HTTP/1.1   204 No Content", "\r\n", true, 204, 0},
		{"other-version", "HTTP/2 203 New", "\r\n", true, 203, 0},
		{"short-code", "V 20", "\r\n", true, 0, recovered},
		{"partial", "HTTP/2 301", "", true, 301, ragel.Partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, tail := plans.RequestHead(), "Next: blue\r\n"
			if tc.reply {
				p = plans.ResponseHead()
			}
			if tc.ending == "" {
				tail = ""
			}
			raw := []byte(tc.row + tc.ending + tail)
			end := len(tc.row) + len(tc.ending)
			var h plans.Head
			var want plans.StartLine
			line, rest := h.SplitStart(p, raw, &want)
			if string(line) != tc.row || string(rest) != tail || (rest == nil) != (tc.ending == "") ||
				want.Start != 0 || want.End != len(tc.row) || want.Next != end || want.Terminated != (tc.ending != "") ||
				want.Code != tc.code || want.Status != tc.status || h.Code != tc.code || h.Next != end || h.Status != tc.status {
				t.Fatalf("row %+v, remainder %q, head code %d, status %d", want, rest, h.Code, h.Status)
			}
			switch tc.name {
			case "absolute":
				if !want.Supported(true) || !want.RecordLower || want.RecordMethod != "GET" ||
					string(line[want.AuthorityStart:want.AuthorityEnd]) != "docs.example" ||
					string(line[want.PathStart:want.PathEnd]) != "/" || string(line[want.QueryStart:want.TargetEnd]) != "q=/path%20name" {
					t.Fatalf("absolute target %+v", want)
				}
			case "bare-lf":
				if want.Supported(true) || !want.Supported(false) || !h.BareLF || h.CRLF {
					t.Fatalf("line-ending policy %+v", want)
				}
			case "alternate":
				if !want.Ambiguous || !want.Unusual || !want.RecordValid || !want.RecordLower || want.RecordMethod != "GET" {
					t.Fatalf("alternate columns %+v", want)
				}
			case "embedded-cr":
				if string(line[want.PathStart:want.PathEnd]) != "/part\r\rway" {
					t.Fatalf("lost embedded padding %+v", want)
				}
			}

			const base = 91
			want.Start, want.End, want.Next = base, base+len(tc.row), base+end
			for cut := 0; cut <= len(raw); cut++ {
				var r ragel.RowReader
				var facts ragel.RowFacts
				if err := r.Reset(plans.Start().Row(tc.reply), base); err != nil {
					t.Fatal(err)
				}
				n, ok, err := r.Next(raw[:cut], false, nil, &facts)
				if err != nil || n != min(cut, end) || ok != (cut >= end && tc.ending != "") {
					t.Fatalf("cut %d: consumed %d, committed %v, err %v", cut, n, ok, err)
				}
				if !ok {
					if r.Status()&ragel.Partial == 0 || (r.Status()&ragel.Pending != 0) != (cut > 0) {
						t.Fatalf("cut %d: pending status %d", cut, r.Status())
					}
					k, done, err := r.Next(raw[cut:], true, nil, &facts)
					if err != nil || !done || n+k != end {
						t.Fatalf("cut %d: final position %d, done %v, err %v", cut, n+k, done, err)
					}
				}
				var got plans.StartLine
				got.Project(&facts, tc.reply)
				if got != want {
					t.Fatalf("cut %d: got %+v, want %+v", cut, got, want)
				}
				if _, _, err := r.Next(nil, true, nil, &facts); err == nil {
					t.Fatal("row emitted twice")
				}
			}
		})
	}
}

func TestLegacyStartOffsetLimit(t *testing.T) {
	var r ragel.RowReader
	var f ragel.RowFacts
	p := plans.Start().Row(false)
	if r.Reset(p, -1) == nil || r.Reset(p, math.MaxInt-1) != nil {
		t.Fatal("incorrect offset validation")
	}
	if n, ok, err := r.Next([]byte("xx"), false, nil, &f); err == nil || n != 0 || ok {
		t.Fatalf("overflow changed cursor: %d %v %v", n, ok, err)
	}
	if n, ok, err := r.Next([]byte("\n"), true, nil, &f); err != nil || n != 1 || !ok || f.Next != math.MaxInt {
		t.Fatalf("last valid offset: %d %v %v next=%d", n, ok, err, f.Next)
	}
}
