//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// A separate subscription to MIME events. A part's Data spans alone
// cannot be passed to projector.Project as committed field facts.
func noteParts(t *testing.T) *ragel.MultipartPlan {
	t.Helper()
	const names = "!#$%&'*+-.^_\x60|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	headers, err := ragel.CompilePropertyPlan(ragel.PropertySpec{
		Assign: ':', End: '\n', Tail: '\r', NameBytes: names, Trim: " \t\r\n",
		Keys: []ragel.PropertyKey{{Name: "Content-Disposition", Role: 1}, {Name: "Content-Type", Role: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	params, err := ragel.CompileMIMEPlan(ragel.MIMESpec{
		Syntax: ragel.QualifiedSyntax{
			Names: names, Trim: " \t\r\n\v\f", Padding: " \t", Invalid: "\x00\r\n",
			Qualifier: '/', Separator: ';', Assign: '=', Quote: '"', OtherQuote: '\'', Escape: '\\', Joined: ',',
		},
		Keys:     []ragel.MIMEKey{{Name: "name", Role: 1, Unique: true}, {Name: "filename", Role: 2, Unique: true}},
		Essences: []string{"form-data"},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ragel.CompileMultipartPlan(ragel.MultipartSpec{
		Headers: headers, Fields: []ragel.MultipartField{{Role: 1, Parameters: params}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBoundaryMultipart(t *testing.T) {
	const start = 99
	tc := oldFlow(t, "parts")
	offsets := origins[tc.name]
	entity := tc.req[start:]
	t.Run("request", func(t *testing.T) {
		m, base := framedEntity(t, tc, start)
		if m.flags&plans.Multipart == 0 {
			t.Fatal("lost multipart role")
		}
		f := m.at(t, plans.Body, base+start, base+len(tc.req))
		projectionOf(t, f, ragel.RawView, entity)
	})
	p := noteParts(t)
	var r ragel.MultipartReader
	for _, step := range []int{len(entity), 1} {
		if err := r.Reset(p, messageBase+start, []byte("memo"), nil); err != nil {
			t.Fatal(err)
		}
		var seen, parts int
		var counts [2]int
		sink := ragel.MultipartSink{
			Parameter: func(e ragel.MultipartParameter) {
				left, right := e.ValueStart-messageBase, e.ValueEnd-messageBase
				if left <= start || right <= left || right >= len(tc.req) || tc.req[left-1] != '"' || tc.req[right] != '"' {
					t.Fatalf("wrong parameter bounds [%d,%d)", left, right)
				}
				switch seen {
				case 0, 1:
					if e.Part != seen || e.Role != 1 || tc.req[left:right] != tc.fields[seen*2].name {
						t.Fatalf("part %d name [%d,%d)", e.Part, left, right)
					}
				case 2:
					if e.Part != 1 || e.Role != 2 || left != offsets[1].start || right != offsets[1].end || tc.req[left:right] != tc.fields[1].value {
						t.Fatalf("wrong filename [%d,%d)", left, right)
					}
				default:
					t.Fatal("unexpected parameter")
				}
				seen++
			},
			Data: func(s ragel.MultipartScope, x ragel.GrammarSpan) {
				if s.Part != parts || parts >= len(counts) || x.Start != counts[parts] || x.End <= x.Start {
					t.Fatalf("part %d data [%d,%d)", s.Part, x.Start, x.End)
				}
				pos := offsets[2*parts]
				if x.RawStart != messageBase+pos.start+x.Start || x.RawEnd != messageBase+pos.start+x.End || x.RawEnd > messageBase+pos.end {
					t.Fatalf("part %d data escaped source range", s.Part)
				}
				counts[parts] = x.End
			},
			Part: func(e ragel.MultipartPart) {
				// Closed marks the terminating delimiter. Only the second
				// part is followed by "--memo--"; the first opens a sibling.
				if e.Part != parts || parts >= len(counts) || !e.HasBody || e.Closed != (parts == 1) || e.Truncated {
					t.Fatalf("unexpected part %d closed=%t truncated=%t body=%t", e.Part, e.Closed, e.Truncated, e.HasBody)
				}
				stop := [2]string{"--memo\r\n", "--memo--\r\n"}[parts]
				if e.BoundaryStart != e.End+2 || e.Next != e.BoundaryStart+len(stop) || tc.req[e.BoundaryStart-messageBase:e.Next-messageBase] != stop {
					t.Fatalf("part %d delimiter [%d,%d)", parts, e.BoundaryStart, e.Next)
				}
				pos := offsets[2*parts]
				if e.BodyStart != messageBase+pos.start || e.End != messageBase+pos.end || counts[parts] != pos.end-pos.start || tc.req[pos.start:pos.end] != tc.fields[2*parts].value {
					t.Fatalf("part %d body [%d,%d)", parts, e.BodyStart, e.End)
				}
				parts++
			},
		}
		for at := 0; at < len(entity); at += step {
			end := min(at+step, len(entity))
			b := []byte(entity[at:end])
			if err := r.Feed(b, end == len(entity), sink); err != nil {
				t.Fatal(err)
			}
			clear(b)
		}
		if f := r.Facts(); !f.Closed || f.Parts != 2 || f.Headers != 3 || f.Status != 0 || seen != 3 || parts != 2 {
			t.Fatalf("parts=%d parameters=%d status=%v", parts, seen, f.Status)
		}
	}
}
