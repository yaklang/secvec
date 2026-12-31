//go:build minirehs_regions

package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Exercise the message plan with borrowed, overwritten input. The label
// after a depth excursion must still name its own scalar in the parent.
func TestCommittedDocumentContinuation(t *testing.T) {
	var session FieldSession
	for _, depth := range []int{2, 64, 128, 129, 135, 2} {
		text := `{"cart":` + strings.Repeat("[", depth-1) + `'x]]]yzz'` + strings.Repeat("]", depth-1) + `,"tail":17}{next:'oak'}`
		frame := fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(text), text)
		var want []memberSignature
		for _, step := range []int{len(frame), 1, 7, 31} {
			var got []memberSignature
			if err := session.ResetHTTP(plans.FlowRequest, 0, func(f FieldResult) {
				switch f.Identity.Part {
				case plans.FlowJSONName, plans.FlowJSONLiteral, plans.FlowJSONString:
					got = append(got, committedMember(&f))
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := plans.DocumentOptions(&session.session.cursor, true, true, true); err != nil {
				t.Fatal(err)
			}
			raw := []byte(frame)
			for i := 0; i < len(raw); i += step {
				j := min(len(raw), i+step)
				if n, e := session.Feed(raw[i:j], j == len(raw)); e != nil || n != j-i {
					t.Fatalf("depth=%d step=%d at %d: n=%d err=%v", depth, step, i, n, e)
				}
				clear(raw[i:j])
			}
			p := session.session.cursor.Progress()
			if (p.Continuation&ragel.Overflow != 0) != (depth > 128) || p.Count(plans.NextDocument) != 1 || p.Count(plans.BareName) != 1 {
				t.Fatalf("depth=%d step=%d progress=%+v", depth, step, p)
			}
			end := len(got)
			if end < 5 {
				t.Fatalf("depth=%d step=%d fields=%d", depth, step, end)
			}
			for i, token := range []string{"tail", "17", "next", "oak"} {
				f := got[end-4+i]
				a, z := f.span[0], f.span[1]
				if a < 0 || z < a || z > len(frame) || frame[a:z] != token {
					t.Fatalf("depth=%d step=%d lost %q: span=%d..%d", depth, step, token, a, z)
				}
				if i%2 == 1 && (f.id.Parent != got[end-5+i].id.Ordinal || f.id.Scope != got[end-5+i].id.Scope) {
					t.Fatalf("depth=%d wrong parent for %q: %+v", depth, token, f.id)
				}
			}
			if want == nil {
				want = got
			} else if !reflect.DeepEqual(want, got) {
				t.Fatalf("depth=%d step=%d field identity, state or projection changed", depth, step)
			}
		}
	}
}

func TestCommittedDocumentVocabularyIsPathLocal(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	for i, tc := range []struct {
		body      string
		qualified int
	}{
		{"{\"@type\":\"Menu\",\"@context\":\"https://example.invalid/\"}", 1},
		{"[{\"@context\":\"https://example.invalid/\"},[{\"@type\":\"Menu\"}]]", 0},
		{"{\"items\":[[{\"@type\":\"Menu\"}]],\"@context\":\"https://example.invalid\"}", 1},
		{"{\"@context\":\"https://example.invalid\",\"items\":[{\"@context\":{},\"@type\":\"Menu\"}]}", 0},
		{"{\"@context\":\"https://example.invalid\",\"items\":[{\"@type\":\"Menu\",\"@type\":\"Node\"}]}", 0},
		{"{\"@type\":\"Menu\"}", 0},
	} {
		raw := []byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + tc.body)
		got, e := d.DetectInto(raw, cfg, nil, w)
		if e != nil || got.Incomplete {
			t.Fatalf("case %d err=%v incomplete=%v", i, e, got.Incomplete)
		}
		found, qualified := 0, 0
		for _, f := range got.Regions.Fields {
			if f.Name == "@type" {
				found++
				if f.Identifier {
					qualified++
				}
			}
		}
		if qualified != tc.qualified || found != 2*strings.Count(tc.body, "\"@type\"") {
			t.Fatalf("case %d found=%d qualified=%d", i, found, qualified)
		}
	}
}
