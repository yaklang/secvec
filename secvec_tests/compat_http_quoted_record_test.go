//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/secvec/plans"
)

func TestQuotedRecordScopes(t *testing.T) {
	const ctx = `"@context":"https://schema.example"`
	const typ = `"@type":"Widget"`
	const object = `{` + ctx + `,` + typ + `}`
	for _, tc := range []struct {
		inner string
		types uint8
	}{
		{object, 1},
		{`{` + typ + `,` + ctx + `}`, 1},
		{`{"items":[{` + typ + `}, {` + typ + `}],"count":2,` + ctx + `}`, 2},
		{`[{` + typ + `},` + object + `]`, 0},
		{`[` + object + `,` + object + `]`, 2},
		{`{` + ctx + `,` + typ + `,"x":{"@context":null,` + typ + `}}`, 0},
		{`{` + ctx + `,` + typ + `,` + typ + `}`, 0},
		{`{` + ctx + `,` + ctx + `,` + typ + `}`, 0},
		{`{` + ctx + `,"@type":"catalog.Item"}`, 0},
		{`{` + ctx + `,"@type":"\\u0041name"}`, 0},
		{`{` + ctx + `,"@type":[12]}`, 0},
		{`{` + ctx + `,"label":"青い空",` + typ + `,"ok":[true,null,false,0.54e-8]}`, 1},
		{object + " tail", 0},
		{object[:len(object)-1], 0},
		{`{` + ctx + `,` + typ + `,"payload":` + strings.Repeat("[", plans.InlineJSONDepth) + "1" + strings.Repeat("]", plans.InlineJSONDepth) + "}", 0},
		{`[` + strings.Repeat(object+",", 255) + object + `]`, 0},
	} {
		wire := []byte(strconv.Quote(tc.inner) + ",")

		g := plans.ReadJSONValue(wire, 0, false)
		s, i := wire[g.Start:g.End], g.Next
		if g.Bad || !g.QuotedRecord || g.LinkedTypes != tc.types || i != len(wire)-1 || !bytes.Equal(s, wire[1:i-1]) {
			t.Errorf("inner %.100q: next=%d grammar=%+v want=%d", tc.inner, i, g, tc.types)
		}
	}
}

func FuzzQuotedRecordFraming(f *testing.F) {
	for _, v := range []string{`{\"@type\":\"Widget\",\"@context\":\"https://example.org\"}`, `{\"x\":\"v\\\"\",\"a\":123e4}`, `[{\"ok\":true},null]`, "{\\\"v\\\":\xff", `{\"s\":0}tail`} {
		f.Add([]byte(v))
	}
	f.Fuzz(func(t *testing.T, v []byte) {
		if len(v) > 1<<16 {
			t.Skip()
		}
		for _, start := range []string{`"`, `"{\"@type\":\"Item\",\"field\":`} {
			data := append(append([]byte(start), v...), `","tail":2}`...)

			a := plans.ReadJSONValue(data, 0, false)
			got, i := data[a.Start:a.End], a.Next
			// Forcing a harmless prefix bypasses the record path, preserving
			// the original outer-string validator as a differential oracle.
			baseline := append([]byte(`"x`), data[1:]...)
			b := plans.ReadJSONValue(baseline, 0, false)
			want, j := baseline[b.Start:b.End], b.Next
			if i+1 != j || !bytes.Equal(got, want[1:]) || a.Bad != b.Bad || a.LayoutEscapes != b.LayoutEscapes || a.LetterEscapes != b.LetterEscapes {
				t.Fatalf("quoted=%+v @%d ordinary=%+v @%d", a, i, b, j)
			}
			if a.LinkedTypes > 0 {
				var inner string
				if !a.QuotedRecord || json.Unmarshal(data[:i], &inner) != nil || !json.Valid([]byte(inner)) {
					t.Fatal("incomplete record used as type evidence")
				}
			}
		}
	})
}
