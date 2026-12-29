//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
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
		{`{` + ctx + `,` + typ + `,"payload":` + strings.Repeat("[", inlineJSONDepth) + "1" + strings.Repeat("]", inlineJSONDepth) + "}", 0},
		{`[` + strings.Repeat(object+",", 255) + object + `]`, 0},
	} {
		wire := []byte(strconv.Quote(tc.inner) + ",")
		var g jsonGrammar
		s, i := g.readString(wire, 0, nil, false)
		if g.bad || !g.quotedRecord || g.linkedTypes != tc.types || i != len(wire)-1 || !bytes.Equal(s, wire[1:i-1]) {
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
			var a, b jsonGrammar
			got, i := a.readString(data, 0, nil, false)
			// Forcing a harmless prefix bypasses the record path, preserving
			// the original outer-string validator as a differential oracle.
			baseline := append([]byte(`"x`), data[1:]...)
			want, j := b.readString(baseline, 0, nil, false)
			if i+1 != j || !bytes.Equal(got, want[1:]) || a.bad != b.bad || a.layoutEscapes != b.layoutEscapes || a.letterEscapes != b.letterEscapes {
				t.Fatalf("quoted=%+v @%d ordinary=%+v @%d", a, i, b, j)
			}
			if a.linkedTypes > 0 {
				var inner string
				if !a.quotedRecord || json.Unmarshal(data[:i], &inner) != nil || !json.Valid([]byte(inner)) {
					t.Fatal("incomplete record used as type evidence")
				}
			}
		}
	})
}
