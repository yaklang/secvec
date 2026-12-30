//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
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

func TestScreenQuotedRecordEvidence(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	const head = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	const ctx = `"@context":"https://schema.org"`
	const typ = `"@type":"Article"`
	for _, tc := range []struct {
		value string
		risk  bool
	}{
		{`{` + ctx + `,` + typ + `}`, false},
		{`{` + typ + `,"a":0,` + ctx + `}`, false},
		{`{` + ctx + `,"@type":"example.Widget"}`, true},
		{`{` + ctx + `,` + typ + `,` + typ + `}`, true},
		{`[{` + ctx + `},{` + typ + `}]`, true},
		{`{` + ctx + `,` + typ + `,"other":"java.io.Reader"}`, true},
		{`{` + ctx + `,` + typ + `,"other":"ObjectDataProvider"}`, true},
		{`{` + ctx + `,` + typ + `,"other":"%41"}`, true},
		{`{` + ctx + `,` + typ, true},
	} {
		data := []byte(head + `{"nested":` + strconv.Quote(tc.value) + `,"next":"kept"}`)
		out, err := d.DetectInto(data, cfg, nil, w)
		if err != nil || out.Incomplete {
			t.Fatal(err, out.Regions.Stats)
		}
		count := 0
		for _, f := range out.Regions.Fields {
			if f.Name == "nested" {
				count++
				if x := f.Vector[secvec.Dim2xSubDeserJavaJSON]; (x > 0) != tc.risk {
					t.Errorf("%q: deserialization evidence=%g, want active=%t", tc.value, x, tc.risk)
				}
			}
			if f.Name == "next" {
				count++
			}
		}
		if count != 2 {
			t.Fatalf("lost a field: %d", count)
		}
	}
}

func TestQuotedRecordLegacyProjections(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"record":"{\"@context\":\"https://schema.org\",\"@type\":\"Item\"}"}`)
	var standalone secvec.HTTPMultiVector
	for i, legacy := range []bool{false, true, false} {
		w.SetLegacyJSONStrings(legacy)
		a, err := secvec.EmbedHTTPMultiInto(data, cfg, w)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			standalone = a.Vector
		} else if a.Vector != standalone {
			t.Fatal("standalone projection changed")
		}
		r, err := d.DetectInto(data, cfg, nil, w)
		if err != nil || r.Incomplete {
			t.Fatal(err, r.Regions.Stats)
		}
		found := false
		for _, f := range r.Regions.Fields {
			if f.Name == "record" {
				found = true
				if x := f.Vector[secvec.Dim2xSubDeserJavaJSON]; (x > 0) != legacy {
					t.Errorf("legacy=%v deserialization evidence=%g", legacy, x)
				}
			}
		}
		if !found {
			t.Fatal("record not ranked")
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
