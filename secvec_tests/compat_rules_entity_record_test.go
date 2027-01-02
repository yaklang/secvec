package secvec_tests

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func encodeRecordQuotes(s string) string { return strings.ReplaceAll(s, `"`, "&quot;") }

const productList = `{"total":2,"catalog":{"currency":"JPY","rows":[{"name":"蓝色衬衫","size":12},{"name":"T-shirt","size":8}]}}`

func TestEntityRecordShape(t *testing.T) {
	for _, reader := range actionProfiles(t, secvec.PayloadActionOptions{InlineDecode: true, Morphology: true}) {
		check := func(s string, want bool) {
			t.Helper()
			var observation secvec.ContentObservation
			if err := reader.Scan([]byte(s), func(a ragel.FlowActions) {
				if !observation.Capture(a, 2048) {
					t.Fatal("missing content measurements")
				}
			}); err != nil {
				t.Fatal(err)
			}
			profile := observation.Views().Raw
			if (profile.Shape&secvec.ShapeEntityRecord != 0) != want {
				t.Errorf("entity record classification of %q, expected %t", s, want)
			}
		}
		for _, s := range []string{productList, `{"a":0,"b":123,"c":[1,2],"nested":{"a":""}}`, `{"products":["日本語","книга","café","2.0"]}`} {
			q := encodeRecordQuotes(s)
			check(q, true)
			check(s, false)
			check(q+"x", false)
			check("x"+q, false)
			check(q[:len(q)-1], false)
		}
		for _, s := range []string{`{"a":"%" }`, `{"a":"https://example.test"}`, `{"a":1,"A":2}`, `{"":1}`, `{"a":"a--b"}`,
			`{"a":"example.test"}`, `{"a":"127.0.0.1"}`, `{"a":"2."}`, `{"a":".0"}`, `{"a":"2.茗"}`,
			`{"a":1,}`, `{"a":01}`, `{"a":0,"b":[1,]}`, `{"a":[1}}`, `{"a":[[[[[[]]]]]]}`, `{"a":"&amp;"}`, `{"a":"<b>"}`,
			`{"a":"` + strings.Repeat("a", 129) + `"}`, "{\"a\":\"\xed\xa0\x80\"}", `{"a":"x"1}`, `{"a":1"x"}`, `{"a":{"q":1,"q":2}}`} {
			check(encodeRecordQuotes(s), false)
		}
	}
}

func FuzzEntityRecord(f *testing.F) {
	readers := actionProfiles(f, secvec.PayloadActionOptions{InlineDecode: true, Morphology: true})
	for _, s := range []string{productList, `{"id":0,"items":[1,2,3]}`, `{"a":"hello","b":"world"}`, `{"a":[,]}`, `{"a":01}`, `{"a":"one"}x`} {
		f.Add([]byte(encodeRecordQuotes(s)))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2048+8 {
			return
		}
		for _, reader := range readers {
			sc := readActionTracks(t, reader, data, "entity_record")
			if sc.flags[ragel.TrackRaw]["entity_record"] {
				v := strings.ReplaceAll(string(data), "&quot;", `"`)
				if !json.Valid([]byte(v)) || !json.Valid(sc.views.Normalized) || !strings.EqualFold(v, string(sc.views.Normalized)) {
					t.Fatal("accepted a malformed or altered record")
				}
			}
		}
	})
}
