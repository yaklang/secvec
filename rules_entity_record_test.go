package secvec

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func encodeRecordQuotes(s string) string { return strings.ReplaceAll(s, `"`, "&quot;") }

const productList = `{"total":2,"catalog":{"currency":"JPY","rows":[{"name":"蓝色衬衫","size":12},{"name":"T-shirt","size":8}]}}`

func TestEntityRecordShape(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(s string, want bool) {
			t.Helper()
			opts := ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}
			if _, err := p.ScanStream([]byte(s), 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			profile := describeContent(e, sc, maxEntityRecord, ContentCompact)
			if (profile.Shape&ShapeEntityRecord != 0) != want {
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
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { sc.Close() })
	for _, s := range []string{productList, `{"id":0,"items":[1,2,3]}`, `{"a":"hello","b":"world"}`, `{"a":[,]}`, `{"a":01}`, `{"a":"one"}x`} {
		f.Add([]byte(encodeRecordQuotes(s)))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxEntityRecord+8 {
			return
		}
		opts := ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}
		if _, err := e.prog.ScanStream(data, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if sc.TrackHasFlag(ragel.TrackRaw, e.flags.entityRecord) {
			v := strings.ReplaceAll(string(data), "&quot;", `"`)
			if !json.Valid([]byte(v)) || !json.Valid(sc.NormBytes()) || !strings.EqualFold(v, string(sc.NormBytes())) {
				t.Fatal("accepted a malformed or altered record")
			}
		}
	})
}
