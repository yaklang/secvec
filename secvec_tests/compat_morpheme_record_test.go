package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestMorphemeScalarMemberProof(t *testing.T) {
	o := morpheme.NewWorkspace()
	const safe = `{"layout":{"constructor":"Theme","prototype":"rev3","items":[{"label":"Plain label"}]}}`
	for _, v := range []string{safe, `{"config":{"prototype":"style" }}`, `{"prototype":"v10","items":[{"n":"Red"},{"n":"Blue"}]}`} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm, morpheme.ModeJSON} {
			raw := v
			if mode == morpheme.ModeForm || mode == morpheme.ModeQuery {
				raw = url.QueryEscape(v)
			}
			if mode == morpheme.ModeJSON {
				raw = strings.ReplaceAll(v, `"`, `\"`)
			}
			w := reduceEvidenceField(o, []byte(raw), mode, morpheme.FieldRequest{})
			if !secvec.ProjectIslandFeatures(w, nil).HasLabelRecord() {
				a, _, q, ok := w.CompleteSymbolicField()
				t.Errorf("mode=%d shape=%t atoms=%d literals=%d status=%v in %s", mode, ok, len(a), len(q), w.Status, raw)
			}
		}
	}
	for _, v := range []string{
		`{"__proto__":{"choice":"new"},"prototype":"rev2"}`,
		`{"constructor":{"prototype":"value"}}`,
		`{"prototype":{"name":"value"}}`,
		`{"constructor":[],"prototype":"rev2"}`,
		`{"prototype":"v2","prototype":"v3"}`,
		`{"prototype":"v2","c":"a","c":"b"}`,
		`{"prototype":"v2","q":"a; b()"}`,
		`{"prototype":"v2","q":"<div>"}`,
		`{"prototype":"v2","q":"ab\ncd"}`,
		`{"prototype":"v2","constructor.prototype":"value"}`,
		`{"prototype":"v2"/* note */}`,
		`{"prototype":"v2",}`, `{"prototype":"v2"`, `{"prototype":null}`,
		safe + " more", safe + safe, strings.Repeat("[", 18) + safe + strings.Repeat("]", 18),
	} {
		if secvec.ProjectIslandFeatures(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{}), nil).HasLabelRecord() {
			t.Errorf("unsound %q", v)
		}
	}
	for i := 1; i < len(safe); i++ {
		w := o
		w.Reset(morpheme.DefaultConfig())
		w.FeedChunk([]byte(safe[:i]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(safe[i:]))
		w.Finish()
		if secvec.ProjectIslandFeatures(w, nil).HasLabelRecord() {
			t.Fatalf("joined across split %d", i)
		}
	}
}

func TestMorphemeRecordConflict(t *testing.T) {
	const unpairedSurrogateRecord = `{"x":2,"x":5,"r":"value\uD800"}`
	o := morpheme.NewWorkspace()
	for _, tc := range []struct{ record, changed string }{
		{`{"visible":true,"visible":false}`, "false"},
		{`{"order-id":13,"order-id":29}`, "29"},
		{`{"x":2,"x":"2"}`, `"2"`},
		{`{"x":-2,"x":"-2"}`, `"-2"`},
		{`{"x":[{"t":0},{"t":2,"t":-3}],"note":"title"}`, "-3"},
		{`{"x":{"t":"a","t":"b"},"t":"a"}`, `"b"`},
		{`{"order-id":23,"order-id":23}`, ""},
		{`{"order-id":23,"Order-id":42}`, ""},
		{`{"x":0,"x":-0}`, ""},
		{`{"x":-2,"x":-2}`, ""},
		{`{"x":2,"x":+3}`, ""},
		{`{"x":2,"x":03}`, ""},
		// Only a complete exact value change supplies a contextual observation.
		{`{"x":2,"x":3.5}`, "3.5"},
		{`{"x":2,"x":2.0}`, ""},
		{`{"x":2,"x":0.2e1}`, ""},
		{`{"x":2,"x":2.0000000000001}`, ""},
		{`{"x":2,"x":03.5}`, ""},
		{`{"x":2,"x":+3.5}`, ""},
		{`{"x":2,"x":3.e0}`, ""},
		{`{"x":2,"x":.35e1}`, ""},
		{`{"x":2,"x":3.5e}`, ""},
		{`{"x":2,"x":3.5,}`, ""},
		{`{"x":"old","x":null}`, ""},
		{`{"x":2,"x":5,"r":FALSE}`, ""},
		{`{"x":2,"x":5,"r":"value\nlabel"}`, "5"},
		{`{"x":2,"x":5,"r":"value\qlabel"}`, ""},
		{`{"x":2,"x":5,"r":"value\u031"}`, ""},
		{unpairedSurrogateRecord, ""},
		{`{"x":2,"x":5,"r":"value\u3000"}`, "5"},
		{`{"x":2,"x":5,"r":"` + strings.Repeat("a", 72) + `\tend"}`, "5"},
		{`{"x":2,"x":5,"r":"` + strings.Repeat("a", 72) + `\qend"}`, ""},
		{`{"x":2,"x":5,"r":"value
label"}`, ""},
		{`{"x":2,"x":5,}`, ""},
		{`{"x":2,"x":5`, ""},
		{`{"x":2,"x":5}{}`, ""},
		{`{"x":2,"x":[3]}`, ""},
		{`{"x":[{"t":0},{"t":2}]}`, ""},
		{`{"x":{"t":"a"},"y":{"t":"b"}}`, ""},
		{`{"x":{"t":"a"},"t":"b"}`, ""},
		{`{"x":2,/*gap*/"x":4}`, ""},
	} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm} {
			raw, want := tc.record, tc.changed
			if mode != morpheme.ModePayload {
				raw, want = url.QueryEscape(raw), url.QueryEscape(want)
			}

			o.ReduceField([]byte(raw), mode, morpheme.FieldRequest{})
			r := secvec.IslandRecordConflict.Assess(o)
			// The literal unpaired surrogate invalidates the payload track.
			// Form and query keep their independently encoded spelling.
			invalid := mode == morpheme.ModePayload && tc.record == unpairedSurrogateRecord
			if r.Status != o.Status || r.Status.IsIncomplete() || (r.Status&morpheme.StatusInvalidEncoding != 0) != invalid || r.Available == invalid {
				t.Fatalf("record availability in mode %d: %+v", mode, r)
			}
			if r.Recovered != (want != "") || r.Recovered && (r.Family != secvec.ClassJSONParser || !r.Contextual || r.Score != 0 || raw[r.RawStart:r.RawEnd] != want || r.Decoded != (mode != morpheme.ModePayload)) {
				t.Errorf("%d %q => %+v, want %q", mode, tc.record, r, want)
			}
		}
	}
}

func TestMorphemeRecordEscapesBySplit(t *testing.T) {
	w := morpheme.NewWorkspace()
	for _, tc := range []struct {
		value            string
		conflict, visual bool
	}{
		{`{"page":1,"p\u0430ge":2}`, true, true},
		{`{"p\u0430ge":2,"page":1}`, true, true},
		{`{"page":1,"p\u0430ge":1}`, false, false},
		{`{"page":1,"p\u0061ge":2}`, true, false},
		{`{"page":1,"p\u0061ge":1}`, false, false},
		{`{"o":1,"\u043e":2}`, false, false},
		{`{"page":1,"pаge":2}`, false, false},
		{`{"page":1,"other":{"p\u0430ge":2}}`, false, false},
		{`{"page":1,"p\u0430ge":2,"next":3,"next":4}`, true, false},
		{`{"page":1,"p\u0430ge":2,"next":"\q"}`, false, false},
		{`{"q":"red","q":"\u0072ed"}`, false, false},
		{`{"q":"red","q":"\u0072eed"}`, true, false},
	} {
		for i := 0; i <= len(tc.value); i++ {
			w.Reset(morpheme.DefaultConfig())
			w.FeedChunk([]byte(tc.value[:i]))
			w.FeedChunk([]byte(tc.value[i:]))
			w.Finish()
			if d := assessEvidence(t, secvec.IslandRecordConflict, w); d.Recovered != tc.conflict || d.Visual != tc.visual || d.Visual && (!d.Decoded || !d.Contextual) {
				t.Errorf("split %d %q decision %+v", i, tc.value, d)
				break
			}
		}
	}
}
