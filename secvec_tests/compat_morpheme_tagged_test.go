//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

const taggedNote = "!!js/function \"function(p){return p.show('teal')}\""

func TestMorphemeTaggedCall(t *testing.T) {
	m, e := secvec.DefaultPayloadModel()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{taggedNote, strings.Replace(taggedNote, "teal", strings.Repeat("a", 63), 1), "!!js/function >\n  function(){ ui.theme = 'night' }"} {
		r, e := m.DetectPayload([]byte(v))
		if e != nil || !r.Alert || r.Family != secvec.ClassDeserialization || !r.ContextRequired || r.Review || r.Incomplete || r.Source != secvec.PayloadFromStructure || !r.Evidence.Localized || r.Evidence.ByteStart != 0 || r.Evidence.ByteEnd != len(v) {
			t.Errorf("size %d family=%s source=%s alert=%t complete=%v context=%v review=%v err=%v", len(v), r.Family, r.Source, r.Alert, !r.Incomplete, r.ContextRequired, r.Review, e)
		}
	}
	o := morpheme.NewWorkspace()
	for _, v := range []string{strings.Replace(taggedNote, "js", "color", 1), "!!js/function \"just words\"", "not a tag " + taggedNote, "~~~\n" + taggedNote + "\n~~~", taggedNote + " note", taggedNote[:len(taggedNote)-1]} {
		if d := assessEvidence(t, secvec.IslandTaggedCall, reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{Layout: true})); d.Recovered {
			t.Errorf("unbound declaration %q", v)
		}
	}
}
