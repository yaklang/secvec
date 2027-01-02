//go:build secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

const relativePages = "..∕..∕guide∕cover"

func TestMorphemeRelativePath(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const head = "GET /pages?title="
	const tail = " HTTP/1.1\r\nHost: docs.example.test\r\n\r\n"
	for _, value := range []string{relativePages, strings.ReplaceAll(relativePages, "∕", "⁄")} {
		for _, nested := range []bool{false, true} {
			s, span := value, value
			if nested {
				span = url.QueryEscape(s)
				s = head + span + tail
			}
			r, e := m.DetectPayload([]byte(s))
			if e != nil || !r.Alert || !r.ContextRequired || r.Review || r.Incomplete || r.Family != secvec.ClassPathTraversal || !r.Evidence.Localized || !r.Evidence.Decoded || r.Evidence.ByteStart != strings.Index(s, span) || r.Evidence.ByteEnd != r.Evidence.ByteStart+len(span) {
				t.Errorf("nested=%t error=%v alert=%t family=%s source=%s review=%t localized=%t", nested, e, r.Alert, r.Family, r.Source, r.Review, r.Evidence.Localized)
			}
		}
	}
	o := morpheme.NewWorkspace()
	for _, s := range []string{"image_001.png", "1⁄2", "..∕guide∕cover", "..∕..∕cover", "..∕..∕guide∕cover and note", "../../guide/cover", "../../guide/coｖer"} {
		if d := assessEvidence(t, secvec.IslandRelativePath, reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{})); d.Recovered {
			t.Errorf("ambiguous path %q", s)
		}
	}
	for _, s := range []string{head + url.QueryEscape(relativePages) + "&n=1" + tail, head + url.QueryEscape(relativePages) + tail + "tail", head + url.QueryEscape("../../guide/coｖer") + tail} {
		w := reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{Operand: true})
		if d := assessEvidence(t, secvec.IslandRequest, w); d.Recovered && d.Family == secvec.ClassPathTraversal {
			t.Fatal("unbound nested operand")
		}
	}
}
