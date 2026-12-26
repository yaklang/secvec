package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"net/url"
	"strings"
	"testing"
)

const relativePages = "..∕..∕guide∕cover"

func TestMorphemeRelativePath(t *testing.T) {
	m, err := DefaultPayloadModel()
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
			if e != nil || !r.Alert || !r.ContextRequired || r.Review || r.Incomplete || r.Family != ClassPathTraversal || !r.Evidence.Localized || !r.Evidence.Decoded || r.Evidence.ByteStart != strings.Index(s, span) || r.Evidence.ByteEnd != r.Evidence.ByteStart+len(span) {
				t.Errorf("nested=%t error=%v alert=%t family=%s source=%s review=%t localized=%t", nested, e, r.Alert, r.Family, r.Source, r.Review, r.Evidence.Localized)
			}
		}
	}
	var o islandObserver
	for _, s := range []string{"image_001.png", "1⁄2", "..∕guide∕cover", "..∕..∕cover", "..∕..∕guide∕cover and note", "../../guide/cover", "../../guide/coｖer"} {
		if d := relativeDecision(o.read([]byte(s), morpheme.ModePayload), 0); d.recover {
			t.Errorf("ambiguous path %q", s)
		}
	}
	for _, s := range []string{head + url.QueryEscape(relativePages) + "&n=1" + tail, head + url.QueryEscape(relativePages) + tail + "tail", head + url.QueryEscape("../../guide/coｖer") + tail} {
		w := o.readView([]byte(s), morpheme.ModePayload, morpheme.FieldRequest{Operand: true})
		if d := (*familyTrace)(nil).requestRelation(w); d.recover && d.family == ClassPathTraversal {
			t.Fatal("unbound nested operand")
		}
	}
}
