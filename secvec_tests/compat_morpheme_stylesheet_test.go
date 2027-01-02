//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

const themeSheet = "<f:transform xmlns:f='http://www.w3.org/1999/XSL/Transform' version='2.0'><f:include href='https://themes.example.test/day.xsl'/></f:transform>"

func TestMorphemeStylesheetOwnership(t *testing.T) {
	m, e := secvec.DefaultPayloadModel()
	if e != nil {
		t.Fatal(e)
	}
	alt := strings.ReplaceAll(strings.ReplaceAll(strings.Replace(themeSheet, "include", "import", 1), "f:", "page:"), "xmlns:f", "xmlns:page")
	for _, s := range []string{themeSheet, alt} {
		r, e := m.DetectPayload([]byte(s))
		if e != nil || !r.Alert || r.Review || r.Incomplete || !r.ContextRequired || r.Family != secvec.ClassXXE || !r.Evidence.Localized || r.Evidence.ByteStart != 0 || r.Evidence.ByteEnd != len(s) {
			t.Errorf("family=%v source=%v alert=%v context=%v review=%v err=%v", r.Family, r.Source, r.Alert, r.ContextRequired, r.Review, e)
		}
	}
	o := morpheme.NewWorkspace()
	for i, s := range []string{
		strings.Replace(themeSheet, "xmlns:f", "xmlns:g", 1),
		strings.Replace(themeSheet, "f:include", "g:include", 1),
		strings.Replace(themeSheet, "XSL", "xsl", 1),
		strings.Replace(themeSheet, "f:include", "f:output", 1),
		strings.Replace(themeSheet, "href=", "x:href=", 1),
		strings.Replace(themeSheet, "href=", "href='local' href=", 1),
		strings.Replace(themeSheet, "https://themes.example.test/", "", 1),
		strings.Replace(themeSheet, "/day.xsl", "/day light.xsl", 1),
		strings.Replace(themeSheet, "version=", "version='1.0' version=", 1),
		themeSheet[:len(themeSheet)-1], themeSheet + " appendix", "docs " + themeSheet, "~~~\n" + themeSheet + "\n~~~",
	} {
		if d := assessEvidence(t, secvec.IslandStylesheet, reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{Layout: true})); d.Recovered {
			t.Errorf("unbound or ambiguous document %d", i)
		}
	}
}
