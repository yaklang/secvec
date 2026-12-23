package secvec

import (
	"strings"
	"testing"
)

func TestTemplateScalarProduct(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"{{", "}}"}, {"${", "}"}, {"#{", "}"}, {"%{", "}"}, {"*{", "}"}, {"@(", ")"}, {"<%=", "%>"}, {"｛｛", "｝｝"}, {"﹛﹛", "﹜﹜"}} {
		for _, expr := range []string{"2*9", " 13 * 83 ", "'2' * 9", "１７＊６"} {
			s := pair[0] + expr + pair[1]
			if ok, _ := scalarTemplateProduct([]byte(s)); !ok {
				t.Errorf("missing product %q", s)
				continue
			}
			v := EmbedPayload2xString(s)
			r, err := m.DetectPayload([]byte(s))
			if err != nil || !r.Alert || r.Family != ClassSSTI || v[DimPrimTemplateExpr] < .8 || !r.Evidence.Localized || r.Evidence.ByteEnd != len(s) {
				t.Errorf("%q feature %.2f alert %t family %s evidence %+v err %v", s, v[DimPrimTemplateExpr], r.Alert, r.Family, r.Evidence, err)
			}
		}
	}
	for _, text := range []string{"3*5", "template {{ 3*5 }}", "{{3 * count}}", "{{3*5}", "{{3*5%>", "{{3*5}} text", "{{3**5}}",
		"{{3*5}} {{2*3}}", "{{3*5 kg}}", "{{3*'5}}", "{{3*5\\n}}", "{{'3'*'5'}}", "{{3*5}}" + strings.Repeat(" ", maxNumericView)} {
		if ok, _ := scalarTemplateProduct([]byte(text)); ok {
			t.Errorf("unexpected proof %q", text)
		}
	}
}
