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
			if role, _ := scalarTemplate([]byte(s)); role != "template_arithmetic" {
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
		if role, _ := scalarTemplate([]byte(text)); role != "" {
			t.Errorf("unexpected proof %q", text)
		}
	}
}

func TestTemplateRuntimeBinding(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"{{ config.values() }}", "{{ config ['API_TOKEN'] }}", "#{settings.get('PRIVATE_KEY')}", "<%= process.env %>", "｛｛request.environ｝｝"} {
		v := EmbedPayload2xString(s)
		r, err := m.DetectPayload([]byte(s))
		if role, _ := scalarTemplate([]byte(s)); role != "template_runtime" || err != nil || !r.Alert || r.Family != ClassSSTI || v[DimPrimTemplateExpr] < .8 ||
			!r.Evidence.Localized || r.Evidence.ByteEnd != len(s) {
			t.Errorf("%q role %s feature %.2f alert %t family %s evidence %+v err %v", s, role, v[DimPrimTemplateExpr], r.Alert, r.Family, r.Evidence, err)
		}
	}
	for _, s := range []string{"{{ customer.name }}", "{{ 'request.environ' }}", "{{ config.secretary }}", "{{ settings.get('TOKEN_BAD NAME') }}",
		"{{ settings.get('PRIVATE_KEY', false) }}", "{{ config['API__TOKEN'] }}", "{{ settings.public }}", "{{ person.items() }}", "{{ request }} suffix",
		"{{ process.env %>", "{{ settings.get('TOKEN') }", "process.env", "{{ /* request.environ */ email }}", "{{ report.exec('id') }}"} {
		if role, _ := scalarTemplate([]byte(s)); role != "" {
			t.Errorf("unexpected proof %q: %s", s, role)
		}
	}
	client := []byte("{{ constructor.constructor('show(3)')() }}")
	if role, _ := scalarTemplate(client); role != "" || browserExpression(client) != "template_dynamic_code" {
		t.Fatal("client-side construction was claimed by a server-side rule")
	}
}

func TestTemplateCallReceiver(t *testing.T) {
	for _, tt := range []struct {
		expr string
		want bool
	}{
		{"Runtime.getRuntime().exec()", true},
		{"T(java.lang.Runtime).getRuntime().exec()", true},
		{"T(java.lang.Display).getRuntime().exec()", false},
		{"Runtime.show().exec()", false},
		{"os.system()", true},
		{"ui.system()", false},
		{"require('child_process').exec()", true},
		{"require('child_process').buffer.exec()", false},
		{"require('child_process', mode).exec()", false},
	} {
		p := browserCode{b: []byte(tt.expr)}
		if !p.lex() || p.templateLauncher(p.n-3) != tt.want || p.templateCall() {
			t.Errorf("receiver or empty arguments: %q", tt.expr)
		}
	}
}

func TestNamedTemplateRenderIsNotAnInvocationProof(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{
		"{{template \"layout/title\" .}}",
		"{{template \"shared/address-card\" dict \"Customer\" .}}",
		"{{ template \"reports/table/cell\" . }}",
	} {
		if out, err := m.DetectPayload([]byte(action)); err != nil || out.Alert {
			t.Errorf("named render %q: alert=%v family=%s source=%v err=%v", action, out.Alert, out.Family, out.Source, err)
		}
	}
}
