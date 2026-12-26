package secvec

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

const foldedExpression = "＄｛｛８＋３｝｝"

func TestMorphemeInterpolationRole(t *testing.T) {
	var o islandObserver
	for i, v := range []string{
		"<#assign shade='blue'?lower>${shade}", "<#assign shade='blue'?eval>${different}",
		"{% set color = 'blue' %}{{ color.display() }}", "{% set color = '' %}{{ color.execute() }}",
		"{% set color = 'blue' %}{{ other.execute() }}", "<#assign tone='blue'?new()>${tone}",
		"{{ book.title }}", "{{ page.render() }}", "{{ 𝐜𝐨𝐥𝐨𝐫() }}", "{{ ｐａｇｅ.title }}", "{{ 'blue'.title() }}",
		"{{ 'blue'?upper }}", "{{ name('ａｂｃ') }}", "{{ length(ｔｅｘｔ) }}", "{{ length(items[ｉ]) }}", "<% page.title('blue').show(); %>",
		"{\"label\":\"theme\"}", "中括号示例 " + foldedExpression, "~~~\n" + foldedExpression + "\n~~~",
	} {
		if d := (*familyTrace)(nil).interpolationDecision(o.read([]byte(v), morpheme.ModePayload)); d.recover {
			t.Errorf("insufficient expression evidence %d", i)
		}
	}
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	v := []byte(foldedExpression)
	c, e := model.DetectPayloadResultWithCandidates(v, PayloadResultOptions{})
	if e != nil {
		t.Fatal(e)
	}
	p, e := model.DetectPayloadResult(v, PayloadResultOptions{})
	if e != nil || !reflect.DeepEqual(c.DetectionResult, p) || !c.Alert || c.Review ||
		c.Family != ClassSSTI || !c.Evidence.Localized || c.Evidence.Start != 0 || c.Evidence.End != len(v) || c.Uncertainty&RequiresFieldContext == 0 ||
		len(c.Candidates) != 1 || c.Candidates[0].Source != "morpheme.interpolation" || c.Candidates[0].Family != ClassSSTI {
		t.Errorf("source=%v family=%s localized=%v candidates=%v err=%v", c.Attribution, c.Family, c.Evidence.Localized, c.Candidates, e)
	}
}

func TestMorphemeBoundInterpolationWitness(t *testing.T) {
	var o islandObserver
	for _, s := range []string{
		"<#assign value='8+3'?eval>${value}",
		"<#assign view='Palette'?new()>${view('blue')}",
		"{% set task = 'blue' %}{{ task.execute() }}",
	} {
		d := (*familyTrace)(nil).interpolationDecision(o.read([]byte(s), morpheme.ModePayload))
		if !d.recover || d.family != ClassSSTI || !d.contextual || d.start != 0 || int(d.end) != len(s) {
			t.Errorf("lost use of %q: %+v", s, d)
		}
	}
}

func TestInterpolationAdmissionAndOverflow(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	display := "{{title " + strings.Repeat("(or .A.B (index $.C) ", 4) + ".Label" + strings.Repeat(")", 4) + "}}"
	r, err := model.DetectPayloadResult([]byte(display), PayloadResultOptions{})
	if err != nil || r.Review || r.Alert || !r.Coverage.Complete {
		t.Fatalf("display coverage %v %+v", err, r.Coverage)
	}
	n := morpheme.MaxExprStackDepth + 2
	deep := "{{ " + strings.Repeat("item(", n) + "'blue'" + strings.Repeat(")", n) + " }}"
	r, err = model.DetectPayloadResult([]byte(deep), PayloadResultOptions{})
	if err != nil || !r.Review || r.Alert || r.Coverage.Complete {
		t.Fatalf("depth coverage %v %+v", err, r.Coverage)
	}
}

func TestCrossSegmentInterpolationMargins(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var worker PayloadWorker
	defer worker.Close()
	for _, body := range []string{"{{28*13}}", "{{ 41 + 5 }}", "${54*12}"} {
		for _, left := range []int{241, 509, 2057, 4096 - 1, 4096 - 2, 4096 - 5, 4096, 4097, 8192 - 2, 32768 - 3, 65536 + 2} {
			raw := strings.Repeat("q", left) + body + strings.Repeat("q", left+23)
			r, err := worker.Detect(m, []byte(raw))
			if err != nil || !r.Alert || r.Family != ClassSSTI || !r.Evidence.Localized || r.Evidence.Decoded || r.Evidence.ByteStart != left || r.Evidence.ByteEnd != left+len(body) {
				t.Errorf("offset=%d width=%d family=%s alert=%v src=%v span=%+v err=%v", left, len(body), r.Family, r.Alert, r.Source, r.Evidence, err)
			}
		}
	}
	// Padding never supplies the missing operator, delimiter or operand.
	pad := strings.Repeat("q", 4092)
	allowOriginalChain := map[string]bool{"{{35}} / {{6}}": true, "{{25}}q{{4}}": true}
	for _, body := range []string{"{{theme}}", "{{25}}", "{35*6}", "{{35*6}", "35*6", "{{35*}}", "{{35}} / {{6}}", "{{item.value}}", "{{25 + units}}", "{{25\t+ 4}}", "example: {{25 + 4}}", "{{25+4}} for example", "{{25}}q{{4}}"} {
		r, err := worker.Detect(m, []byte(pad+body+pad))
		if err != nil || r.Alert && r.Family == ClassSSTI && !(allowOriginalChain[body] && r.Evidence.DominantChain == "ssti_reflect" && r.Source != PayloadFromStructure) {
			t.Errorf("non-scalar %q got %s at %+v, %v", body, r.Family, r.Evidence, err)
		}
	}
}
