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
