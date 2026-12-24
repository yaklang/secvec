package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

const foldedExpression = "＄｛｛８＋３｝｝"

func TestMorphemeInterpolationRole(t *testing.T) {
	var o islandObserver
	for i, v := range []string{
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
