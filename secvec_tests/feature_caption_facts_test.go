//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// A caption is an anchored fact about one spelling. Neither a generic
// normalization nor adjoining text from the next field may complete it.
func TestCaptionFieldFacts(t *testing.T) {
	form := plans.ParameterViews().FormUTF8
	terms := vecplan.Documents()
	c := vecplan.Caption()
	b := ragel.NewBuilder()
	if err := b.ObservePercentMasks(form, vecplan.FieldTransportLimit, terms.ActiveMarkup); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveMappedClassifier(c, form); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	title := "说明： (a+b)=c"
	atLimit := "说明：" + strings.Repeat(" ", vecplan.MaxNumericView-len("说明：(a-b)=c")) + "(a-b)=c"
	cases := []struct {
		src          string
		raw, derived bool
	}{
		{title, true, false},
		{url.QueryEscape(title), false, true},
		{"说𠀀： (a-b)=c", true, true},
		{"说明：", false, false}, {" (a+b)=c", false, false},
		{"说明： (a-b)=c.", false, false},
		{"说🙂： (a-b)=c", false, false},
		{"说\xff： (a-b)=c", false, false},
		{atLimit, true, true},
		{strings.Replace(atLimit, " ", "  ", 1), false, false},
		{url.QueryEscape(atLimit), false, true},
		{url.QueryEscape(strings.Replace(atLimit, " ", "  ", 1)), false, false},
		{"说明： (a-b)=c", true, true},
	}
	for pass := 0; pass < 2; pass++ {
		fields := make([][]byte, len(cases))
		delivered := 0
		if err = r.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			i := out.Index()
			delivered++
			clear(fields[i])
			verify := func(q *ragel.PercentPlan, want bool) {
				v, ok := c.Read(out.Facts(), q)
				if (ok && v != 0) != want {
					t.Errorf("pass %d case %d derived %t: bits %d, available %t", pass, i, q != nil, v, ok)
				}
			}
			verify(nil, cases[i].raw)
			verify(form, cases[i].derived)
		}); err != nil {
			t.Fatal(err)
		}
		for i := range cases {
			j := i
			if pass != 0 {
				j = len(cases) - 1 - i
			}
			fields[j] = []byte(cases[j].src)
			if _, err = r.Push(j, fields[j]); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = r.Finish(); err != nil || delivered != len(cases) {
			t.Fatal(delivered, err)
		}
	}
}
