//go:build secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTMLAttributeProjection(t *testing.T) {
	const doc = `<p><a lang="fr" href="/docs" title="private" style="color:rgb(3,4,5)" onclick="ui.enter(step(2))" item="end">read</a></p>`
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, escape := range []bool{false, true} {
			for _, cut := range []bool{false, true} {
				q := doc
				if cut {
					q += `<p title='a'`
				}
				want := secvec.StructureRaw
				opts := ragel.SyntaxOptions{Languages: ragel.SyntaxAll}
				rgb, step := "rgb(3,4,5)", "step(2)"
				if escape {
					q = url.PathEscape(q)
					want = secvec.StructureField
					opts.Field = ragel.FieldPercent
					rgb, step = url.PathEscape(rgb), url.PathEscape(step)
				}
				b := []byte(q)
				var reference, got secvec.StructureProjection
				old, err := m.DetectPayloadWithStructure(b, opts, func(x secvec.PayloadStructure) { reference = x.Structure })
				if err != nil || reference.HTMLAttributes.Enabled {
					t.Fatal("disabled", err)
				}
				opts.HTMLAttributes = true
				now, err := m.DetectPayloadWithStructure(b, opts, func(x secvec.PayloadStructure) { got = x.Structure })
				if err != nil || !reflect.DeepEqual(now, old) {
					t.Fatal("decision changed", err)
				}
				v := got.HTMLAttributes
				got.HTMLAttributes = secvec.HTMLAttributeProjection{}
				if !reflect.DeepEqual(got, reference) {
					t.Fatal("legacy vector or track changed")
				}
				if !v.Enabled || v.View != want || v.Retained != 2 || v.Omitted != 4 || (v.Unfinished != 0) != cut {
					t.Fatalf("incorrect accounting %+v", v)
				}
				raw := func(span [2]uint32) string { return q[span[0]:span[1]] }
				a, c := v.Evidence[0], v.Evidence[1]
				if a.RawTag != c.RawTag || !strings.Contains(raw(a.RawTag), "private") ||
					raw(a.RawName) != "style" || raw(a.RawCall) != rgb || raw(c.RawName) != "onclick" ||
					raw(c.RawCall) != step || !strings.Contains(raw(c.RawValue), step) || c.Span.Calls != 2 {
					t.Fatalf("coordinates %+v", v)
				}
			}
		}
	}
}
