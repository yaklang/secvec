//go:build secvec_accuracy_wip

package secvec_tests

import (
	"math"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestResourceProjection(t *testing.T) {
	names := map[string]bool{}
	for _, name := range secvec.ResourceFeatureNames() {
		if name == "" || names[name] {
			t.Fatal("invalid name", name)
		}
		names[name] = true
	}
	const first = `<a href="https://docs.test/page">`
	const style = `<i style="background:url('/logo.svg')">`
	const src = first + `read</a>` + style + `text</i>`
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, escaped := range []bool{false, true} {
			input := src
			o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Sequence: true, Footprint: true, HTMLAttributes: true, SQLRelations: true, MarkupRelations: true, JavaScriptRelations: true}
			track := secvec.StructureRaw
			if escaped {
				input = url.PathEscape(src)
				o.Field = ragel.FieldPercent
				track = secvec.StructureField
			}
			var old, got secvec.StructureProjection
			before, err := m.DetectPayloadWithStructure([]byte(input), o, func(p secvec.PayloadStructure) { old = p.Structure })
			if err != nil || old.Resources != (secvec.ResourceVector{}) || old.ResourceLinks != (secvec.ResourceProjection{}) {
				t.Fatal("enabled implicitly", err)
			}
			o.ResourceRelations = true
			after, err := m.DetectPayloadWithStructure([]byte(input), o, func(p secvec.PayloadStructure) { got = p.Structure })
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("decision drift", err)
			}
			v, e := got.Resources, got.ResourceLinks
			got.Resources, got.ResourceLinks = secvec.ResourceVector{}, secvec.ResourceProjection{}
			if !reflect.DeepEqual(old, got) {
				t.Fatal("changed existing features")
			}
			for i, n := range v {
				if !(n >= 0 && n <= 1) {
					t.Fatal("invalid feature", i, n)
				}
			}
			if e.View != track || !e.Enabled || e.Retained != 2 || e.Omitted != 0 || e.Unfinished != 0 {
				t.Fatal("links", escaped, e)
			}
			if escaped && v[4] != 0 {
				t.Fatal("linked encoded raw bytes")
			}
			start := int(track) * secvec.ResourceWidth
			a := v[start : start+secvec.ResourceWidth]
			if a[0] != 1 || a[1] != 0 || a[4] != expectedStructureCount(2) || a[7] != .5 || a[8] != .5 || a[9] != .5 || a[12] != .5 || a[21] != .5 || a[24] != .5 || a[27] != .5 || a[34] != 1 || a[35] != .5 || a[43] != 0 || math.Abs(float64(a[62])-math.Log10(2)) > 1e-6 || a[63] != 0 {
				t.Fatal("roles", escaped, a)
			}
			check := func(span [2]uint32, want string) {
				t.Helper()
				if escaped {
					want = url.PathEscape(want)
				}
				if span[0] >= span[1] || int(span[1]) > len(input) || input[span[0]:span[1]] != want {
					t.Fatal("coordinate", escaped, span, want)
				}
			}
			x, y := e.Evidence[0], e.Evidence[1]
			check(x.RawTag, first)
			check(x.RawName, "href")
			check(x.RawValue, "https://docs.test/page")
			check(y.RawTag, style)
			check(y.RawProperty, "background")
			check(y.RawName, "url")
			check(y.RawCall, `url('/logo.svg')`)
			check(y.RawValue, "/logo.svg")
		}
	}
}

func TestResourceCapsAndConditioning(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	project := func(s string, maxBytes int) secvec.StructureProjection {
		t.Helper()
		var v secvec.StructureProjection
		ops := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, ResourceRelations: true, MaxBytes: maxBytes}
		if _, err := m.DetectPayloadWithStructure([]byte(s), ops, func(p secvec.PayloadStructure) { v = p.Structure }); err != nil {
			t.Fatal(err)
		}
		return v
	}
	x := project(`<img src="a"><img src="https://site.test/a"><a href="#b">b</a>`, 0)
	r, e := x.Resources, x.ResourceLinks
	if e.Retained != 2 || e.Omitted != 1 || r[2] != 0 || r[4] != expectedStructureCount(3) || r[41] != float32(1)/3 || r[35] != 0 || r[62] <= r[63] || math.Abs(float64(r[63])-math.Log10(2)*2/3) > 1e-6 {
		t.Fatal("same-reference binding", e, r[:secvec.ResourceWidth])
	}
	x = project(strings.Repeat(`<img src="a">`, ragel.MaxResourceSpans+1), 0)
	if x.Resources[2] != 1 || x.Resources[1] != 0 || x.Resources[19] != 1 || x.Resources[24] != 1 || x.ResourceLinks.Omitted != ragel.MaxResourceSpans-1 {
		t.Fatal("sample limit", x.ResourceLinks)
	}
	x = project(`<img src="abc"`, 0)
	if x.Resources[3] != 1 || x.Resources[4] != 0 || x.ResourceLinks.Retained != 0 || x.ResourceLinks.Unfinished != 1 {
		t.Fatal("unfinished tag", x.ResourceLinks, x.Resources[:secvec.ResourceWidth])
	}
	x = project(`<img src="abc"><img src="def">`, 11)
	if x.Resources[1] != 1 || x.ResourceLinks.Retained != 0 {
		t.Fatal("budget limit", x.ResourceLinks)
	}
}
