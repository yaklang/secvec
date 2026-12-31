package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPayloadTemplateDisplay(t *testing.T) {
	check := func(raw string, want bool) {
		t.Helper()
		contractBehavior(t, []byte(raw), func(s *contractInterval) {
			if got := s.explained(ClassSSTI); want != got {
				a := s.event.Parent.Results()
				t.Errorf("display=%t in %q, active=%x, cues=%v dominant=%d hits=%d", got, raw, s.pre.active, a.ChainWords(ragel.TrackRaw), s.z.seed.sum.dominantChainID, a.Chain(ragel.TrackRaw, s.z.plan.ids.sstiReflect).Hits)
			}
			if want {
				s.z.seed.sum.packerSignal = 1
				if s.explained(ClassSSTI) {
					t.Fatal("ignored independent evidence")
				}
			}
		})
	}
	const collection = `{{ rows|selectattr("id", "odd")|map(attribute="label")|join("|") }}`
	const literal = `{{ [1, 2, 3, 4]|reject("even")|join(",") }}`
	for _, q := range []string{
		literal, strings.Replace(literal, "reject", "select", 1),
		`{{ ["1", "2", "3"]|map("int")|sum }}`,
		collection,
		`{{ records|map(attribute="title")|join(" ") }}`,
		`{{ products|rejectattr("visible")|map(attribute="name")|join("|") }}`,
	} {
		check(q, true)
		for _, bad := range []string{q + q, "x" + q, q + " x", strings.Replace(q, "|", "||", 1), q[:len(q)-1]} {
			check(bad, false)
		}
	}
	for _, r := range [][2]string{
		{"rows", "rows()"}, {"rows", "row.items"}, {"rows", "settings"},
		{"label", "hidden"}, {"label", "label.name"}, {"label", "label_"}, {"label", "name__"},
		{"odd", "other"}, {"selectattr", "attr"}, {"join", "render"}, {"map", "filter"},
		{`"label"`, "key"}, {`"label"`, `"name"()`}, {`"|"`, `"||"`},
	} {
		check(strings.Replace(collection, r[0], r[1], 1), false)
	}
	for _, value := range []string{"", "x", "2.0", "2+3", "2--", `"2"`, "f()", "2, "} {
		check(strings.Replace(literal, "2", value, 1), false)
	}
}
