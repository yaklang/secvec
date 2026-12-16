package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPayloadTemplateDisplay(t *testing.T) {
	check := func(raw string, want bool) {
		t.Helper()
		s := newPayloadStream([]byte(raw))
		defer s.close()
		if !s.next() {
			t.Fatal(s.err)
		}
		if got := s.templateDisplay(); want != got {
			t.Errorf("display=%t in %q, active=%x, cues=%v dominant=%d hits=%d", got, raw, s.pre.active, s.ws.sc.TrackActiveChainWords(ragel.TrackRaw), s.sum.dominantChainID, s.ws.sc.TrackChainHits(ragel.TrackRaw, s.engine.ids.sstiReflect))
		}
		if want {
			s.sum.packerSignal = 1
			if s.templateDisplay() {
				t.Fatal("ignored independent evidence")
			}
		}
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
