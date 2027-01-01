//go:build minirehs_regions

package secvec_tests

import (
	"encoding/json"

	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestMorphemeHTTPDeclaredSingleView(t *testing.T) {
	a, b := morpheme.NewWorkspace(), morpheme.NewWorkspace()
	limit := int(morpheme.DefaultBudget().MaxDecodeBytes)
	for _, s := range []string{
		"tea & coffee 25% off",
		"items%20%26%20prices & (price + 1) = 2",
		"%26" + strings.Repeat("a", limit-3),
		"%26" + strings.Repeat("a", limit-2),
	} {
		for _, hypothesis := range []bool{false, true} {
			view := morpheme.FieldRequest{Hypothesis: hypothesis}
			a.ReduceField([]byte(s), morpheme.ModeJSON, view)
			view.SingleView = true
			b.ReduceField([]byte(s), morpheme.ModeJSON, view)
			if a.Status != b.Status || a.DerivedChanged() != b.DerivedChanged() ||
				!slices.Equal(a.EffectiveAtomsForCheck(), b.EffectiveAtomsForCheck()) ||
				!slices.Equal(a.EffectiveIslands(), b.EffectiveIslands()) ||
				!slices.Equal(a.PrimaryBoundaries(), b.PrimaryBoundaries()) ||
				a.ProjectVector() != b.ProjectVector() {
				t.Fatalf("declared view mismatch for %d bytes, hypothesis=%t", len(s), hypothesis)
			}
			if !hypothesis && len(s) > limit && !b.Status.HasOverflow() {
				t.Fatal("a long JSON field bypassed the derived-byte limit")
			}
		}
	}
}

func TestMorphemeHTTPPrivateViewsInLiteralJSON(t *testing.T) {
	x := morpheme.NewWorkspace()
	for _, single := range []bool{false, true} {
		const head, tail = "/notes?theme=", "day%2Dlight"
		x.ReduceField([]byte(head+tail), morpheme.ModeJSON, morpheme.FieldRequest{SingleView: single, Operand: true})
		b, ok := x.CompleteEscapedBinding()
		if !ok || string(b.Value.Bytes) != "day-light" || int(b.Value.RawStart) != len(head) || int(b.Value.RawEnd) != len(head+tail) {
			t.Errorf("lost inner binding or source range, single=%t", single)
		}
		const line = "alpha%0D%0Abeta:%20gamma%0d%0a"
		x.ReduceField([]byte(line), morpheme.ModeJSON, morpheme.FieldRequest{SingleView: single, Pair: true})
		p := x.CompleteEscapedLinePair()
		if p == nil || p.Outer || !p.Terminated || p.BreakStart != 5 || p.BreakEnd != 11 || int(p.RawEnd) != len(line) {
			t.Errorf("lost inner pair or source range, single=%t", single)
		}
		// Reusing the workspace for a literal field must not promote
		// the same punctuation into an unrequested decoded view.
		x.ReduceField([]byte(line), morpheme.ModeJSON, morpheme.FieldRequest{SingleView: single})
		if x.CompleteEscapedLinePair() != nil || x.DerivedChanged() {
			t.Errorf("private view escaped its field, single=%t", single)
		}
	}
}

func islandRequest(t *testing.T, mode, value string) ([]byte, []byte) {
	t.Helper()
	x := url.QueryEscape(value)
	input := "a=other&v=" + x + "&b=neutral"
	switch mode {
	case "http":
		input = "GET /orders?" + input + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
	case "json":
		j, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		x = string(j[1 : len(j)-1])
		input = "{\"a\":\"other\",\"v\":" + string(j) + ",\"b\":\"neutral\"}"
	}
	b, err := secvec.FrameModeBytes(mode, input)
	if err != nil {
		t.Fatal(err)
	}
	return b, []byte(x)
}

func TestMorphemeAblationsDoNotPromoteObservations(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	ws := morpheme.NewWorkspace()
	for _, probe := range []struct{ mode, input string }{
		{"payload", "invoice total = 1+2 = 3"},
		{"payload", "image_001.png"},
		{"query", "amount=6%2B5%3D11&method=like"},
		{"json", `{"doc":"Math 5+6=11","file":"image_001.png"}`},
		{"http", "GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + strings.Repeat("(", 40) + "3+4=7\r\n\r\n"},
	} {
		b, err := secvec.FrameModeBytes(probe.mode, probe.input)
		if err != nil {
			t.Fatal(err)
		}
		base, err := e.EvaluateInto(probe.mode, b, secvec.AblationB0Baseline, morpheme.RouteHybridBC, ws, w)
		if err != nil {
			t.Fatal(err)
		}
		for tier := secvec.AblationB1LexicalAtoms; tier <= secvec.AblationB6LearnedModel; tier++ {
			got, err := e.EvaluateInto(probe.mode, b, tier, morpheme.RouteHybridBC, ws, w)
			if err != nil || got.DetectorAlert != base.DetectorAlert || got.Review != base.Review ||
				got.Incomplete != base.Incomplete || got.ShadowWouldBlock != base.ShadowWouldBlock ||
				got.HasProvenSpan != base.HasProvenSpan || got.Family != base.Family ||
				got.RawStart != base.RawStart || got.RawEnd != base.RawEnd || got.MorphemeStatus.HasOverflow() {
				t.Errorf("mode=%s tier=%v baseline=%s got=%s err=%v", probe.mode, tier, base.Basis, got.Basis, err)
			}
		}
	}
}

func TestPartialParentKeepsCompleteChildExplanation(t *testing.T) {
	w := morpheme.NewWorkspace()
	var v secvec.PVec2x
	v[secvec.DimPrimTautology] = 1
	for _, word := range []string{"ОR", "OR", "ΑND"} {
		val := word + " 76=76--"
		w.Scan([]byte(val), morpheme.DefaultConfig())
		d := v.ExplainLabel(w, secvec.ClassSQLi, 1)
		if d.Family != secvec.ClassSQLi || d.Recovered || d.RawEnd > uint32(len(val)) || val[d.RawStart:d.RawEnd] != "76=76" {
			t.Errorf("%q has no independently anchored child: %+v", val, d)
		}
	}
	w.Scan([]byte("OR 76="), morpheme.DefaultConfig())
	if d := v.ExplainLabel(w, secvec.ClassSQLi, 1); d.Family != "" {
		t.Fatalf("partial child: %+v", d)
	}
}

func TestMorphemeDetachedChoiceExplanation(t *testing.T) {
	o := morpheme.NewWorkspace()
	const test = "(select 19)=19"
	const choice = "(case when " + test + " then first else last end)"
	for _, mode := range []morpheme.InputMode{morpheme.ModeQuery, morpheme.ModeForm} {
		raw := url.QueryEscape(choice)
		x := reduceEvidenceField(o, []byte(raw), mode, morpheme.FieldRequest{})
		if d := assessEvidence(t, secvec.IslandCombined, x); d.Recovered {
			t.Fatalf("field-independent recovery %+v", d)
		}
		if d := (&secvec.PVec2x{}).ExplainIslands(x); d.Family != "" {
			t.Fatalf("missing domain %+v", d)
		}
		d := (&secvec.PVec2x{secvec.DimPrimSQLFunc: 1}).ExplainIslands(x)
		if d.Family != secvec.ClassSQLi || d.Recovered || !d.Decoded || d.RawStart >= d.RawEnd || int(d.RawEnd) > len(raw) || raw[d.RawStart:d.RawEnd] != url.QueryEscape(test) {
			t.Errorf("invalid guard evidence %+v in %s", d, raw)
		}
	}
}

func TestMorphemeMemberRejectsSecondPercentLayer(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	v := url.QueryEscape(`{"page":1,"page":2}`)
	for _, m := range []string{"query", "form", "json", "http"} {
		b, _ := islandRequest(t, m, v)
		r, sh, out, err := d.ShadowResultInto(b, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || sh.WouldBlock() || r.Alert && out.Family == secvec.ClassJSONParser {
			t.Errorf("%s alert=%t family=%s block=%v err=%v", m, r.Alert, out.Family, sh.WouldBlock(), err)
		}
	}
}
