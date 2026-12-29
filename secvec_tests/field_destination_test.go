//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// The parent origin is intentionally supplied after release. No reference
// membership or path query should require the original spelling then.
func TestFieldDestinationSections(t *testing.T) {
	views := plans.ParameterViews()
	escape, err := ragel.CompileEscapePlan(ragel.EscapeOptions{Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		t.Fatal(err)
	}
	layout := vecplan.CompileDestinationLayout(views.LiteralUTF8, escape, 6144)
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{{Text: "example"}})
	if err != nil {
		t.Fatal(err)
	}
	b := ragel.NewBuilder()
	b.RuleFlag(0, b.LitI("sample"))
	if b.ObserveJSONMasks(2048, m) != nil || b.ObservePercentMasks(views.FormUTF8, 6144, m) != nil || b.ObserveReferenceLayout(layout) != nil {
		t.Fatal("register view plans")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const web = "https://alpha.example"
	const nested = "/go?url=https://alpha.example"
	const host = "https://beta.test"
	long := strings.Repeat("x", 600)
	raw := ragel.ViewSpec{Kind: ragel.ViewRaw}
	pct := ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: views.LiteralUTF8}
	strict := ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true}
	inputs := []struct {
		label, text string
		v           ragel.ViewSpec
	}{
		{"origin", web, raw}, {"child", nested, raw}, {"ordinary", web + "/library", raw},
		{"external", host + nested, raw}, {"internal", web + nested, raw},
		{"reserved", host + "/go?callback=" + web, raw}, {"separated", "url=" + web, raw},
		{"key", "url", raw}, {"bare", "=", raw}, {"partial", "https:", raw},
		{"expanded", web + "/admin", raw}, {"encoded", "h%74tps://alpha.example", pct},
		{"escaped", "https:\\/\\/alpha.example", strict}, {"fork", "h%74tps:\\/\\/alpha.example", strict},
		{"jsonAfterPercent", "%252f%252falpha\\u002eexample", strict},
		{"sameJSONAfterPercent", "%252f%252falpha\\u002eexample", raw},
		{"childOther", host + "/go?url=https%3A%2F%2Falpha.example", raw},
		{"childFirst", "/go?url=" + web + "&url=" + host, raw},
		{"longA", "https://" + long + ".alpha.example", raw}, {"longB", "https://" + long + ".beta.test", raw},
		{"short", "http:x//", raw}, {"mark", "location: note\r\nlocation: " + web, raw},
		{"visible", "https://alpha.example#beta.test", raw}, {"same", web + "#one.alpha.example", raw},
		{"referral", "/go?url=" + host + "&url=" + web, raw}, {"local", "/go?url=" + host, raw},
		{"cap", "https://" + strings.Repeat("z", 6136), raw}, {"emoji", "https://z.example/🌲", strict},
		{"unknown", "%2", pct}, {"wide", strings.Repeat("z", 6145), raw},
	}
	saved := make(map[string]ragel.ReferenceSections)
	delivered := 0
	for round := 0; round < 2; round++ {
		if err = s.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 8192}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
			delivered++
			tc := inputs[o.Meta().Index]
			z, ok := layout.Sections(o, tc.v)
			if tc.label == "unknown" || tc.label == "wide" {
				if ok {
					t.Fatalf("%s cannot commit", tc.label)
				}
				return
			}
			if !ok {
				t.Fatalf("%s missing facts", tc.label)
			}
			if round == 0 {
				saved[tc.label] = z
			} else if z != saved[tc.label] {
				t.Fatalf("%s depended on previous region", tc.label)
			}
		}); err != nil {
			t.Fatal(err)
		}
		for k := range inputs {
			i := k
			if round != 0 {
				i = len(inputs) - 1 - k
			}
			if _, err = s.Push(i, []byte(inputs[i].text)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = s.Finish(); err != nil {
			t.Fatal(err)
		}
	}
	if delivered != len(inputs)*2 {
		t.Fatal(delivered)
	}
	clear(inputs)
	get := func(name string, origin projector.Origin) projector.Destination {
		t.Helper()
		z, ok := saved[name]
		if !ok {
			t.Fatalf("missing %s", name)
		}
		return projector.ProjectDestination(&z, origin)
	}
	empty := projector.Origin{}
	parent := get("origin", empty)
	if parent.HostHash == 0 || !parent.StartsHTTPS || parent.HostHash != get("encoded", empty).HostHash || parent.HostHash != get("escaped", empty).HostHash {
		t.Fatal("source and derived spellings did not agree")
	}
	origin := projector.Origin{Host: parent.HostHash, Domain: parent.DomainHash}
	if !get("child", empty).DelegatedMatched || get("child", origin).DelegatedMatched ||
		!get("external", origin).DelegatedMatched || get("internal", empty).DelegatedMatched ||
		get("reserved", origin).DelegatedMatched || !get("referral", origin).DelegatedMatched {
		t.Fatal("nested target and parent origin were conflated")
	}
	if get("sameJSONAfterPercent", empty).RefFormKind != 0 || get("jsonAfterPercent", empty).RefFormKind != 1 || get("jsonAfterPercent", origin).RefFormKind != 0 ||
		!get("childOther", empty).DelegatedMatched || !get("childFirst", origin).DelegatedMatched {
		t.Fatal("late child or JSON fork lost its earlier percent state")
	}
	if !get("separated", empty).RootStartsHTTPS || get("key", empty).RootStartsHTTPS ||
		get("ordinary", empty).PathFirstSegHits != 0 || get("expanded", empty).PathFirstSegHits == 0 ||
		get("short", empty).TailFirstByte != '/' || !get("mark", empty).HeaderSplitMatched ||
		!get("visible", empty).FragmentHasHostSuffix || get("same", empty).FragmentHasHostSuffix {
		t.Fatal("prefix, member or boundary evidence differs")
	}
	a, c := get("longA", empty), get("longB", empty)
	if a.Facts.Status&ragel.Overflow == 0 || c.Facts.Status&ragel.Overflow == 0 || a.DomainHash == 0 || a.DomainHash != parent.DomainHash || a.DomainHash == c.DomainHash || a.HostHash == c.HostHash {
		t.Fatal("an over-budget grammar must retain an independent domain comparison")
	}
	for _, label := range []string{"key", "bare", "partial", "ordinary", "emoji"} {
		q := get(label, origin)
		if q.Facts.Status&ragel.Overflow != 0 || q.RefFormKind != 0 || q.DelegatedMatched || q.UserHasInternalIP || q.WrapperMatched {
			t.Fatalf("%s retained another field's evidence", label)
		}
	}
}
