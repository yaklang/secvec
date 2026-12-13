package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestAttributeTrackAndRange(t *testing.T) {
	e := getRulesEngine()
	const lead = `style="width:expression(confirm(`
	const end = `2))"`
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	for _, pr := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, tc := range []struct {
			prefix, match, tail string
			decoded             bool
		}{
			{"", lead, end, false},
			{"À propos 文本 ", lead, end, false},
			{"明細 ", escape(lead), escape(end), true},
			{`<p `, lead, end + `>label</p>`, false},
			{`note `, escape(lead), escape(end), true},
			{`text `, escape(escape(lead)), escape(escape(end)), true},
			{`<p `, strings.Replace(lead, "expression", "expr/**/ession", 1), end + `>`, true},
			{`<p `, `href="javascript:confirm(`, `2)"`, false},
			{`<p style="color:blue" `, lead, end, false},
			{`<p `, lead, end + ` ` + lead + end, false},
		} {
			raw := []byte(tc.prefix + tc.match + tc.tail)
			if _, err := pr.ScanStream(raw, 0, summaryStreamOptions(e, len(raw)), sc); err != nil {
				t.Fatal(err)
			}
			tr := ragel.TrackRaw
			if tc.decoded {
				tr = ragel.TrackDecoded
			}
			a, z := activeAttribute(sc, e, tr)
			if a != len(tc.prefix) || z != len(tc.prefix)+len(tc.match) {
				t.Errorf("input %q track %d: interval [%d,%d)", raw, tr, a, z)
			}
		}
		for _, v := range []string{
			`style="width:calc(10px + 2em)"`, `style="color:blue" title="expression(confirm(2))"`,
			`style="width:expression(width())"`, `style="width:expression()"`, `style="height:auto"`,
			`style="width:expression(" class="confirm(2))"`,
			`style="width:expression(third, confirm(2))"`,
			`data-style="width:expression(confirm(2))"`, `href="javascript:void(0)"`,
			`href="https://example.invalid/" title="confirm(2)"`, `Refer to expression(confirm(2))`,
			`href="https://example.invalid/?q=javascript:confirm(2)"`,
			`style="width:expression(`, `confirm(2))"`, strings.Repeat("~", 3) + "\n" + lead + end + "\n~~~",
		} {
			if _, err := pr.ScanStream([]byte(v), 0, summaryStreamOptions(e, len(v)), sc); err != nil {
				t.Fatal(err)
			}
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if _, z := activeAttribute(sc, e, tr); z != 0 {
					t.Errorf("attribute incorrectly recognized on %d in %q", tr, v)
				}
			}
		}
	}
}

func TestPayloadAttributeEvidence(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const lead = `style=width:expression(confirm(`
	for _, v := range []string{lead, url.QueryEscape(lead)} {
		for _, prefix := range []string{"", strings.Repeat("Ordinary paragraph with a short sentence.\n\n", 512)} {
			raw := []byte(prefix + v + "2))")
			r, err := m.DetectPayload(raw)
			if err != nil || r.Incomplete || !r.Alert || r.Review || r.Family != ClassXSS || r.Source != PayloadFromBehavior ||
				!r.Evidence.Localized || r.Evidence.DominantChain != "active_attribute" ||
				r.Evidence.ByteStart != len(prefix) || r.Evidence.ByteEnd != len(prefix)+len(v) || r.Evidence.Decoded != (v != lead) || r.ScannedBytes != len(raw) {
				t.Errorf("attribute at %d encoded %t, alert %t family %s source %s evidence %+v err %v", len(prefix), v != lead, r.Alert, r.Family, r.Source, r.Evidence, err)
			}
		}
	}
}
