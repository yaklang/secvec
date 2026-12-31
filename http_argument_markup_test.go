//go:build minirehs_regions

package secvec

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestElementKeyBinding(t *testing.T) {
	scan := argumentContractPlan(t, argumentLookup, ragel.FieldPercent, map[string]string{"paint": "dialog"})
	const expr = "key=<b>paint</b>;palette[key](4)"
	for _, tc := range []struct {
		s  string
		ok bool
	}{
		{expr, true}, {expr + ";", true}, {url.QueryEscape(expr), true},
		{strings.Replace(expr, "key=", "Key=", 1), false},
		{strings.Replace(expr, "[key]", "[tag]", 1), false},
		{strings.Replace(expr, "[key]", "[k%65y]", 1), false},
		{strings.Replace(expr, "paint", "color", 1), false},
		{strings.Replace(expr, "</b>", "</i>", 1), false},
		{strings.Replace(expr, ";", "", 1), false},
		{expr[:len(expr)-1], false}, {expr + "text", false},
		{"key=<b>paint</b>;palette[other](4);palette[key](4)", false},
	} {
		b := []byte(tc.s)
		for i := 0; i <= len(b); i++ {
			facts := scan(b, i)
			found, complete := vecplan.ElementOperand(facts), facts.Complete()
			if !complete || found != tc.ok {
				t.Fatalf("cut=%d input=%q want=%t", i, tc.s, tc.ok)
			}
		}
	}
}

func TestEmbeddedAccessBinding(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	const src = `src="https://cdn.example.test/viewer"`
	const permission = `allowScriptAccess="always"`
	const asset = `<embed ` + src + ` ` + permission + `>`
	for _, opt := range []HTTPStructureOptions{{}, {Mode: HTTPStructureAll}, {Mode: HTTPStructureAdaptive}, {Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: argumentWeb, HTMLAttributes: true}}, {Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxHTML, MaxTokens: 4}}, {}} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for i, row := range []struct {
			v        string
			expected bool
		}{
			{asset, true},
			{`<EMBED ` + permission + " " + src + `>`, true},
			{`<embed src="https://cdn.example.test/document.pdf">`, false},
			{`<embed src="viewer" ` + permission + `>`, false},
			{`<embed src="https://" ` + permission + `>`, false},
			{`<embed src="https:///viewer" ` + permission + `>`, false},
			{`<embed ` + src + " " + src + " " + permission + `>`, false},
			{`<embed ` + src + `><embed ` + permission + `>`, false},
			{`<embed ` + src + ` ` + permission, false},
			{`<embed ` + src + ` ` + permission + ` ` + permission + `>`, false},
			{strings.Replace(asset, "always", "sameDomain", 1), false},
			{strings.Replace(asset, "always", "alwaysLater", 1), false},
			{strings.Replace(asset, "allowScriptAccess", "title", 1), false},
			{strings.Replace(asset, "allowScriptAccess", "xllowScriptAccess", 1), false},
			{strings.Replace(asset, "embed", "video", 1), false},
		} {
			raw := businessQuery("preview=" + url.QueryEscape(row.v))
			r, s, e := d.ShadowInto(raw, cfg, nil, &w, HTTPShadowOptions{Input: HTTPInputComplete})
			if e != nil || (r.Evidence.Kind == HTTPBehaviorActiveMarkup) != row.expected || row.expected && (!r.Alert || r.Incomplete || s.WouldBlock() || s.Basis != HTTPBasisUnknown) {
				t.Errorf("mode %d row %d: %v %v %v %v", opt.Mode, i, r.Evidence, r.Alert, s.Basis, e)
			}
			if !opt.Track.HTMLAttributes {
				for i := range r.Regions.Fields {
					if proj, yes := w.RegionStructure(i); yes && proj.HTMLAttributes != (HTMLAttributeProjection{}) {
						t.Fatal("leaked private binding")
					}
				}
			}
		}
	}
}

// Test token ownership without constructing an active document.
func TestWrappedMarkupRoles(t *testing.T) {
	role := argumentContractSymbols(t)

	seq := []ragel.Role{'>', role("script"), '<', '/', role("owner"), '>', '>',
		role("dialog"), '(', role("number"), ')', ';', '<', '<', '/', role("owner"), '>',
		'/', role("script"), '<', '/', role("owner"), '>', '>'}
	check := func(roles []ragel.Role, gap int) bool {
		var gaps []int
		if gap >= 0 {
			gaps = []int{gap}
		}
		relation := vecplan.RoleRelations(roles, gaps)
		return relation.Wrapped()
	}
	for _, skip := range [][]ragel.Role{nil, {role("number")}, {';'}, {role("number"), ';'}} {
		var roles []ragel.Role
		for _, c := range seq {
			if !slices.Contains(skip, c) {
				roles = append(roles, c)
			}
		}
		if !check(roles, -1) || check(append(roles, ';'), -1) {
			t.Fatal("call boundary changed")
		}
		for j, c := range roles {
			if check(roles, j) || check(roles[:j], -1) {
				t.Fatalf("accepted gap or truncation at %d", j)
			}
			roles[j] = role("name")
			if check(roles, -1) {
				t.Fatalf("accepted unrelated token at %d", j)
			}
			roles[j] = c
		}
	}
	s := ragel.SyntaxSummary{Processed: 53, Bytes: 53}
	if !vecplan.WrappedInvocation(1, 53, s) {
		t.Fatal("lost complete invocation")
	}
	s.Processed++
	if vecplan.WrappedInvocation(1, 53, s) {
		t.Fatal("accepted trailing bytes")
	}
	s.Processed--
	s.Markup.Status = ragel.SyntaxTruncated
	if vecplan.WrappedInvocation(1, 53, s) {
		t.Fatal("accepted truncated markup")
	}
}

// The short-name ID must survive the field decoder's first fork.
// A harmless label can never provide the executable tag or the call.
func TestWrappedMarkupIdentity(t *testing.T) {
	scan := argumentContractPlan(t, argumentWeb, ragel.FieldPercent, nil)
	for _, tc := range []struct {
		v     string
		owner bool
	}{
		{"<</Label%3E", true}, {"%3C%3C%2FTiLe%3e", true},
		{"<</tag2>", false}, {"<</longerthantheshortid>", false}, {" <</tile>", false},
		{"<</tile >", false}, {"<</tile>label", false}, {"<</tile>label</tile>>paint()", false},
	} {
		b := []byte(tc.v)
		for i := 0; i <= len(b); i++ {
			facts := scan(b, i)
			bound, first, parent := vecplan.WrappedOperand(facts)
			known := facts.Complete()
			if !known || bound || first != tc.owner || parent != tc.owner {
				t.Fatalf("wrong owner state at %d for %q", i, tc.v)
			}
		}
	}
}
