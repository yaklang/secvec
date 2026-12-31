//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Resolve harmless renderer names independently of the security
// vocabulary, across all cuts of both input views.
func TestWebArgumentBinding(t *testing.T) {
	scan := argumentContractPlan(t, argumentWeb, ragel.FieldPercent, nil)
	const draw = `<?php $brush='pa'."int"; $brush(3); ?>`
	replace := func(a, b string) string { return strings.Replace(draw, a, b, 1) }
	for _, tc := range []struct{ raw, want string }{
		{draw, "paint"},
		{strings.ReplaceAll(draw, "brush", "_brush"), "paint"},
		{strings.ReplaceAll(draw, "brush", "a"), "paint"},
		{replace("; ", "; /* palette */ "), "paint"},
		{replace("(3)", "/**/(/* a */3)"), "paint"},
		{replace("(3)", "($color)"), "paint"},
		{replace("(3)", "('green')"), "paint"},
		{replace("php ", "php\r\n") + "\r\n", "paint"},
		{`<?php $a='pa'; $b=$a.'int'; $b(4); ?>`, "paint"},
		{`<?php $a='int'; $b='pa'.$a; $b(4); ?>`, "paint"},
		{`<?php $a='pa'.'in'; $a=$a.'t'; $a(4); ?>`, "paint"},
		{`<?php $a='p'.'a'.'i'.'n'.'t'; $b='line'; $a(4); ?>`, "paint"},
		{`<?php $a='p'.'a'.'i'.'n'.'t'.'e'.'r'; $a(2); ?>`, "painter"},
		{`<?php $a='p'.'a'.'i'.'n'.'t'.'e'.'r'.'s'; $a(2); ?>`, ""},
		{`<?php $a='abcdefgh'.'ijklmnopq'; $a(1); ?>`, ""},
		{`<?php $a='paint'; $b=$a; $b(4); ?>`, ""},
		{`<?php $a='pa'; $b=$c.'int'; $b(4); ?>`, ""},
		{`<?php $a='pa'; $b=$a.'int'; $a(4); ?>`, ""},
		{`<?php $a='pa'.'int'; $a='line'; $a(4); ?>`, ""},
		{`<?php $a='pa'.'int'; $b='line'; $b(4); ?>`, ""},
		{`<?php $a='pa'.'int'; $a(${ 'col'.'ors' }[blue]); ?>`, "paint"},
		{`<?php $a='pa'.'int'; $a(${ 'col'.'ors' }[blue); ?>`, ""},
		{replace("brush", "Brush"), ""}, {replace("brush", "br%75sh"), ""},
		{replace("brush", "br/**/ush"), ""}, {replace("brush", " brush"), ""},
		{replace("(3)", "/*(3)"), ""}, {replace("(3)", "(3"), ""},
		{replace("?>", "? >"), ""}, {replace("pa", "pa "), ""},
		{replace("pa", "p%61"), ""}, {draw + "x", ""},
	} {
		for _, raw := range []string{tc.raw, strings.ReplaceAll(url.QueryEscape(tc.raw), "+", "%20")} {
			b := []byte(raw)
			for i := 0; i <= len(b); i++ {
				facts := scan(b, i)
				out, server, _ := vecplan.ServerOperands(facts)
				known := facts.Complete()
				if !known || len(out) > 16 || out != tc.want || server {
					t.Fatalf("cut=%d input=%q got %q want %q", i, raw, out, tc.want)
				}
			}
		}
	}
}

func TestWebArgumentLegacy(t *testing.T) {
	general := argumentContractPlan(t, argumentWeb|ragel.SyntaxTokens, ragel.FieldPercent, nil)
	web := argumentContractPlan(t, argumentWeb, ragel.FieldPercent, nil)
	// Complete quoted execution, import and shorthand indexing are
	// independent positive cases. A split close and a literal assignment
	// are not complete script evidence.
	want := []bool{true, false, true, false, false, false, true, true}
	for i, raw := range []string{
		"<?php $a=`draw`; ?>", "<?php $a=`draw`; ? >", "<?php $a=`draw blue rose`; ?>",
		"<?php $a=`draw blue rose`; ? >", "<?php $a='color'; ?>", "<?php\n$a='color'; ?>",
		`<?php include('/paint/theme/default.php'); ?>`, `<?= $colors['blue'] ?>`,
	} {
		a := ProjectOperandExecution(general([]byte(raw), len(raw)), HTTPBehaviorServerScript)
		x, kindX, okX := a.Script, a.Kind, a.Complete
		b := ProjectOperandExecution(web([]byte(raw), len(raw)), HTTPBehaviorServerScript)
		y, kindY, okY := b.Script, b.Kind, b.Complete
		if !okX || !okY || x != y || kindX != kindY || x != want[i] || (kindX == HTTPBehaviorServerScript) != want[i] || !want[i] && kindX != 0 {
			t.Errorf("legacy decision changed for %q", raw)
		}
	}
}
