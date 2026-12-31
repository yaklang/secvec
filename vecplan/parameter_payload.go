//go:build minirehs_regions

package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// These are closed, source-local relations. In particular, evidence in
// an adjacent attribute, string or database read cannot finish a call.
const (
	ParameterEvent uint64 = 1 << iota
	ParameterScript
	ParameterFrame
	ParameterMutation
	ParameterQuery
	ParameterFilter
	ParameterPredicate
	ParameterUnion
	ParameterExecution
	ParameterProgram
	ParameterInterpolation
	ParameterSearch
	ParameterTemplate
	ParameterResource
	ParameterNumericMarkup
	ParameterDuplicateSearch
)
const (
	pgap        = `[ \t\r\n]*`
	pspace      = `[ \t\r\n]+`
	pclose      = `(?s:.*)`
	pword       = `[a-zA-Z_][a-zA-Z_0-9]*`
	pcall       = `(?i:alert|prompt|confirm|eval|settimeout|setinterval|fetch)` + pgap + `\(`
	pstatements = `([a-zA-Z_.][a-zA-Z_.0-9]*\([^();"<>]*\)` + pgap + `;` + pgap + `)*`
	pbody       = pgap + pstatements + pcall
	pfilter     = `\(` + pword + `[~<>]?=[a-zA-Z0-9_ -]*\)`
	pspecial    = `(\(!` + pfilter + `\)|\(` + pword + `[~<>]?=[a-zA-Z0-9_* -]*\*[a-zA-Z0-9_* -]*\)|\([0-9]+=[0-9]+\)|\(!\(!\(=\)\)\))`
	pjoin       = `(` + pfilter + `|` + pspecial + `)`
	ptarget     = `(?i:window|top|parent|self|globalthis|frames|this)`
)

// Name fragments can be joined across comments, string concatenations
// and byte/code-unit escapes without materializing a folded spelling.
func bracketFunction(fn string) string {
	const between = `(['"]([ \t]|/\*[^*]*\*/)*\+([ \t]|/\*[^*]*\*/)*['"])?`
	const h = "0123456789abcdef"
	word := ""
	for j := 0; j < len(fn); j++ {
		c := fn[j]
		if j != 0 {
			word += between
		}
		word += `(` + string(c) + `|\\(x|u00)` + string([]byte{h[c>>4], h[c&15]}) + `)`
	}
	return `(?i:` + word + `)`
}
func ParameterRelations(limit int) (*ragel.ColumnForms, error) {
	symbols, err := docSymbols()
	if err != nil {
		return nil, err
	}
	const whereHead = `[ \t]*(true[ \t]*,|\{)` + pgap + `["']?[$]where["']?` + pgap + `:` + pgap
	const selector = `[?&](q|query)=`
	const base = `https?://[a-zA-Z0-9.-]+/([a-zA-Z0-9._-]+/)*search`
	const other = `[a-zA-Z_]+=[a-zA-Z0-9_.-]+`
	const command = `(?i:/bin/(ba|da|z|k)?sh|powershell|cmd[.]exe)`
	const access = `[$]_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\[[^;\]<>]+\]`
	const quoted = `("[^";<]*"|'[^';<]*')`
	const htmlOpen = `<[a-zA-Z][a-zA-Z0-9_-]*([ \t]+[a-zA-Z_-]+=` + quoted + `)*`
	const bracketStart = `(?s:(.*[^a-zA-Z0-9_])?)` + ptarget + pgap
	head, tail := fieldplan.CompileWireForms(bracketStart), fieldplan.CompileWireForms(pgap+`\(`)
	var spans []ragel.ColumnSpanSpec
	for _, name := range []string{"alert", "prompt", "confirm", "eval", "fetch"} {
		f := bracketFunction(name)
		for _, literal := range []string{`'` + f + `'`, `"` + f + `"`, `/` + name + `/[.]source`} {
			bracket, err := ragel.CompileASCIIClassifier([]string{`\[` + pgap + literal + pgap + `\]`}, 512)
			if err != nil {
				return nil, err
			}
			spans = append(spans, ragel.ColumnSpanSpec{Head: head, Value: bracket, Tail: tail})
		}
	}
	return ragel.CompileColumnForms(ragel.ColumnFormsSpec{Symbols: symbols, Reserved: "\x01\x02", Limit: limit, Forms: []string{
		pgap + htmlOpen + pspace + `(?i:on[a-z]+)` + pgap + `=` + pgap + `["']?` + pbody + pclose,
		pclose + `(?i:<script)([ \t]+(?i:type)=["'](?i:(text|application)/javascript)["'])?` + pgap + `>` + pbody + `[^<]*(?i:</script>)` + pclose,
		pclose + `(?i:<iframe)` + pspace + `(?i:src)` + pgap + `=` + pgap + `["'](?i:javascript):` + pgap + `((?i:void)\([0-9]+\);` + pgap + `)?` + pcall + pclose,
		`(?i:(` + pclose + `;)?` + pgap + `db[.]` + pword + `[.](insert|delete(one|many)?|drop|remove|update(one|many)?)[ \t]*\()` + pclose,
		whereHead + `(` + quoted + `|function` + pgap + `\([^)]*\)` + pgap + `\{[^}]*\})` + pgap + `\}?`,
		pclose + `\([&|](` + pspecial + `(` + pjoin + `)+\)|(` + pfilter + `)+` + pspecial + `(` + pjoin + `)*\)|` + pspecial + ` ` + `?\([&|]` + pfilter + `+` + pfilter + `\))` + pclose,
		pclose + `['"]` + pspace + `(?i:or|and)` + pspace + `[0-9]+` + pgap + `(=|<>|!=)` + pgap + `[0-9]+` + pgap + `(--.*|#.*)?`,
		pclose + `'` + pgap + `(?i:union)` + pspace + `((?i:all)` + pspace + `)?(?i:select)` + pspace + `[a-zA-Z0-9_*]` + pclose,
		`((` + pclose + `[;|&])?` + pgap + command + pspace + `-[a-zA-Z]+|` + pclose + `-e` + pspace + command + `[|;&]|` + pclose + `(?i:exec|system|popen)\(` + pgap + `(new String\[\]\{)?["']` + command + `([ \t]|["'],))` + pclose,
		`(?i:<[?]php)` + pspace + `(((?i:eval|exec|system|passthru)` + pgap + `\(` + pgap + `|(?i:include|require|echo|print)` + pspace + `)` + access + `|` + access + pgap + `\()` + `[^?]*[?]>`,
		pclose + `(?i:\$\{jndi:(ldap|ldaps|dns|rmi|http)://)[a-zA-Z0-9_:/.-]+\}` + pclose,
		base + `([?]` + other + `(&` + other + `)*)?` + selector + `[a-zA-Z0-9_.: /+\x01-]*\x01[a-zA-Z0-9_.: /+\x01-]*(&` + other + `)*`,
		pclose + `(\{\{|[$#]\{)` + pgap + `[0-9]+` + pgap + `[*+/-]` + pgap + `[0-9]+` + pgap + `\}\}?` + pclose,
		`[ \t]*(\.\./)+(?i:etc/(passwd|shadow|hosts|group)|proc/self/environ)` + pgap,
		pclose + `(?i:&#(60|x0*3c);script>)` + pbody + pclose,
		base + pclose + selector + pclose + selector + pclose,
	}, Spans: spans})
}
func ParameterHeaders() *ragel.TrackClassifier {
	const name = `[a-zA-Z][a-zA-Z0-9-]*:`
	const line = `(?i:x-[a-z0-9-]+-(ip|id)|x-(ip|id)):[ \t]*[a-zA-Z0-9:., -]+`
	return trackForms(fieldplan.CompileWireForms(`(?s:.*\r\n`+name+`.*)`, line+`(\r\n`+line+`)*`), completeTracks, 0)
}
