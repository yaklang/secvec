package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestLiteralDisplayGrammar(t *testing.T) {
	e := getRulesEngine()
	const ok = `{{i18n.Tr "shop.checkout_title"}}`
	const escaped = `{{i18n.Tr \"shop.checkout_title\"}}`
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(text string, want int32) {
			t.Helper()
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				b := text
				if tr == ragel.TrackDecoded {
					b = strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
				}
				if _, err := p.ScanStream([]byte(b), 0, summaryStreamOptions(e, len(b)), sc); err != nil {
					t.Fatal(err)
				}
				got := int32(0)
				if verifiedDisplay(e, sc, tr) {
					got = sc.TrackReg(tr, e.regs.displayExpression)
				}
				if got != want {
					t.Errorf("track %d for %q got %d, want %d", tr, text, got, want)
				}
			}
		}
		check(ok, displayLiteral)
		check(`<p>`+ok+` {{.Name}}</p>`, displayLiteral)
		check(ok+" "+ok, displayLiteral)
		check(`{{ translate "account.settings" }}`, displayLiteral)
		for _, text := range []string{
			ok[:len(ok)-1], ok + "{{", "{{" + ok, ok + "}", ok + " ; }}", "}} + " + ok, ok + `{{input}}`, ok + `{{.Name.Other}}`,
			`{{t "unclosed}}` + ok, `{{t "a%"}}`, `{{t "a..b"}}`, `{{t "a/"}}`, `{{t "x" .Arg}}`,
			`{{t "a" | filter}}`, `{{t "a"()}}`, `{{helper "title"}}`, ok + `{% block %}`, ok + `{{1 + 2}}`,
			ok + escaped, `{{t \"a"}}`, `{{t "a\"}}`, `{{t ""}}`, `{{t "` + strings.Repeat("a", 97) + `"}}`,
			"{{.Title}}", "{{end}}", "", strings.Repeat("{", 128) + ok,
		} {
			check(text, 0)
		}
		// A failed match and a previously populated decoded lane must not
		// influence a later, unrelated input in this scratch.
		check(ok, displayLiteral)
	}
}
