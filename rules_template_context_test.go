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
		// A size alone lacks the quoted suffix that raised the cue.
		// Include a caption so the entire expression set must be valid.
		check(ok+` {{svg "icon-save" 1}}`, displayLiteral)
		check(`{{svg "icon-save" 256 "left small-2"}}`, displayLiteral)
		check(`{{svg "icon-save" 16}} {{.Title}} `+ok, displayLiteral)
		for _, text := range []string{
			ok[:len(ok)-1], ok + "{{", "{{" + ok, ok + "}", ok + " ; }}", "}} + " + ok, ok + `{{input}}`, ok + `{{.Name.Other}}`,
			`{{t "unclosed}}` + ok, `{{t "a%"}}`, `{{t "a..b"}}`, `{{t "a/"}}`, `{{t "x" .Arg}}`,
			`{{t "a" | filter}}`, `{{t "a"()}}`, `{{helper "title"}}`, ok + `{% block %}`, ok + `{{1 + 2}}`,
			ok + escaped, `{{t \"a"}}`, `{{t "a\"}}`, `{{t ""}}`, `{{t "` + strings.Repeat("a", 97) + `"}}`,
			"{{.Title}}", "{{end}}", "", strings.Repeat("{", 128) + ok,
		} {
			check(text, 0)
		}
		for _, text := range []string{
			`{{svg "icon" 0}}`, `{{svg "icon" 004}}`, `{{svg "icon" 257}}`,
			`{{svg "icon" -1}}`, `{{svg "icon"8}}`, `{{svg "icon" 16"x"}}`, `{{svg "icon" 1 2}}`,
			`{{svg "icon" 12 "x" "y"}}`, `{{svg "icon" 12 ".class"}}`, `{{svg "icon" 12 ""}}`,
			`{{svg "icon" 12 \"class\"}}`, `{{svg "icon" 12 "x;"}}`, `{{svg "icon" 12 "a--b"}}`,
			`{{svg "icon" 16 | filter}}`, `{{svg "icon" .Size}}`, `{{svg "icon" 16 (fn)}}`,
			`{{t "icon" 16}}`, `{{svg "icon" 16}} {{t "label" 18}}`,
		} {
			check(ok+" "+text, 0)
		}
		// A failed match and a previously populated decoded lane must not
		// influence a later, unrelated input in this scratch.
		check(ok, displayLiteral)
	}
}
