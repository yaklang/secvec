//go:build secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestLiteralDisplayGrammar(t *testing.T) {

	const ok = `{{i18n.Tr "shop.checkout_title"}}`
	const escaped = `{{i18n.Tr \"shop.checkout_title\"}}`
	for _, reader := range literalReaders(t) {
		check := func(text string, want int32) {
			t.Helper()
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				b := text
				if tr == ragel.TrackDecoded {
					b = strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
				}
				r := readLiteral(t, reader, []byte(b))
				got := r.claim.RawDisplay
				if tr == ragel.TrackDecoded {
					got = r.claim.DecodedDisplay
				}
				if got != want {
					t.Errorf("track %d for %q got %d, want %d", tr, text, got, want)
				}
			}
		}
		check(ok, secvec.DisplayLiteral)
		check(`<p>`+ok+` {{.Name}}</p>`, secvec.DisplayLiteral)
		check(ok+" "+ok, secvec.DisplayLiteral)
		check(`{{ translate "account.settings" }}`, secvec.DisplayLiteral)
		// A size alone lacks the quoted suffix that raised the cue.
		// Include a caption so the entire expression set must be valid.
		check(ok+` {{svg "icon-save" 1}}`, secvec.DisplayLiteral)
		check(`{{svg "icon-save" 256 "left small-2"}}`, secvec.DisplayLiteral)
		check(`{{svg "icon-save" 16}} {{.Title}} `+ok, secvec.DisplayLiteral)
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
		check(ok, secvec.DisplayLiteral)
	}
}
