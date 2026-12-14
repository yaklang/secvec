package secvec

import (
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Compare the incremental recognizer with an independent anchored grammar.
// The corpus mutates the argument list, never the outer delimiters.
func FuzzIconArguments(f *testing.F) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { sc.Close() })
	const (
		padding = `[ \t]*`
		gap     = `[ \t]+`
		size    = `(?:[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-6])`
		classes = `[A-Za-z0-9]+(?:[-_ ][A-Za-z0-9]+)*`
	)
	for _, s := range []string{` 1`, ` 256 "left btn-2"`, ` 257`, ` 1"label"`, ` 0`, ` 9 "a" "b"`, ` 24 .Class`, ` 1 ""`, ` 16 "` + strings.Repeat("a", 97) + `"`} {
		f.Add(s)
	}
	compile := func(quote string) *regexp.Regexp {
		q := regexp.QuoteMeta(quote)
		return regexp.MustCompile("^" + gap + size + "(?:" + gap + q + "(" + classes + ")" + q + ")?" + padding + "$")
	}
	literal, escaped := compile(`"`), compile(`\"`)
	f.Fuzz(func(t *testing.T, args string) {
		if len(args) > 180 || strings.ContainsAny(args, "{}") {
			return
		}
		for _, quote := range []string{`"`, `\"`} {
			re, tail := literal, args
			if quote == `\"` {
				re, tail = escaped, strings.ReplaceAll(args, `"`, quote)
			}
			body := []byte(`{{svg ` + quote + "icon-save" + quote + tail + "}}")
			if _, err := e.prog.ScanStream(body, 0, summaryStreamOptions(e, len(body)), sc); err != nil {
				t.Fatal(err)
			}
			match := re.FindStringSubmatch(tail)
			want := match != nil && len(match[1]) <= 96
			got := sc.TrackHasFlag(ragel.TrackRaw, e.flags.sizedIcon) && sc.TrackReg(ragel.TrackRaw, e.regs.displayExpression) >= displayLiteral
			if want != got {
				t.Fatalf("icon arguments %q, sized %t, expected %t", tail, got, want)
			}
		}
	})
}
