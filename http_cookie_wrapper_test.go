package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Use a separate vocabulary of stationery labels. Compare the raw
// positions, not just equal strings at potentially different positions.
func TestCookieStationerySpans(t *testing.T) {
	labels := []string{"paper ", "book ", "note ", "ink ", "label ", "page ", "cover "}
	g, err := ragel.CompileCookieNamesWithFragmentPlan(ragel.CookieSchema{}, fieldplan.BindingKeys(), ragel.CookieFragmentPlan{
		Forms: fieldplan.CompileWireForms(labels...), First: cookieplan.Nice, Prefixes: 127, ContinueAfter: "e ",
	})
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithFragmentSuffixes(cookieplan.Suffixes()[2:]...)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	check := func(role ragel.FactID, rest string) {
		n++
		label := labels[role-cookieplan.Nice]
		raw := []byte("; " + label + rest + "  ;")
		c := g.Read(raw)
		var e ragel.CookieEvent
		if !c.Next(&e, nil, false) {
			t.Fatalf("missing event %d", n)
		}
		b := raw[e.Start:e.End]
		if len(b) <= len(label) {
			return
		}
		args := trimScalar(b[len(label):])
		arg, tail := programWord(args)
		var want []byte
		direct := false
		switch role {
		case cookieplan.Nice:
			more, op := programWord(tail)
			if string(arg) == "-n" && fieldplan.TokenUnit(more).HasAny(fieldplan.UnitDecimal) {
				want = op
			}
		case cookieplan.Buffer:
			if len(arg) == 3 && arg[0] == '-' && strings.ContainsRune("oie", rune(arg[1])) && strings.ContainsRune("L0", rune(arg[2])) {
				want = tail
			}
		case cookieplan.Lock:
			if fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitFile) {
				want = tail
			}
		case cookieplan.Make:
			direct = (string(arg) == "-f" || string(arg) == "--file") && fieldplan.TokenUnit(tail).HasAny(fieldplan.UnitStage)
		case cookieplan.Script:
			op, out := optionValue(tail)
			if (string(arg) == "-c" || string(arg) == "--command") && fieldplan.TokenUnit(out).HasAny(fieldplan.UnitFile) {
				want = op
			}
		case cookieplan.Parallel:
			op, out := optionValue(args)
			marker, _ := programWord(out)
			if string(marker) == ":::" {
				want = op
			}
		case cookieplan.Detached:
			if len(args) > 1 && args[len(args)-1] == '&' {
				want = trimScalar(args[:len(args)-1])
			}
		}
		x := e.FragmentSpan
		if e.Has(cookieplan.MakeBody) != direct || (x.Start == 0) != (len(want) == 0) || int(x.End-x.Start) != len(want) ||
			len(want) > 0 && (&b[x.Start] != &want[0] || uint64(x.Forms) != cookieplan.OptionForms().Classify(want)) {
			t.Fatalf("interval drift %d role %d: %d..%d vs width %d", n, role, x.Start, x.End, len(want))
		}
		d := fielddecision.CookieOperandDetail{Start: x.Start, End: x.End, Direct: direct, Simple: x.Forms&cookieplan.OperandSimple != 0, Staged: x.Forms&cookieplan.OperandStage != 0, Launch: x.Forms&cookieplan.OperandLaunch != 0}
		r := fielddecision.ResolveCookieOperands(fielddecision.CookieOperands{Width: len(b), Wrapper: true}, d)
		got := r == fielddecision.OperandPresent || r&fielddecision.CheckWrapper != 0 && completeLaunchBytes(b[x.Start:x.End])
		if got != (len(b) <= 512 && (direct || optionOperation(want))) {
			t.Fatalf("operand drift %d", n)
		}
	}
	for _, value := range []string{"tea", "tea tea", "\tleaf\v", "\fPaper", "'Sky Blue'", "'  sky  '", "'  '", "'sky\r\n'", `"green leaf"`, "'tea", "''", "\v", "春天", "tea & tea", "tea&", "a\tb", "one\ntwo", "tea\x00", "", strings.Repeat("a", 515)} {
		for _, gap := range []string{" ", "\t", " \v\f", "\v", ""} {
			for _, pad := range []string{"", "\t", "\v ", " \t\f"} {
				check(cookieplan.Nice, pad+"-n"+gap+"2"+gap+value+pad)
				check(cookieplan.Buffer, pad+"-oL"+gap+value+pad)
				check(cookieplan.Lock, pad+"/paper"+gap+value+pad)
				check(cookieplan.Make, pad+"-f"+gap+"/paper"+pad)
				check(cookieplan.Script, pad+"-c"+gap+value+gap+"/paper"+pad)
				check(cookieplan.Parallel, pad+value+gap+":::"+gap+"paper"+pad)
				check(cookieplan.Detached, pad+value+gap+"&"+pad)
			}
		}
	}
}

func TestCookieWrapperOuterCoverage(t *testing.T) {
	// The separate first-word coverage test protects this vocabulary
	// against additions in the shared launcher, including path aliases.
	words := cookieplan.LaunchPrefixes()
	for _, name := range []string{"nice", "stdbuf", "flock", "make", "script", "ssh", "parallel"} {
		for _, set := range [][]string{words.Exact, words.FoldASCII} {
			for _, w := range set {
				if strings.EqualFold(strings.TrimSpace(w), name) {
					t.Fatal("revisit overlap of wrapper and outer grammar")
				}
			}
		}
	}
}
