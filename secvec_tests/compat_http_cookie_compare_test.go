package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
)

func TestCookieLinkedEvidenceScope(t *testing.T) {
	for _, p := range []fielddecision.OperandPlan{0, fielddecision.OperandPresent, fielddecision.CheckLaunch, fielddecision.CheckWrapper} {
		for _, a := range []bool{true, false} {
			for _, b := range []bool{true, false} {
				want := p
				if p == fielddecision.CheckLaunch && a != b {
					want = 0
					if a {
						want = fielddecision.OperandPresent
					}
				}
				if got := fielddecision.ResolveCookieEquality(p, false, a, b); got != want {
					t.Fatal("incomplete evidence escaped its role")
				}
				if got := fielddecision.ResolveCookieEquality(p, true, a, b); got != p {
					t.Fatal("unknown comparison changed the pending decision")
				}
			}
		}
	}
	receiver := fieldplan.CompileWireForms(cookieplan.LinkedWords().Receiver)
	words := strings.Split(cookieplan.FragmentPOSIX, "|")
	words = append(words, "pypy", "python", "python3.11.2", "python000.2", "perl5", "perl.", "pypy1234", "python1..2", "python1.2.3.4", "Ruby", "paper")
	for _, w := range words {
		for _, path := range []string{"", "/bin/", "/usr/bin/"} {
			label := path + w
			token := []byte(label)
			role := fieldplan.ProgramClass(token)
			wantHead := role == "transfer"
			expected := false
			switch role {
			case "shell", "python", "perl", "php", "ruby", "node", "lua":
				expected = true
			}
			v := fieldplan.ReceiverEntry().Start()
			proof := v.Feed(token, true)
			if proof.Status != 0 || (proof.Output&fieldplan.PhrasePipeline != 0) != expected {
				t.Fatal("receiver continuation differs from the independent role list")
			}
			if (receiver.Classify(token) != 0) != expected {
				t.Fatal("receiver vocabulary differs from the original word class")
			}
			c := cookieplan.ScreenFields().Read([]byte("; " + label + " notes"))
			var e ragel.ListEvent
			if !c.Next(&e, nil, false) || e.Has(cookieplan.LinkedHead) != wantHead || e.Has(cookieplan.LinkUnknown) || e.Has(cookieplan.LinkEqual) || e.Has(cookieplan.LinkDifferent) {
				t.Fatal("first word selected an unrelated role")
			}
		}
	}
}
