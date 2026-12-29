package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
)

// Use ordinary note/list delimiters. Only the suffix projections and
// the pre-existing operand oracles are under comparison.
func TestCookieOrdinaryEndpointDetail(t *testing.T) {
	g, err := ragel.CompileListNamesWithFragmentPlan(ragel.ListSchema{Fields: ragel.ListSpec{Syntax: cookieplan.Syntax()}}, fieldplan.BindingKeys(),
		ragel.ListFragmentPlan{Forms: fieldplan.CompileWireForms("note ", "list,"), First: cookieplan.Ping, Prefixes: 3, ContinueAfter: "ol"})
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithFragmentSuffixes(cookieplan.Endpoint(), cookieplan.Reference())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	check := func(text string, isList, want bool) {
		n++
		want = want && len(strings.TrimRight(text, " \t\r\n")) <= 512
		raw := []byte("; " + text)
		c := g.Read(raw)
		var e ragel.ListEvent
		if !c.Next(&e, nil, false) {
			t.Fatalf("case %d: no event", n)
		}
		f := fielddecision.CookieOperands{Width: e.End - e.Start, Ping: e.Has(cookieplan.Ping), Transfer: e.Has(cookieplan.Transfer)}
		d := fielddecision.CookieOperandDetail{Host: e.Has(cookieplan.HostComplete), HostLetter: e.Has(cookieplan.HostLetter), IPv4: e.Has(cookieplan.HostIPv4), Reference: e.Has(cookieplan.ReferenceComplete)}
		p := fielddecision.ResolveCookieOperands(f, d)
		if (p == fielddecision.OperandPresent) != want || p&(fielddecision.CheckPing|fielddecision.CheckTransfer) != 0 || f.Transfer != isList {
			t.Fatalf("case %d: got %v want %v", n, p, want)
		}
	}
	hosts := []string{"a.b", "book.invalid", "0.0.0.0", "1.12.255.8", "01.1.2.3", "1.2.3.256", "1.23", "123.4-2", "1.23.Z", "ab-c.de", "-ab.ce", "name-.txt", "a..b", "abc", "a.b.", "a.树", "[a.b]", "a.b:9", "a.b/c"}
	for _, i := range []int{62, 63, 64} {
		hosts = append(hosts, strings.Repeat("z", i)+".ab")
	}
	for _, i := range []int{60, 61, 62, 63} {
		hosts = append(hosts, strings.Repeat(strings.Repeat("x", 63)+".", 3)+strings.Repeat("a", i))
	}
	for _, h := range hosts {
		for _, prefix := range []string{"", "\v", "-c 2 ", "-n000\t", "-C 1 ", "-c\v1 ", "-c 1234 ", "-n\t 9\t\f"} {
			for _, tail := range []string{"", " \t", "\v", "\f \v", " note"} {
				x := prefix + h + tail
				check("note "+x, false, networkOperand("ping", trimScalar([]byte(x))))
			}
		}
		for _, scheme := range []string{"//", "HTTPS://", "http:/", ""} {
			for _, tail := range []string{"", ":00129", ":123456", "/notes/四", "/?page", "#1", "/two words", "/end}", "?末"} {
				ref := scheme + h + tail
				want := unbrokenTransfer([]byte(ref)) && browserAuthority([]byte(ref))
				for _, list := range []string{"", "春,", ",", "a,,", "a b,", "//" + strings.Repeat("v", 254) + ","} {
					ok := list != "," && list != "a,," && list != "a b,"
					check("list,"+list+ref+"}", true, ok && want)
				}
			}
		}
	}
}
