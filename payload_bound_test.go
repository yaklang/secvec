package secvec

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestReturnedPredicate(t *testing.T) {
	const check = "return 'blue' == 'blue' && '' == '"
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"';" + check, true},
		{`"; return "role_a"==="role_a"||""==="`, true},
		{"';return 'team'=='team'&&''=='", true},
		{check, false},
		{"';" + check + "'", false},
		{"';" + strings.Replace(check, "blue", "Blue", 1), false},
		{"';" + strings.Replace(check, "==", "=", 1), false},
		{"';" + strings.Replace(check, "&&", "&", 1), false},
		{"';" + strings.Replace(check, "''", "'open'", 1), false},
		{"';" + strings.Replace(check, "return", "example", 1), false},
		{"\";" + check, false},
		{"';" + check + "note", false},
		{"';" + check + " other='", false},
		{"';" + strings.Replace(check, "blue", "blue\\", 1), false},
		{"function ready() { return 'blue' == 'blue' && '' == ''; }", false},
	} {
		s := newPayloadStream([]byte(tc.input))
		if !s.next() {
			t.Fatal(s.err)
		}
		var d PayloadDetection
		ok := s.boundScalar(&d)
		if ok != tc.want || ok && (!d.Alert || d.Review || d.Family != ClassNoSQLiLDAPi ||
			d.Source != PayloadFromBehavior || d.Evidence.DominantChain != "returned_predicate" ||
			!d.Evidence.Localized || d.Evidence.Decoded || d.Evidence.ByteStart != 0 || d.Evidence.ByteEnd != len(tc.input)) {
			t.Errorf("predicate match=%v on %q", ok, tc.input)
		}
		if s.boundScalar(&PayloadDetection{Prediction: Prediction{AllowlistVetoed: true}}) || s.boundScalar(&PayloadDetection{Alert: true}) {
			t.Error("overrode a prior decision")
		}
		s.close()
	}
}

func TestBoundScalarGuards(t *testing.T) {
	for _, text := range []string{
		"select @@counter", "print @@counter", "or 2 between 1 and 5", "and 6 between 2 and 8",
		"declare @x varchar(4) set @y = 0x0123", "declare @x varchar(4) set @x = 0x1234ZZ",
		"declare @x varchar(4) set @x = 0x0123 and more", "or 12 note --'",
		"note {{ 1 * 3 }}", "{{ 3 * 4 }} more", "{{ 1 * 3 %>", "out={{ 3 * 4 + 2 }}",
		"out__1={{ 1 * 3 }}", "out_={{ 1 * 3 }}", "1_out={{ 1 * 3 }}",
		"{{ 3 * 4 }}\x00", strings.Repeat("a_", 16) + "n={{2*3}}",
	} {
		s := newPayloadStream([]byte(text))
		if !s.next() {
			t.Fatal(s.err)
		}
		for _, family := range []string{ClassSSTI, ClassSQLi} {
			d := PayloadDetection{Prediction: Prediction{IsAttack: true, Label: family}}
			if s.boundScalar(&d) || d.Alert || d.Evidence.Localized {
				t.Errorf("accepted %q as %s", text, family)
			}
		}
		s.close()
	}
}

func TestBoundScalarWitness(t *testing.T) {
	for _, ex := range []struct{ raw, witness, label string }{
		{"declare @t varchar(8) set @t = 0x0102 ...", "declare @t varchar(8) set @t = 0x0102", ClassSQLi},
		{"or 21 --'", "or 21 --'", ClassSQLi},
		{"sum_val={{ 3 * 4 }}", "{{ 3 * 4 }}", ClassSSTI},
		{"sum_12=<%= 3 * 4 %>", "<%= 3 * 4 %>", ClassSSTI},
		{"sum_2_out={{ 3 * 4 }}", "{{ 3 * 4 }}", ClassSSTI},
		{"<%= 8*2 %>", "<%= 8*2 %>", ClassSSTI},
	} {
		s := newPayloadStream([]byte(ex.raw))
		if !s.next() {
			t.Fatal(s.err)
		}
		l := s.ws.sc.RawLayout()
		if l == nil {
			t.Fatalf("no layout for %q", ex.raw)
		}
		x := literalLayout{s.raw, l}
		if ex.label == ClassSSTI {
			start, ok := x.evaluatedPair()
			if !ok || ex.raw[start:] != ex.witness {
				t.Errorf("wrong template for %q", ex.raw)
			}
		} else if !x.interruptedCondition() && ex.raw[:x.boundAssignment()] != ex.witness {
			t.Errorf("wrong operand for %q", ex.raw)
		}
		p := Prediction{IsAttack: true, Label: ex.label}
		for _, change := range []func(*payloadStream, *PayloadDetection){
			func(_ *payloadStream, r *PayloadDetection) { r.Prediction.IsAttack = false },
			func(_ *payloadStream, r *PayloadDetection) { r.Prediction.AllowlistVetoed = true },
			func(_ *payloadStream, r *PayloadDetection) { r.Alert = true; r.Evidence.ByteStart = 2 },
			func(q *payloadStream, _ *PayloadDetection) { q.sum.inCodeFence = true },
			func(q *payloadStream, _ *PayloadDetection) { q.raw = q.raw[1:] },
		} {
			a, d := s, PayloadDetection{Prediction: p}
			change(&a, &d)
			if a.boundScalar(&d) || d.Evidence.Localized {
				t.Fatal("modified an ineligible decision")
			}
		}
		d := PayloadDetection{Prediction: p}
		if s.boundScalar(&d) {
			z := d.Evidence
			if !d.Alert || d.Review || !z.Localized || d.Source != PayloadFromBehavior || d.Family != ex.label || ex.raw[z.ByteStart:z.ByteEnd] != ex.witness || z.Decoded {
				t.Errorf("wrong decision for %q", ex.raw)
			}
		} else if x.interruptedCondition() {
			t.Error("missing interrupted condition despite model and flag")
		}
		s.close()
	}
}

func FuzzBoundScalarLayout(f *testing.F) {
	for _, s := range []string{"out_1={{ 5 * 2 }}", "out_a={{ 5 * 2 }}", "<%=2*5%>", "and 4 --'", "or 4 a --'", "declare @t varchar(8) select @t=0x0102 ...", "declare @x varchar(9) set @x=0x0102;", "{{ 3 * 4 }}a"} {
		f.Add([]byte(s))
	}
	const id = `([a-z][a-z0-9]{0,31})`
	assign := regexp.MustCompile(`(?i)^declare @` + id + ` (?:n?varchar|varbinary) ?\( ?[0-9]{1,5}\) (?:select|set) @` + id + ` ?= ?(0x[0-9a-f]{4,32})(?:;| ?\.\.\.)?$`)
	const product = ` ?[0-9]+ ?\* ?[0-9]+ ?`
	template := regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)*=)?(\{\{` + product + `\}\}|<%=` + product + `%>)$`)
	condition := regexp.MustCompile(`(?i)^(?:or|xor|and) [0-9]+ --['"]$`)
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { sc.Close() })
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > ragel.MaxLayoutBytes || bytes.IndexByte(b, 0) >= 0 {
			return
		}
		o := summaryStreamOptions(e, len(b))
		o.CollectRawLayout = true
		if _, err := e.prog.ScanStream(b, 0, o, sc); err != nil {
			t.Fatal(err)
		}
		if l := sc.RawLayout(); l != nil {
			x := literalLayout{b, l}
			m := assign.FindSubmatchIndex(b)
			want := 0
			if m != nil && bytes.Equal(b[m[2]:m[3]], b[m[4]:m[5]]) {
				want = m[7]
			}
			if got := x.boundAssignment(); got != want || x.interruptedCondition() != condition.Match(b) {
				t.Fatalf("SQL binding mismatch end %d want %d for %q", got, want, b)
			}
			k := template.FindSubmatchIndex(b)
			if start, ok := x.evaluatedPair(); ok != (k != nil) || ok && start != k[2] {
				t.Fatalf("template mismatch for %q", b)
			}
		}
	})
}
