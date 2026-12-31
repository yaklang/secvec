package secvec

import (
	"bytes"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestReturnedPredicate(t *testing.T) {
	read := contractScalarReader(t, true)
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
		s := read([]byte(tc.input))
		d, ok := s.bindingEvidence(PayloadDetection{})
		if ok != tc.want || d.Alert != ok || ok && (!d.Alert || d.Review || d.Family != ClassNoSQLiLDAPi ||
			d.Source != PayloadFromBehavior || d.Evidence.DominantChain != "returned_predicate" ||
			!d.Evidence.Localized || d.Evidence.Decoded || d.Evidence.ByteStart != 0 || d.Evidence.ByteEnd != len(tc.input)) {
			t.Errorf("predicate match=%v on %q", ok, tc.input)
		}
		for _, prior := range []PayloadDetection{{Prediction: Prediction{AllowlistVetoed: true}}, {Alert: true}} {
			if result, changed := s.bindingEvidence(prior); changed || !reflect.DeepEqual(result, prior) {
				t.Error("overrode a prior decision")
			}
		}
	}
}

func TestBoundScalarGuards(t *testing.T) {
	read := contractScalarReader(t, true)
	for _, text := range []string{
		"select @@counter", "print @@counter", "or 2 between 1 and 5", "and 6 between 2 and 8",
		"declare @x varchar(4) set @y = 0x0123", "declare @x varchar(4) set @x = 0x1234ZZ",
		"declare @x varchar(4) set @x = 0x0123 and more", "or 12 note --'",
		"note {{ 1 * 3 }}", "{{ 3 * 4 }} more", "{{ 1 * 3 %>", "out={{ 3 * 4 + 2 }}",
		"out__1={{ 1 * 3 }}", "out_={{ 1 * 3 }}", "1_out={{ 1 * 3 }}",
		"{{ 3 * 4 }}\x00", strings.Repeat("a_", 16) + "n={{2*3}}",
	} {
		s := read([]byte(text))
		for _, family := range []string{ClassSSTI, ClassSQLi} {
			d := PayloadDetection{Prediction: Prediction{IsAttack: true, Label: family}}
			d, changed := s.bindingEvidence(d)
			if changed || d.Source == PayloadFromBehavior || d.Alert || d.Evidence.Localized {
				t.Errorf("accepted %q as %s", text, family)
			}
		}
	}
}

func TestBoundScalarWitness(t *testing.T) {
	read := contractScalarReader(t, true)
	for _, ex := range []struct{ raw, witness, label string }{
		{"declare @t varchar(8) set @t = 0x0102 ...", "declare @t varchar(8) set @t = 0x0102", ClassSQLi},
		{"or 21 --'", "or 21 --'", ClassSQLi},
		{"sum_val={{ 3 * 4 }}", "{{ 3 * 4 }}", ClassSSTI},
		{"sum_12=<%= 3 * 4 %>", "<%= 3 * 4 %>", ClassSSTI},
		{"sum_2_out={{ 3 * 4 }}", "{{ 3 * 4 }}", ClassSSTI},
		{"<%= 8*2 %>", "<%= 8*2 %>", ClassSSTI},
	} {
		s := read([]byte(ex.raw))
		if !s.compact {
			t.Fatalf("no layout for %q", ex.raw)
		}
		end, interrupted, start, ok := s.layout.bindingSpans()
		if ex.label == ClassSSTI {
			if !ok || start < 0 || start > len(ex.raw) || ex.raw[start:] != ex.witness {
				t.Errorf("wrong template for %q", ex.raw)
			}
		} else if !interrupted && (end < 0 || end > len(ex.raw) || ex.raw[:end] != ex.witness) {
			t.Errorf("wrong operand for %q", ex.raw)
		}
		p := Prediction{IsAttack: true, Label: ex.label}
		for _, change := range []func(*scalarLayoutContext, *PayloadDetection){
			func(_ *scalarLayoutContext, r *PayloadDetection) { r.Prediction.IsAttack = false },
			func(_ *scalarLayoutContext, r *PayloadDetection) { r.Prediction.AllowlistVetoed = true },
			func(_ *scalarLayoutContext, r *PayloadDetection) { r.Alert = true; r.Evidence.ByteStart = 2 },
			func(q *scalarLayoutContext, _ *PayloadDetection) { q.sum.inCodeFence = true },
			func(q *scalarLayoutContext, _ *PayloadDetection) { q.sum.span.Start++ },
		} {
			a, d := s, PayloadDetection{Prediction: p}
			change(&a, &d)
			got, changed := a.bindingEvidence(d)
			if changed || !reflect.DeepEqual(got, d) {
				t.Fatal("modified an ineligible decision")
			}
		}
		d := PayloadDetection{Prediction: p}
		d, changed := s.bindingEvidence(d)
		if changed {
			z := d.Evidence
			if !d.Alert || d.Review || !z.Localized || d.Source != PayloadFromBehavior || d.Family != ex.label || z.ByteStart < 0 || z.ByteEnd <= z.ByteStart || z.ByteEnd > len(ex.raw) || ex.raw[z.ByteStart:z.ByteEnd] != ex.witness || z.Decoded {
				t.Errorf("wrong decision for %q", ex.raw)
			}
		} else if interrupted {
			t.Error("missing interrupted condition despite model and flag")
		}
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
	read := contractLayoutReader(f, false, false)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > ragel.MaxLayoutBytes || bytes.IndexByte(b, 0) >= 0 {
			return
		}
		read(t, b, func(l contractLayout) {
			if !l.compact {
				return
			}
			end, interrupted, pair, valid := l.facts.bindingSpans()
			m := assign.FindSubmatchIndex(b)
			want := 0
			if m != nil && bytes.Equal(b[m[2]:m[3]], b[m[4]:m[5]]) {
				want = m[7]
			}
			if got := end; got != want || interrupted != condition.Match(b) {
				t.Fatalf("SQL binding mismatch end %d want %d for %q", got, want, b)
			}
			k := template.FindSubmatchIndex(b)
			if start, ok := pair, valid; ok != (k != nil) || ok && start != k[2] {
				t.Fatalf("template mismatch for %q", b)
			}
		})
	})
}
