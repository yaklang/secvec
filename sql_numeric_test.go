package secvec

import (
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestNumericSQLScalar(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		"42 AND 1=1", "42 AND 7=7", "42 AND 100=100", "42 AND 0= 0", "42 AND 81 =9",
		"9 or 14 <> 3", "0008\tAnD\t(56)=(56)", "4 AND 0x32=0x32", "4 AND 56/**/=56",
		"4 AND 33 like 33", "4 AND 22 between 15 and 24", "4 AND 6 in (3, 6)",
		"4 AND 13 regexp 13", "4 AND 3 sounds like 3", "4 AND TRUE", "4 AND 6 in (select 6)",
		"4 AND ascii(0x32)=50", "4 AND char(76)", "4 AND concat(4,9)",
		"4 AND database()", "4 AND version()", "4 AND user()",
		"4 AND (6)IN(6)", "4 AND 8=(select 8)", "4 AND (select 8)=8",
		"4 AND 'x' LIKE 'y'", "4 AND 6 IS NOT NULL", "4 AND md5(24)",
		"4 AND ascii(substring((select schema()),2,1))>32",
		"4 AND (select count(*) from inventory)>0", "8=8 AND 18=20",
		"4 ORDER BY 2", "4 group by 8, 12", "3.0.2 OR 5=8", "1.5 AND 6.3=6.4",
		"4 AND 2=2 OR TRUE", "4 AND 1=1 AND 9>2", "4 AND (6) IN (6)",
	} {
		v := EmbedPayload2xString(input)
		result, err := m.DetectPayload([]byte(input))
		if err != nil || !result.Alert || result.Family != ClassSQLi ||
			max(v[DimPrimTautology], v[DimPrimSQLDML]) < 0.8 {
			t.Errorf("%q: predicate %.2f, DML %.2f, alert %t, family %s, err %v",
				input, v[DimPrimTautology], v[DimPrimSQLDML], result.Alert, result.Family, err)
		}
	}
	for _, input := range []string{
		"0", "000045", "72643263499871385921", "7=7", "1 = 1", "42 and 43", "2 XOR 3", "1 DIV 1", "42 DIV 12",
		"Chapter 1 and 1=1", "3 and 1=1 pm", "2026 and 1=1 release notes", "color 1=1",
		"brand 1=1", "4 and 1=1kg", "4 and 1=1.5x", "4 and 1=1\nsecond line",
		"4 and 5=(5", "4 and 5= ", "4 and 5 IN ()", "4 and 7 between 1 and", "4 group by week",
		"report_(1).pdf", "report(1).pdf", "invoice_copy (3).jpg", "invoice-2026_(3).pdf", "annual_report (12).PDF",
		"Book part 2 and 1=1", "Chapter 4 and 1=1.", "Lesson 4 and 1=1!", "2026 and 1=1 季报",
		"发票编号 100 and 1=1", "数学题 1 and 1=1", "2 and 1=1kg.", "Chapter 04 and 1=1.5 units", "订单金额 = 269.00", "price>100 and price<200",
		"００５１２", "７＝７", "４ ＡＮＤ ９＝９ 说明", "0x313233343536373839",
		"0x" + hex.EncodeToString([]byte("5 AND 9=9")) + "f", "0x" + hex.EncodeToString([]byte("5 AND 9=9")),
	} {
		v := EmbedPayload2xString(input)
		result, err := m.DetectPayload([]byte(input))
		if err != nil || result.Alert || max(v[DimPrimTautology], v[DimPrimSQLDML]) >= 0.7 {
			t.Errorf("%q: predicate %.2f, DML %.2f, alert %t, family %s, err %v",
				input, v[DimPrimTautology], v[DimPrimSQLDML], result.Alert, result.Family, err)
		}
	}
}

func TestNumericSQLSource(t *testing.T) {
	const text = "23 AND 65=65"
	for _, load := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			value, role string
			decoded     bool
		}{
			{text, "numeric_predicate", false},
			{"23 OR 65= 12", "numeric_predicate", false},
			{"23\u00a0AND\u00a065=65", "numeric_predicate", true},
			{"23\xa0AND\xa065=65", "numeric_predicate", true},
			{"２３　ＡＮＤ　６５＝６５", "numeric_predicate", true},
			{"23 ORDER BY 4", "numeric_ordinals", false},
			{"２３ ＡＮＤ ６５＝６５", "numeric_predicate", true},
			{"４２ ＡＮＤ ７＝７", "numeric_predicate", true},
			{strings.ReplaceAll(url.QueryEscape(text), "+", "%20"), "numeric_predicate", true},
		} {
			input := []byte(tc.value)
			a, err := m.DetectPayload(input)
			ev := a.Evidence
			if err != nil || !a.Alert || a.Review || a.Incomplete || a.Family != ClassSQLi ||
				!ev.Localized || ev.DominantChain != tc.role || ev.Decoded != tc.decoded ||
				ev.ByteStart != 0 || ev.ByteEnd != len(input) {
				t.Errorf("%q: alert=%v family=%s evidence=%+v err=%v", input, a.Alert, a.Family, ev, err)
			}
			v := EmbedPayload2x(input)
			if max(v[DimPrimTautology], v[DimPrimSQLDML]) < .8 || EmbedPayload(input) != v.ToPVec() {
				t.Errorf("%q: scalar gate or prefix mismatch", input)
			}
		}
	}
}

func TestNumericSQLDigitAndSpacingParity(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for i := 0; i < 13; i++ {
			n := strconv.Itoa(i)
			if i > 9 {
				n = []string{"0014", "123456", "18446744073709551615"}[i-10]
			}
			for _, op := range []string{"=", " =", "= ", " = ", "\t=\t"} {
				value := "501 and " + n + op + n
				escaped := strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
				for _, input := range []string{value, n, escaped, "note: " + value, value + " units", "1 and 1="} {
					if _, err := p.ScanStream([]byte(input), 0, summaryStreamOptions(e, len(input)), sc); err != nil {
						t.Fatal(err)
					}
					raw := sc.TrackHasFlag(ragel.TrackRaw, e.flags.numericPredicate)
					dec := sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, e.flags.numericPredicate)
					if raw != (input == value) || dec != (input == escaped) {
						t.Fatalf("%q: raw=%v decoded=%v", input, raw, dec)
					}
				}
			}
		}
	}
}

func TestNumericComparisonProjection(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"5 AND 1=1", "5 AND 73=73", "5 AND 100 =100", "5 AND 40= 2"} {
		var pairs uint16
		result, err := m.DetectPayloadWithStructure([]byte(input), ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, func(p PayloadStructure) {
			pairs = p.Structure.Tracks[p.Structure.FieldView()].SQL.Pairs.LiteralPairs
		})
		if err != nil || pairs != 1 || !result.Alert || result.Family != ClassSQLi {
			t.Errorf("%q: %d literal pairs, alert %t, family %s, err %v", input, pairs, result.Alert, result.Family, err)
		}
	}
}

func TestNumericSQLCascade(t *testing.T) {
	e, err := NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		"42 AND 1=1", "42 AND 7=7", "42 AND 100=100", "42 AND 100 =100",
		"42 OR 7= 8", "42 AND true", "42 ORDER BY 9", "４２ AND ７＝７", "42 ＡＮＤ 7=7",
		"SELECT 1 AND 1=1", "where 1 and 1=1", "1 AND 1=1 IS NULL",
		"1 AND 71=71 IS NULL", "24 OR 81 <> 96 IS NOT FALSE",
	} {
		p := e.PayloadChain.RunVec2x(EmbedPayload2xString(input)).Final
		if !p.IsAttack || p.Label != ClassSQLi || p.AlertCredibility() < .8 {
			t.Errorf("%q: class=%q credibility=%.3f", input, p.Label, p.AlertCredibility())
		}
	}
}

func TestNumericSQLWitnessGuards(t *testing.T) {
	s := newPayloadStream([]byte("29 OR 733=9"))
	defer s.close()
	if !s.next() {
		t.Fatal("missing segment")
	}
	for _, setup := range []func(*payloadStream, *PayloadDetection){
		func(_ *payloadStream, r *PayloadDetection) { r.Prediction.AllowlistVetoed = true },
		func(p *payloadStream, _ *PayloadDetection) { p.sum.inCodeFence = true },
		func(p *payloadStream, _ *PayloadDetection) { p.sum.benignSerialized = true },
		func(p *payloadStream, _ *PayloadDetection) { p.vector[Dim2xSuppressSourceCode] = 1 },
		func(p *payloadStream, _ *PayloadDetection) { p.bytes = p.bytes[:len(p.bytes)-1] },
	} {
		x := s
		var r PayloadDetection
		setup(&x, &r)
		x.locateNumericSQL(&r)
		if r.Alert || r.Evidence.Localized {
			t.Fatal("replaced an exception, document or incomplete span")
		}
	}
	var r PayloadDetection
	s.locateNumericSQL(&r)
	if !r.Alert || !r.Evidence.Localized || r.Source != PayloadFromBehavior || r.Family != ClassSQLi {
		t.Errorf("missing numeric witness %+v", r.Evidence)
	}
}

func TestNumericSQLScoringView(t *testing.T) {
	const canonical = "23 AND 65=65"
	for _, s := range []string{"23\u00a0AND\u00a065=65", "23\xa0AND\xa065=65", "２３　ＡＮＤ　６５＝６５", canonical} {
		if view := NumericSQLScoringView(s); view != canonical || NumericSQLScoringView(view) != view {
			t.Errorf("bad canonical form for %q: %q", s, view)
		}
	}
	for _, s := range []string{"1234", "３００円", "４５＝４５", "２３　ＡＮＤ　６５", "23\xa0AND\xa065=65 kg", "23\xc0\xa0AND 65=65", "2３ AND 65=65\n", "３４=" + strings.Repeat("１", 100) + " OR 87=7"} {
		if got := NumericSQLScoringView(s); s != got {
			t.Errorf("changed unqualified field %q", s)
		}
	}
}

func TestScalarSQLTokenGaps(t *testing.T) {
	for _, gap := range []string{" ", "\t", " /* note */ ", "/**/", "/**/\t/**/"} {
		for _, n := range []string{"3", "47", "12005"} {
			ordered := strings.Join([]string{n, "OrDeR", "BY", "3", "desc, 2 ASC"}, gap)
			if !secVecSQLExprPlan.MatchOrdinalView([]byte(ordered)) {
				t.Errorf("missed complete ordering %q", ordered)
			}
			s := newPayloadStream([]byte(ordered))
			if !s.next() {
				t.Fatal(s.err)
			}
			if !s.ws.sc.TrackHasFlag(ragel.TrackRaw, s.engine.flags.numericOrdinals) {
				t.Errorf("raw numeric scan missed %q", ordered)
			}
			s.close()
			if !secVecSQLExprPlan.MatchNumericView([]byte(n + gap + "AND" + gap + "12=13")) {
				t.Errorf("missed numeric comparison with %q", gap)
			}
		}
	}
	for _, v := range []string{"12 /* note */ 5", "12 /* unclosed AND 4=5", "12 and 13", "12 order by score",
		"12 order by 3 descending", "12 order by 0 desc", "12 order by 4,", "12 order by 2 desc notes", "12 or/**/der by 2"} {
		if secVecSQLExprPlan.MatchOrdinalView([]byte(v)) || secVecSQLExprPlan.MatchNumericView([]byte(v)) {
			t.Errorf("incomplete or non-SQL data matched %q", v)
		}
	}
}
