package secvec_tests

import (
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestNumericSQLScalar(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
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
		v := secvec.EmbedPayload2xString(input)
		result, err := m.DetectPayload([]byte(input))
		if err != nil || !result.Alert || result.Family != secvec.ClassSQLi ||
			max(v[secvec.DimPrimTautology], v[secvec.DimPrimSQLDML]) < 0.8 {
			t.Errorf("%q: predicate %.2f, DML %.2f, alert %t, family %s, err %v",
				input, v[secvec.DimPrimTautology], v[secvec.DimPrimSQLDML], result.Alert, result.Family, err)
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
		v := secvec.EmbedPayload2xString(input)
		result, err := m.DetectPayload([]byte(input))
		if err != nil || result.Alert || max(v[secvec.DimPrimTautology], v[secvec.DimPrimSQLDML]) >= 0.7 {
			t.Errorf("%q: predicate %.2f, DML %.2f, alert %t, family %s, err %v",
				input, v[secvec.DimPrimTautology], v[secvec.DimPrimSQLDML], result.Alert, result.Family, err)
		}
	}
}

func TestNumericSQLSource(t *testing.T) {
	const text = "23 AND 65=65"
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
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
			if err != nil || !a.Alert || a.Review || a.Incomplete || a.Family != secvec.ClassSQLi ||
				!ev.Localized || ev.DominantChain != tc.role || ev.Decoded != tc.decoded ||
				ev.ByteStart != 0 || ev.ByteEnd != len(input) {
				t.Errorf("%q: alert=%v family=%s evidence=%+v err=%v", input, a.Alert, a.Family, ev, err)
			}
			v := secvec.EmbedPayload2x(input)
			if max(v[secvec.DimPrimTautology], v[secvec.DimPrimSQLDML]) < .8 || secvec.EmbedPayload(input) != v.ToPVec() {
				t.Errorf("%q: scalar gate or prefix mismatch", input)
			}
		}
	}
}

func TestNumericSQLDigitAndSpacingParity(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		for i := 0; i < 13; i++ {
			n := strconv.Itoa(i)
			if i > 9 {
				n = []string{"0014", "123456", "18446744073709551615"}[i-10]
			}
			for _, op := range []string{"=", " =", "= ", " = ", "\t=\t"} {
				value := "501 and " + n + op + n
				escaped := strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
				for _, input := range []string{value, n, escaped, "note: " + value, value + " units", "1 and 1="} {
					inputCase.read(t, []byte(input), func(a ragel.FlowActions) {
						raw := namedFlag(t, a, ragel.TrackRaw, "numeric_predicate")
						dec := a.Statistics().HasDecoded && namedFlag(t, a, ragel.TrackDecoded, "numeric_predicate")
						if raw != (input == value) || dec != (input == escaped) {
							t.Fatalf("%q: raw=%v decoded=%v", input, raw, dec)
						}
					})
				}
			}
		}
	}
}

func TestNumericComparisonProjection(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"5 AND 1=1", "5 AND 73=73", "5 AND 100 =100", "5 AND 40= 2"} {
		var pairs uint16
		result, err := m.DetectPayloadWithStructure([]byte(input), ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, func(p secvec.PayloadStructure) {
			pairs = p.Structure.Tracks[p.Structure.FieldView()].SQL.Pairs.LiteralPairs
		})
		if err != nil || pairs != 1 || !result.Alert || result.Family != secvec.ClassSQLi {
			t.Errorf("%q: %d literal pairs, alert %t, family %s, err %v", input, pairs, result.Alert, result.Family, err)
		}
	}
}

func TestNumericSQLCascade(t *testing.T) {
	e, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		"42 AND 1=1", "42 AND 7=7", "42 AND 100=100", "42 AND 100 =100",
		"42 OR 7= 8", "42 AND true", "42 ORDER BY 9", "４２ AND ７＝７", "42 ＡＮＤ 7=7",
		"SELECT 1 AND 1=1", "where 1 and 1=1", "1 AND 1=1 IS NULL",
		"1 AND 71=71 IS NULL", "24 OR 81 <> 96 IS NOT FALSE",
	} {
		p := e.PayloadChain.RunVec2x(secvec.EmbedPayload2xString(input)).Final
		if !p.IsAttack || p.Label != secvec.ClassSQLi || p.AlertCredibility() < .8 {
			t.Errorf("%q: class=%q credibility=%.3f", input, p.Label, p.AlertCredibility())
		}
	}
}

func TestNumericSQLScoringView(t *testing.T) {
	const canonical = "23 AND 65=65"
	for _, s := range []string{"23\u00a0AND\u00a065=65", "23\xa0AND\xa065=65", "２３　ＡＮＤ　６５＝６５", canonical} {
		if view := secvec.NumericSQLScoringView(s); view != canonical || secvec.NumericSQLScoringView(view) != view {
			t.Errorf("bad canonical form for %q: %q", s, view)
		}
	}
	for _, s := range []string{"1234", "３００円", "４５＝４５", "２３　ＡＮＤ　６５", "23\xa0AND\xa065=65 kg", "23\xc0\xa0AND 65=65", "2３ AND 65=65\n", "３４=" + strings.Repeat("１", 100) + " OR 87=7"} {
		if got := secvec.NumericSQLScoringView(s); s != got {
			t.Errorf("changed unqualified field %q", s)
		}
	}
}
