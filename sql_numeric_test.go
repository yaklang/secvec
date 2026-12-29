package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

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
