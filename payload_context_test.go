package secvec

import (
	"testing"
)

func TestPayloadDispositionBeforeRank(t *testing.T) {
	e := getRulesEngine()
	var w payloadCandidate
	pass := Prediction{Label: ClassBenignStructured, Credibility: .99}
	review := Prediction{Label: ClassXSS, IsAttack: true, Credibility: .68}
	evidence := segmentSummary{span: SegmentSpan{Start: 2, End: 14}, dominantChainID: int(e.ids.sqlSelectFrom), unfencedAtkScore: .55, needleRelFrom: 0, needleRelTo: 4}
	strong := evidence
	strong.unfencedAtkScore = 1
	a := segmentDecision(e, &strong, strong.span, 0, &pass)
	b := segmentDecision(e, &evidence, evidence.span, 1, &review)
	// A higher ranking, uncorroborated segment cannot displace a review.
	w.consider(e, &a, &strong, "", false, false, false, true)
	w.consider(e, &b, &evidence, "", false, false, false, false)
	w.consider(e, &a, &strong, "", false, false, false, false)
	if got := w.result; !got.Review || got.Alert || got.Evidence.Index != 1 || got.Evidence.Localized || got.Evidence.ByteEnd != 14 || got.Evidence.DominantChain != "" {
		t.Fatalf("wrong disposition or unrelated evidence: %+v", got.Evidence)
	}
	a.Prediction.AllowlistVetoed = true
	w.consider(e, &a, &strong, ClassSQLi, true, false, false, false)
	if !w.result.Review {
		t.Fatal("overrode allowlist")
	}
	a.Prediction.AllowlistVetoed = false
	w.consider(e, &a, &strong, ClassSQLi, true, false, false, false)
	w.consider(e, &b, &evidence, "", false, false, false, false)
	if got := w.result; !got.Alert || got.Review || got.Source != PayloadFromChain || !got.Evidence.Localized || got.Evidence.ByteStart != 2 || got.Evidence.ByteEnd != 6 {
		t.Fatalf("lost evidence: %+v", got.Evidence)
	}
}

func TestReactiveLiteralChecksumContext(t *testing.T) {
	// Exercise the compiled statement grammar independent of model scores.
	for _, tc := range []struct {
		statement string
		want      bool
	}{
		{"echo crc32('sample');", true},
		{"PRINT  sha1(\"label\");", true},
		{" echo MD5 ( 'example' ) ; ", true},
		{"echo translate('label');", false},
		{"print sprintf('title');", false},
		{"echo sha1('sample')", false},
		{"format echo sha1('text');", false},
		{"echo sha1('text'); more", false},
		{"echo sha1('text');\n", false},
		{"echo crc32(value);", false},
		{"echo crc32();", false},
		{"echo crc32('');", false},
		{"echo crc32('x', 'y');", false},
		{"echo crc32('sample'); // comment", false},
		{"'echo' sha1('label');", false},
	} {
		s := newPayloadStream([]byte(tc.statement))
		if !s.next() {
			s.close()
			t.Fatal("no segment")
		}
		got := literalChecksumStatement(s.engine, s.ws.sc, &s.sum)
		if got != tc.want {
			t.Errorf("grammar %q got %t want %t", tc.statement, got, tc.want)
		}
		if got {
			for _, pred := range []Prediction{{Label: ClassCMDi, AllowlistVetoed: true, IsAttack: true, AttackProb: 1}, {Label: ClassCMDi, IsAttack: false}} {
				r := PayloadDetection{Prediction: pred}
				if err := r.checkContext(s.engine, s.ws.sc, &s.sum, &s.vector, s.pre); err != nil || r.Alert {
					t.Errorf("invalid model support yielded alert, error %v", err)
				}
			}
		}
		s.close()
	}
}
