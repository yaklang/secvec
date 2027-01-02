package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestEmbeddedClassTacticsAndFollowupEvidence(t *testing.T) {
	for _, tc := range []struct {
		load   func() (*secvec.Model, error)
		label  string
		tactic string
	}{
		{secvec.DefaultPayloadModel, secvec.ClassAuthTamper, "TA0008"},
		{secvec.DefaultPayloadModel64, secvec.ClassAuthTamper, "TA0008"},
		{secvec.DefaultTrafficModel, secvec.TfcExploitSucceeded, "TA0001"},
		{secvec.DefaultWireModel, secvec.WireReconSweep, "TA0007"},
	} {
		m, err := tc.load()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, c := range m.Classes {
			if c.Meta.Name != tc.label {
				continue
			}
			found = true
			if c.Meta.AttackTactic != tc.tactic || secvec.LookupClassMeta(tc.label).AttackTactic != tc.tactic {
				t.Errorf("%s metadata: model=%s expected=%s", tc.label, c.Meta.AttackTactic, tc.tactic)
			}
			r := (secvec.Prediction{Label: tc.label, IsAttack: true, Meta: c.Meta}).GenerateATTACK()
			if r.TechniqueBasis != "class_mapping" || r.VerificationCN == "" || r.TacticID != tc.tactic {
				t.Errorf("%s has incomplete reporting: %+v", tc.label, r)
			}
		}
		if !found {
			t.Fatalf("model missing %s", tc.label)
		}
	}
	b := (secvec.Prediction{Label: secvec.ClassBenignCrawlerBot, Meta: secvec.LookupClassMeta(secvec.ClassBenignCrawlerBot)}).GenerateATTACK()
	if b.TechniqueBasis != "" || b.VerificationCN != "" || b.TechniqueID != "" {
		t.Fatalf("benign crawler received technique attribution: %+v", b)
	}
	if secvec.LookupATTACKTechnique("T1550.001").Name != "Application Access Token" || secvec.LookupATTACKTactic("TA0112").Name != "Defense Impairment" {
		t.Fatal("unexpected enterprise technique or tactic name")
	}
}
