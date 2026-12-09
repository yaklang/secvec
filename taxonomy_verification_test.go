package secvec

import "testing"

func TestEmbeddedClassTacticsAndFollowupEvidence(t *testing.T) {
	for _, tc := range []struct {
		load   func() (*Model, error)
		label  string
		tactic string
	}{
		{DefaultPayloadModel, ClassAuthTamper, "TA0008"},
		{DefaultPayloadModel64, ClassAuthTamper, "TA0008"},
		{DefaultTrafficModel, TfcExploitSucceeded, "TA0001"},
		{DefaultWireModel, WireReconSweep, "TA0007"},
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
			if c.Meta.AttackTactic != tc.tactic || LookupClassMeta(tc.label).AttackTactic != tc.tactic {
				t.Errorf("%s metadata: model=%s expected=%s", tc.label, c.Meta.AttackTactic, tc.tactic)
			}
			r := (Prediction{Label: tc.label, IsAttack: true, Meta: c.Meta}).GenerateATTACK()
			if r.TechniqueBasis != "class_mapping" || r.VerificationCN == "" || r.TacticID != tc.tactic {
				t.Errorf("%s has incomplete reporting: %+v", tc.label, r)
			}
		}
		if !found {
			t.Fatalf("model missing %s", tc.label)
		}
	}
	b := (Prediction{Label: ClassBenignCrawlerBot, Meta: LookupClassMeta(ClassBenignCrawlerBot)}).GenerateATTACK()
	if b.TechniqueBasis != "" || b.VerificationCN != "" || b.TechniqueID != "" {
		t.Fatalf("benign crawler received technique attribution: %+v", b)
	}
	if LookupATTACKTechnique("T1550.001").Name != "Application Access Token" || LookupATTACKTactic("TA0112").Name != "Defense Impairment" {
		t.Fatal("unexpected enterprise technique or tactic name")
	}
}
