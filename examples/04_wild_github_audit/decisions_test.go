package main

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestAuditDecisions(t *testing.T) {
	var a decisionAudit
	r := wildRecord{Label: "A", Payload: "a文b", IsNeedle: true, NeedleStart: 1, NeedleEnd: 4}
	p := secvec.Prediction{IsAttack: true, Label: "A"}
	d := secvec.PayloadDetection{Review: true, Incomplete: true, ScannedBytes: 4, Family: "A"}
	if err := a.observe(r, true, p, d); err != nil {
		t.Fatal(err)
	}
	d = secvec.PayloadDetection{Alert: true, Family: "B", ScannedBytes: 5, Prediction: p,
		Evidence: secvec.PayloadMatch{Localized: true, ByteStart: 0, ByteEnd: 2}}
	if err := a.observe(r, true, secvec.Prediction{}, d); err != nil {
		t.Fatal(err)
	}
	r.IsNeedle = false
	if err := a.observe(r, false, p, secvec.PayloadDetection{Review: true, ScannedBytes: 5}); err != nil {
		t.Fatal(err)
	}
	want := decisionAudit{
		Attacks: 2, Benign: 1, Needles: 2, InputBytes: 15, ScannedBytes: 14, Incomplete: 1,
		ReviewAttack: 1, ReviewBenign: 1, ClassifierOnly: 1, DocumentOnly: 1, NeedlesLocalized: 1,
		Classifier: decisionCounts{Detected: 1, ExactFamily: 1, FalseAlerts: 1, Needles: 1},
		Document:   decisionCounts{Detected: 1, Needles: 1},
	}
	if a != want {
		t.Fatalf("got %+v, want %+v", a, want)
	}
}

func TestNeedleUsesLocalizedAlertAndHalfOpenBytes(t *testing.T) {
	r := wildRecord{IsNeedle: true, Payload: "a文b", NeedleStart: 1, NeedleEnd: 4}
	for _, c := range []struct {
		start, end       int
		alert, localized bool
		want             int
	}{
		{0, 1, true, true, 0}, {4, 5, true, true, 0}, {2, 2, true, true, 0},
		{0, 6, true, true, 0}, {0, 5, true, false, 0}, {1, 4, false, true, 0},
		{0, 5, true, true, 1}, {1, 4, true, true, 1}, {3, 5, true, true, 1},
	} {
		var a decisionAudit
		d := secvec.PayloadDetection{Alert: c.alert, Evidence: secvec.PayloadMatch{
			ByteStart: c.start, ByteEnd: c.end, Localized: c.localized,
		}}
		if err := a.observe(r, true, secvec.Prediction{}, d); err != nil || a.NeedlesLocalized != c.want {
			t.Errorf("%+v got %d, err %v", c, a.NeedlesLocalized, err)
		}
	}
	var a decisionAudit
	r.NeedleEnd = len(r.Payload) + 1
	if err := a.observe(r, true, secvec.Prediction{}, secvec.PayloadDetection{}); err == nil {
		t.Fatal("accepted invalid annotation")
	}
}
