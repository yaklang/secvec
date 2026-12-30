//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"
	"time"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

func testEdge(t testing.TB, name string) *secvec.HTTPEdge {
	t.Helper()
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	e, err := secvec.NewHTTPEdge(name, [32]byte{7}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEdgeKnownRecordDoesNotNeedFeedback(t *testing.T) {
	e := testEdge(t, "prefs")
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	resolved := 0
	for i := 0; i < 64; i++ {
		r, o, err := e.CaptureInto(offline.EdgeControl(i), nil, &w)
		if r.Base.Resolution == secvec.HTTPResolvedMetadata {
			resolved++
		}
		if err != nil || r.Base.Incomplete || r.Base.Alert || r.Base.Review || o.Eligible() {
			t.Fatalf("control %d: alert=%t review=%t incomplete=%t eligible=%t err=%v",
				i, r.Base.Alert, r.Base.Review, r.Base.Incomplete, o.Eligible(), err)
		}
	}
	if resolved == 0 {
		t.Fatal("did not exercise the record proof")
	}
}

func controlFeedback(i int) secvec.EdgeFeedback {
	return secvec.EdgeFeedback{secvec.EdgeBenign, fmt.Sprint(i % 2), fmt.Sprint(i)}
}

var edgeControl = offline.EdgeListControl

const edgeAlert = "GET /prefs?x=one%00two HTTP/1.1\r\nHost: control.invalid\r\n\r\n"

type edgeFixture struct {
	l               *secvec.EdgeLearner
	candidate       *secvec.EdgeCandidate
	approval        *secvec.EdgeApproval
	controls        []secvec.EdgeObservation
	positive, first secvec.EdgeObservation
	raw             []byte
}

func prepareEdge(t testing.TB, e *secvec.HTTPEdge, method secvec.EdgeMethod, version uint64) edgeFixture {
	t.Helper()
	l, err := e.NewLearner(secvec.EdgeLimits{})
	if err != nil {
		t.Fatal(err)
	}
	f := edgeFixture{l: l}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	var observed []secvec.EdgeObservation
	for i := 0; i < 256; i++ {
		if i == 64 {
			f.candidate, err = l.Train(method, version, time.Now().Add(time.Hour))
			if err != nil || f.candidate.Rules() != 1 {
				t.Fatalf("missing candidate %v %v", l.Counts(), err)
			}
		}
		raw := edgeControl(i)
		_, o, err := e.CaptureInto(raw, nil, &w)
		if err != nil {
			t.Fatal(err)
		}
		if !o.Eligible() {
			continue
		}
		if !o.SameEligibleFeatures(o) || o.SameEligibleFeatures(secvec.EdgeObservation{}) {
			t.Fatal("eligible feature identity")
		}
		seen := false
		for _, previous := range observed {
			if previous.SameEligibleFeatures(o) {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		observed = append(observed, o)
		if i < 64 {
			if !f.first.Eligible() {
				f.first = o
			}
			if err = l.Feedback(o, controlFeedback(i)); err != nil {
				t.Fatal(err)
			}
		} else if f.candidate.WouldResolve(o) {
			if len(f.controls) == 4 {
				f.raw = raw
				break
			}
			f.controls = append(f.controls, o)
		}
	}
	a, positive, err := e.CaptureInto([]byte(edgeAlert), nil, &w)
	if err != nil || !a.Base.Alert || a.Base.Incomplete || len(f.raw) == 0 {
		t.Fatalf("bad controls %v %d %v", a.Base.Alert, len(f.controls), err)
	}
	f.positive = positive
	v := f.candidate.NewValidation()
	for i, o := range f.controls {
		if yes, err := v.Validate(o, controlFeedback(1000+i)); err != nil || !yes {
			t.Fatal("expected resolution", err)
		}
	}
	if _, err = v.Approve(); err != secvec.ErrEdgeValidation {
		t.Fatal("no attack validation", err)
	}
	if yes, err := v.Validate(positive, secvec.EdgeFeedback{secvec.EdgeAttack, "independent", "control"}); err != nil || yes {
		t.Fatal("attack override", err)
	}
	f.approval, err = v.Approve()
	if err != nil {
		t.Fatal(err)
	}
	if f.approval.Version() != version {
		t.Fatal("approved the wrong version")
	}
	return f
}

func TestEdgeLearningBoundaries(t *testing.T) {
	e := testEdge(t, "service")
	other := testEdge(t, "other")
	cfg := e.EffectiveConfig()
	if _, err := secvec.NewHTTPEdge("service", [32]byte{}, cfg); err == nil {
		t.Fatal("zero secret")
	}
	cfg.Selection.MaxK = 0
	if _, err := secvec.NewHTTPEdge("service", [32]byte{7}, cfg); err == nil {
		t.Fatal("unbounded K")
	}
	if _, err := e.NewLearner(secvec.EdgeLimits{Fields: secvec.EdgeMaxFields + 1}); err == nil {
		t.Fatal("unbounded fields")
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	l, _ := e.NewLearner(secvec.EdgeLimits{Fields: 1, Records: 12, PerSource: 8})
	raw := edgeControl(0)
	_, o, err := e.CaptureInto(raw, nil, &w)
	if err != nil || !o.Eligible() || o.Fields() != 1 {
		t.Fatal(err, o.Fields(), o.Eligible())
	}
	if i, ok := o.Position(0); !ok || i != 0 {
		t.Fatal("field index")
	}
	if _, ok := o.Position(-1); ok {
		t.Fatal("negative field index")
	}
	clear(raw)
	for i := 0; i < 32; i++ {
		if n, err := l.Observe(o); err != nil || n != 1 {
			t.Fatal(err, n)
		}
	}
	a, b, err := l.Distribution(o, 0)
	if err != nil || a.Count != 32 || a.Entropy <= 0 || a.LengthVariance != 0 || b.Count != 0 || l.Counts().Records != 0 {
		t.Fatal("observation leaked into feedback", a, b, err)
	}
	if m, err := l.Train(secvec.EdgeProfile, 1, time.Now().Add(time.Hour)); err != nil || m.Rules() != 0 {
		t.Fatal("passive learning", err)
	}
	if l.Feedback(o, secvec.EdgeFeedback{}) != secvec.ErrEdgeFeedback {
		t.Fatal("implicit trust")
	}
	if err = l.Feedback(o, controlFeedback(0)); err != nil {
		t.Fatal(err)
	}
	if l.Feedback(o, controlFeedback(1)) != secvec.ErrEdgeDuplicate {
		t.Fatal("same measurements received another vote")
	}
	var next secvec.EdgeObservation
	for i := 1; i < 64 && l.Counts().Records < 8; i++ {
		_, next, err = e.CaptureInto(edgeControl(i), nil, &w)
		if err != nil || !next.Eligible() {
			continue
		}
		if l.Feedback(next, controlFeedback(0)) != secvec.ErrEdgeDuplicate {
			t.Fatal("group reused")
		}
		err = l.Feedback(next, controlFeedback(i*2))
		if err != nil && err != secvec.ErrEdgeDuplicate {
			t.Fatal(err)
		}
	}
	if m, err := l.Train(secvec.EdgeIncremental, 1, time.Now().Add(time.Hour)); err != nil || m.Rules() != 0 || l.Counts().Sources != 1 || l.Counts().Records != 8 {
		t.Fatal("single-source promotion", err)
	}
	_, unrelated, _ := e.CaptureInto([]byte("GET /shop?title=welcome HTTP/1.1\r\nHost: control.invalid\r\n\r\n"), nil, &w)
	if n, err := l.Observe(unrelated); n != 0 || err != nil {
		t.Fatal("unbounded observation table", n, err)
	}
	if l.Feedback(unrelated, controlFeedback(100)) != secvec.ErrEdgeLimit {
		t.Fatal("source cap")
	}
	_, foreign, _ := other.CaptureInto(edgeControl(1), nil, &w)
	if _, err = l.Observe(foreign); err != secvec.ErrEdgeMismatch || l.Feedback(foreign, controlFeedback(3)) != secvec.ErrEdgeMismatch {
		t.Fatal("cross-tenant feedback")
	}
	_, partial, _ := e.CaptureInto([]byte("POST /prefs HTTP/1.1\r\nContent-Length: 50\r\n\r\nshort"), nil, &w)
	if !partial.Incomplete() || l.Feedback(partial, controlFeedback(1)) != secvec.ErrEdgeIncomplete {
		t.Fatal("partial capture learned")
	}
	_, positive, _ := e.CaptureInto([]byte(edgeAlert), nil, &w)
	if l.Feedback(positive, controlFeedback(1)) != secvec.ErrEdgeProtected {
		t.Fatal("alert learned as benign")
	}
	if l.Feedback(o, secvec.EdgeFeedback{secvec.EdgeAttack, "0", "0"}) != secvec.ErrEdgeDuplicate || l.Counts().Vetoes != 1 {
		t.Fatal("duplicate defeated veto")
	}
	if err = l.Feedback(unrelated, secvec.EdgeFeedback{secvec.EdgeAttack, "0", "1"}); err != secvec.ErrEdgeLimit || !l.Counts().Blocked {
		t.Fatal("veto overflow not closed", err)
	}
	if _, err = l.Train(secvec.EdgeProfile, 2, time.Now().Add(time.Hour)); err != secvec.ErrEdgeVeto {
		t.Fatal("veto overflow trained")
	}
}

func TestEdgeValidationAndRevocation(t *testing.T) {
	e := testEdge(t, "service")
	f := prepareEdge(t, e, secvec.EdgeIncremental, 1)
	for _, pair := range []struct {
		o    secvec.EdgeObservation
		fb   secvec.EdgeFeedback
		want error
	}{
		{f.first, controlFeedback(200), secvec.ErrEdgeDuplicate},
		{f.controls[0], controlFeedback(0), secvec.ErrEdgeDuplicate},
		{f.controls[0], secvec.EdgeFeedback{secvec.EdgeAttack, "audit", "unrelated"}, secvec.ErrEdgeVeto},
	} {
		v := f.candidate.NewValidation()
		if _, err := v.Validate(pair.o, pair.fb); err != pair.want {
			t.Fatal(err)
		}
		if _, err := v.Approve(); err != pair.want {
			t.Fatal("ignored validation failure")
		}
	}
	if e.Stage(&secvec.EdgeApproval{}) == nil || testEdge(t, "other").Stage(f.approval) != secvec.ErrEdgeMismatch {
		t.Fatal("unauthorized staging")
	}
	if err := e.Stage(f.approval); err != nil {
		t.Fatal(err)
	}
	if e.Promote(1) != secvec.ErrEdgeValidation {
		t.Fatal("promoted unseen model")
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	r, err := e.DetectInto(f.raw, nil, &w)
	if err != nil || !r.ShadowResolved || r.Resolved || !r.Review() || e.Promote(1) != nil {
		t.Fatal("invalid shadow", err)
	}
	if f.l.Feedback(f.first, secvec.EdgeFeedback{secvec.EdgeAttack, "review", "attack"}) != secvec.ErrEdgeDuplicate {
		t.Fatal("opposing feedback")
	}
	if f.candidate.WouldResolve(f.controls[0]) || e.Status().Live != 0 || e.Stage(f.approval) != secvec.ErrEdgeVersion {
		t.Fatal("veto ignored")
	}
	if _, _, err = e.Seal(); err != secvec.ErrEdgeVersion {
		t.Fatal("sealed revoked release")
	}
	if r, err = e.DetectInto(f.raw, nil, &w); err != nil || r.Resolved || !r.Review() {
		t.Fatal("revoked model used", err)
	}
	if e.Rollback(1) != nil {
		t.Fatal("unable to revoke")
	}
}
