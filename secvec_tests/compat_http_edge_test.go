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

func controlFeedback(i int) secvec.EdgeFeedback {
	return secvec.EdgeFeedback{Label: secvec.EdgeBenign, Source: fmt.Sprint(i % 2), Group: fmt.Sprint(i)}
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
	if yes, err := v.Validate(positive, secvec.EdgeFeedback{Label: secvec.EdgeAttack, Source: "independent", Group: "control"}); err != nil || yes {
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
