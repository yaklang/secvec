//go:build minirehs_regions

package secvec

import (
	"fmt"

	"testing"
	"time"

	"github.com/yaklang/secvec/internal/offline"
)

func testEdge(t testing.TB, name string) *HTTPEdge {
	t.Helper()
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewHTTPEdge(name, [32]byte{7}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var edgeControl = offline.EdgeListControl

func TestEdgeRouteIsolatesRecordBudget(t *testing.T) {
	var w HTTPRegionWorkspace
	e := testEdge(t, "records")
	w.frame.endpoint = []byte("POST /items")
	if err := w.SetStandardByteLimit(128); err != nil {
		t.Fatal(err)
	}
	plain, ok := e.route(&w)
	if !ok || plain != e.index('r', edgeID{}, 128, "POST /items") {
		t.Fatal("legacy route key changed")
	}
	if err := w.SetByteBudget(HTTPByteBudget{StandardBytes: 128, RecordReserve: true}); err != nil {
		t.Fatal(err)
	}
	if records, ok := e.route(&w); !ok || records == plain {
		t.Fatal("reservation policies share a route key")
	}
	seen := make(map[edgeID]bool)
	for i := 0; i < 1024; i++ {
		w.SetFramingOptions(HTTPFramingOptions{
			WireMessage: i&1 != 0, UnfoldHeaders: i&2 != 0,
			JSONContainers: i&4 != 0, Base64JSON: i&8 != 0,
			JSONSingleQuotes: i&16 != 0, JSONBareKeys: i&32 != 0,
			UntrustedClientIPHeaders: i&64 != 0, RecoverPlaintextCoding: i&128 != 0,
			RestoreLatin1Binary: i&256 != 0, ProtobufPart: i&512 != 0,
		})
		id, ok := e.route(&w)
		if !ok || seen[id] || id == plain {
			t.Fatal("framing policies share a route key")
		}
		seen[id] = true
	}
}

const edgeAlert = "GET /prefs?x=one%00two HTTP/1.1\r\nHost: control.invalid\r\n\r\n"

func controlFeedback(i int) EdgeFeedback {
	return EdgeFeedback{EdgeBenign, fmt.Sprint(i % 2), fmt.Sprint(i)}
}

type edgeFixture struct {
	l               *EdgeLearner
	candidate       *EdgeCandidate
	approval        *EdgeApproval
	controls        []EdgeObservation
	positive, first EdgeObservation
	raw             []byte
}

func prepareEdge(t testing.TB, e *HTTPEdge, method EdgeMethod, version uint64) edgeFixture {
	t.Helper()
	l, err := e.NewLearner(EdgeLimits{})
	if err != nil {
		t.Fatal(err)
	}
	f := edgeFixture{l: l}
	var w HTTPRegionWorkspace
	defer w.Close()
	observed := make(map[edgeVector]bool)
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
		p := o.fields[o.eligible-1]
		if observed[p.x] {
			continue
		}
		observed[p.x] = true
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
	if _, err = v.Approve(); err != ErrEdgeValidation {
		t.Fatal("no attack validation", err)
	}
	if yes, err := v.Validate(positive, EdgeFeedback{EdgeAttack, "independent", "control"}); err != nil || yes {
		t.Fatal("attack override", err)
	}
	f.approval, err = v.Approve()
	if err != nil {
		t.Fatal(err)
	}
	return f
}
