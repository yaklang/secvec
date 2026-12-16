//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"reflect"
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

func TestEdgeKnownRecordDoesNotNeedFeedback(t *testing.T) {
	e := testEdge(t, "prefs")
	var w HTTPRegionWorkspace
	defer w.Close()
	resolved := 0
	for i := 0; i < 64; i++ {
		r, o, err := e.CaptureInto(offline.EdgeControl(i), nil, &w)
		if r.Base.Resolution == HTTPResolvedMetadata {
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

func TestEdgeLearningBoundaries(t *testing.T) {
	e := testEdge(t, "service")
	other := testEdge(t, "other")
	cfg := e.cfg
	if _, err := NewHTTPEdge("service", [32]byte{}, cfg); err == nil {
		t.Fatal("zero secret")
	}
	cfg.Selection.MaxK = 0
	if _, err := NewHTTPEdge("service", [32]byte{7}, cfg); err == nil {
		t.Fatal("unbounded K")
	}
	if _, err := e.NewLearner(EdgeLimits{Fields: maxEdgeFields + 1}); err == nil {
		t.Fatal("unbounded fields")
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	l, _ := e.NewLearner(EdgeLimits{Fields: 1, Records: 12, PerSource: 8})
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
	if m, err := l.Train(EdgeProfile, 1, time.Now().Add(time.Hour)); err != nil || m.Rules() != 0 {
		t.Fatal("passive learning", err)
	}
	if l.Feedback(o, EdgeFeedback{}) != ErrEdgeFeedback {
		t.Fatal("implicit trust")
	}
	if err = l.Feedback(o, controlFeedback(0)); err != nil {
		t.Fatal(err)
	}
	if l.Feedback(o, controlFeedback(1)) != ErrEdgeDuplicate {
		t.Fatal("same measurements received another vote")
	}
	var next EdgeObservation
	for i := 1; i < 64 && l.Counts().Records < 8; i++ {
		_, next, err = e.CaptureInto(edgeControl(i), nil, &w)
		if err != nil || !next.Eligible() {
			continue
		}
		if l.Feedback(next, controlFeedback(0)) != ErrEdgeDuplicate {
			t.Fatal("group reused")
		}
		err = l.Feedback(next, controlFeedback(i*2))
		if err != nil && err != ErrEdgeDuplicate {
			t.Fatal(err)
		}
	}
	if m, err := l.Train(EdgeIncremental, 1, time.Now().Add(time.Hour)); err != nil || m.Rules() != 0 || l.Counts().Sources != 1 || l.Counts().Records != 8 {
		t.Fatal("single-source promotion", err)
	}
	_, unrelated, _ := e.CaptureInto([]byte("GET /shop?title=welcome HTTP/1.1\r\nHost: control.invalid\r\n\r\n"), nil, &w)
	if n, err := l.Observe(unrelated); n != 0 || err != nil {
		t.Fatal("unbounded observation table", n, err)
	}
	if l.Feedback(unrelated, controlFeedback(100)) != ErrEdgeLimit {
		t.Fatal("source cap")
	}
	_, foreign, _ := other.CaptureInto(edgeControl(1), nil, &w)
	if _, err = l.Observe(foreign); err != ErrEdgeMismatch || l.Feedback(foreign, controlFeedback(3)) != ErrEdgeMismatch {
		t.Fatal("cross-tenant feedback")
	}
	_, partial, _ := e.CaptureInto([]byte("POST /prefs HTTP/1.1\r\nContent-Length: 50\r\n\r\nshort"), nil, &w)
	if !partial.Incomplete() || l.Feedback(partial, controlFeedback(1)) != ErrEdgeIncomplete {
		t.Fatal("partial capture learned")
	}
	_, positive, _ := e.CaptureInto([]byte(edgeAlert), nil, &w)
	if l.Feedback(positive, controlFeedback(1)) != ErrEdgeProtected {
		t.Fatal("alert learned as benign")
	}
	if l.Feedback(o, EdgeFeedback{EdgeAttack, "0", "0"}) != ErrEdgeDuplicate || l.Counts().Vetoes != 1 {
		t.Fatal("duplicate defeated veto")
	}
	if err = l.Feedback(unrelated, EdgeFeedback{EdgeAttack, "0", "1"}); err != ErrEdgeLimit || !l.Counts().Blocked {
		t.Fatal("veto overflow not closed", err)
	}
	if _, err = l.Train(EdgeProfile, 2, time.Now().Add(time.Hour)); err != ErrEdgeVeto {
		t.Fatal("veto overflow trained")
	}
}

func TestEdgeValidationAndRevocation(t *testing.T) {
	e := testEdge(t, "service")
	f := prepareEdge(t, e, EdgeIncremental, 1)
	for _, pair := range []struct {
		o    EdgeObservation
		fb   EdgeFeedback
		want error
	}{
		{f.first, controlFeedback(200), ErrEdgeDuplicate},
		{f.controls[0], controlFeedback(0), ErrEdgeDuplicate},
		{f.controls[0], EdgeFeedback{EdgeAttack, "audit", "unrelated"}, ErrEdgeVeto},
	} {
		v := f.candidate.NewValidation()
		if _, err := v.Validate(pair.o, pair.fb); err != pair.want {
			t.Fatal(err)
		}
		if _, err := v.Approve(); err != pair.want {
			t.Fatal("ignored validation failure")
		}
	}
	if e.Stage(&EdgeApproval{}) == nil || testEdge(t, "other").Stage(f.approval) != ErrEdgeMismatch {
		t.Fatal("unauthorized staging")
	}
	if err := e.Stage(f.approval); err != nil {
		t.Fatal(err)
	}
	if e.Promote(1) != ErrEdgeValidation {
		t.Fatal("promoted unseen model")
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	r, err := e.DetectInto(f.raw, nil, &w)
	if err != nil || !r.ShadowResolved || r.Resolved || !r.Review() || e.Promote(1) != nil {
		t.Fatal("invalid shadow", err)
	}
	if f.l.Feedback(f.first, EdgeFeedback{EdgeAttack, "review", "attack"}) != ErrEdgeDuplicate {
		t.Fatal("opposing feedback")
	}
	if f.candidate.WouldResolve(f.controls[0]) || e.Status().Live != 0 || e.Stage(f.approval) != ErrEdgeVersion {
		t.Fatal("veto ignored")
	}
	if _, _, err = e.Seal(); err != ErrEdgeVersion {
		t.Fatal("sealed revoked release")
	}
	if r, err = e.DetectInto(f.raw, nil, &w); err != nil || r.Resolved || !r.Review() {
		t.Fatal("revoked model used", err)
	}
	if e.Rollback(1) != nil {
		t.Fatal("unable to revoke")
	}
}

func TestEdgeServingKeepsDetector(t *testing.T) {
	e := testEdge(t, "service")
	f := prepareEdge(t, e, EdgeProfile, 1)
	var w, base HTTPRegionWorkspace
	defer w.Close()
	defer base.Close()
	if err := e.Stage(f.approval); err != nil {
		t.Fatal(err)
	}
	if r, err := e.DetectInto(f.raw, nil, &w); err != nil || !r.ShadowResolved || r.Resolved || !r.Review() {
		t.Fatal("shadow changed serving", err)
	}
	if e.Promote(1) != nil {
		t.Fatal("promotion failed")
	}
	for _, mode := range []ContentMode{ContentOff, ContentDetailed, ContentCompact, ContentOff} {
		if err := w.SetContentMode(mode); err != nil {
			t.Fatal(err)
		}
		for i, raw := range [][]byte{
			f.raw, bytes.Replace(f.raw, []byte("/prefs"), []byte("/other"), 1),
			bytes.Replace(f.raw, []byte("document"), []byte("password"), 1),
			bytes.Replace(f.raw, []byte("document"), []byte("redirect"), 1),
			bytes.Replace(f.raw, []byte("/prefs"), []byte("/prefs?x=a%00b"), 1),
			bytes.Replace(f.raw, []byte("/prefs"), []byte("/prefs?extra=onload=ready"), 1),
			f.raw[:len(f.raw)-2], []byte(edgeAlert), []byte("GET / HTTP/1.1\r\nHost: control.invalid\r\n\r\n"),
		} {
			want, err := e.detector.DetectInto(raw, e.cfg, nil, &base)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.DetectInto(raw, nil, &w)
			if err != nil || !reflect.DeepEqual(got.Base, want) || got.Resolved != (i == 0) || got.Review() != (want.Review && i != 0) {
				t.Fatal("serving difference", mode, i, err, got.Resolved, got.Base.Outcome)
			}
			b, o, err := e.CaptureInto(raw, nil, &w)
			if err != nil || !reflect.DeepEqual(b.Base, want) || b.Resolved != got.Resolved || w.content.mode != mode || b.Resolved && !o.Eligible() {
				t.Fatal("sampled difference", mode, i, err)
			}
		}
	}
	if _, _, err := e.CaptureInto(nil, nil, &w); err == nil || w.content.mode != ContentOff || w.values.edge {
		t.Fatal("capture error leaked state")
	}
}

func TestEdgeSampleDoesNotChangeK(t *testing.T) {
	e := testEdge(t, "service")
	f := prepareEdge(t, e, EdgeProfile, 1)
	publishEdge(t, e, f)
	var w, all, ref HTTPRegionWorkspace
	defer w.Close()
	defer all.Close()
	defer ref.Close()
	if w.SetEdgeSampleLimit(257) == nil || w.SetEdgeSampleLimit(-1) == nil {
		t.Fatal("unbounded sample")
	}
	if err := all.SetContentMode(ContentCompact); err != nil {
		t.Fatal(err)
	}
	cfg := e.cfg
	cfg.Selection.MinK = cfg.Selection.MaxK
	data := [][]byte{
		[]byte("GET /catalog?a=one&b=dog&c=another%20plain%20label&price=125&set=a5b&code=blue&num=2 HTTP/1.1\r\nHost: control.invalid\r\nCookie: theme=light; ui=hello; version=2\r\n\r\n"),
		[]byte("GET /catalog?title=first&title=second&item=yellow&item=2&description=onload=ready HTTP/1.1\r\nHost: control.invalid\r\n\r\n"),
		f.raw, []byte(edgeAlert),
	}
	for _, limit := range []int{8, 1, 256, 0} {
		if err := w.SetEdgeSampleLimit(limit); err != nil {
			t.Fatal(err)
		}
		for j, raw := range data {
			expected, err := e.DetectInto(raw, nil, &ref)
			if err != nil {
				t.Fatal(err)
			}
			full, err := e.detector.DetectInto(raw, cfg, nil, &all)
			if err != nil {
				t.Fatal(err)
			}
			r, o, err := e.CaptureInto(raw, nil, &w)
			if err != nil || !reflect.DeepEqual(r.Base, expected.Base) || r.Resolved != expected.Resolved || len(r.Sampled) > limit {
				t.Fatal("capture changed K or decision", limit, j, err)
			}
			if j == 0 && limit >= 8 && len(r.Sampled) == 0 {
				t.Fatal("expected additional sample")
			}
			used := map[int]bool{}
			for _, a := range r.Base.Regions.Fields {
				used[a.Index] = true
			}
			for n, p := range r.Sampled {
				if p.Index >= limit || used[p.Index] {
					t.Fatal("duplicate or out of range")
				}
				used[p.Index] = true
				match := false
				for i, q := range full.Regions.Fields {
					if q.Index != p.Index {
						continue
					}
					c, ok := all.RegionContent(i)
					match = ok && c == w.sampling.slots[n].content && q.Vector == p.Vector && q.Name == p.Name
				}
				if !match {
					t.Fatal("mismatched sampled content", n, limit, j)
				}
			}
			for i := 0; i < o.Fields(); i++ {
				k, ok := o.Position(i)
				if !ok || k >= len(r.Base.Regions.Fields)+len(r.Sampled) {
					t.Fatal("missing observed position")
				}
			}
			if got, err := e.DetectInto(raw, nil, &w); err != nil || len(got.Sampled) != 0 || len(w.sampling.out) != 0 {
				t.Fatal("stale diagnostic sample")
			}
		}
	}
}
