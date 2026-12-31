package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Run the same layout, interval, window and projection subscriptions as
// detection. The tests supply a prediction to isolate evidence from model
// drift. Neither the receiver nor its caller retains an interval after EOF.
type contractReceiver struct {
	*payloadIntervals
	t          testing.TB
	check      func(*contractInterval)
	deliveries int
}
type contractInterval struct {
	z      *payloadIntervals
	event  ragel.IntervalDelivery
	vector PVec2x
	pre    payloadCues
}

func (r *contractReceiver) CommitPartition(ev ragel.IntervalDelivery, local ragel.LocalWindow) {
	r.t.Helper()
	z := r.payloadIntervals
	if !z.ready || z.failed || ev.Index != r.deliveries || ev.Parent.Status() != 0 || z.stats.BytesTotal != ev.Span.End-ev.Span.Start {
		r.t.Fatalf("incomplete interval %d span=%+v status=%v", ev.Index, ev.Span, ev.Parent.Status())
	}
	v, missing := z.plan.finishInterval(&z.seed, ev.Parent, local)
	if missing != 0 {
		r.t.Fatalf("interval %d missing %#x", ev.Index, missing)
	}
	r.deliveries++
	r.check(&contractInterval{z: z, event: ev, vector: v, pre: payloadSignals(&v)})
}

func contractIntervals(t testing.TB, input []byte, check func(*contractInterval)) int {
	t.Helper()
	plan, err := compiledPayloadDetectPlan()
	if err != nil {
		t.Fatal(err)
	}
	p, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	var z payloadIntervals
	z.reset(p, nil, ContentOff, nil, nil, nil, nil, len(input))
	defer z.release()
	r := contractReceiver{payloadIntervals: &z, t: t, check: check}
	status, err := z.stream.Deliver(plan, input, ragel.SyntaxOptions{}, &r)
	if err != nil || z.failed || status.Status != 0 || status.Bytes != len(input) || r.deliveries != status.Intervals || r.deliveries != z.count || r.deliveries == 0 {
		t.Fatalf("intervals %d/%d width=%d progress=%+v err=%v", r.deliveries, z.count, len(input), status, err)
	}
	return r.deliveries
}

// For a local witness the prior disposition is the one already selected.
// A rejected candidate must leave that disposition unchanged.
func contractBehavior(t testing.TB, input []byte, check func(*contractInterval)) {
	t.Helper()
	n := contractIntervals(t, input, check)
	if n != 1 {
		t.Fatalf("expected a single physical interval, got %d", n)
	}
}

func (i *contractInterval) candidate(prior PayloadDetection) PayloadDetection {
	i.z.best, i.z.selected = prior, prior.Alert || prior.Review
	next, _ := i.z.intervalDecision(i.event, prior.Prediction, &i.vector)
	return next
}

// A model result that would alert without an explanation. Mere absence of
// a match, another classifier result, or a review cannot prove context.
func (i *contractInterval) explained(label string) bool {
	p := Prediction{Label: label, IsAttack: true, Tier: TierHigh}
	d, _ := i.z.intervalDecision(i.event, p, &i.vector)
	return d.Source == PayloadFromContext && !d.Alert && !d.Review && !d.ContextRequired
}

// Inject an existing alert through the interval evidence path. A new
// prediction is not run here. The high tier makes the no-proof result an
// alert even when the fixture only supplies the prior family.
func (i *contractInterval) resolveAlert(d PayloadDetection) PayloadDetection {
	i.z.best, i.z.selected = d, true
	p := d.Prediction
	if p.Label == "" {
		p.Label, p.IsAttack = d.Family, d.Alert
	}
	p.Tier = TierHigh
	out, _ := i.z.intervalDecision(i.event, p, &i.vector)
	return out
}

func contractContext(t testing.TB, raw []byte, label string) (ok bool) {
	t.Helper()
	contractBehavior(t, raw, func(s *contractInterval) { ok = s.explained(label) })
	return
}

// Feed the real model from the keys that accompanied this delivery. No
// source spelling, custom lexicon, or second projection is available here.
func (i *contractInterval) predict(t testing.TB, m *Model) Prediction {
	t.Helper()
	var signal *lexicalSignal
	if m.lexical != nil {
		if !m.usesOrderedKeys() {
			t.Fatal("expected the built-in ordered lexical head")
		}
		signal = &lexicalSignal{}
		n, ok := i.event.CopyKeys(signal.keys.Index[:])
		if !ok {
			t.Fatal("missing committed lexical keys")
		}
		signal.keys.Count = n
	}
	return m.predictAcquired(i.vector[:], signal, false, true, nil, nil)
}

func (i *contractInterval) escaped(t testing.TB, m *Model) bool {
	t.Helper()
	p := i.predict(t, m)
	before := i.z.model
	i.z.model = m
	d, _ := i.z.intervalDecision(i.event, p, &i.vector)
	i.z.model = before
	return p.IsAttack && p.Label == ClassSuspiciousObfusc && d.Source == PayloadFromContext && !d.Alert && !d.Review && !d.ContextRequired
}
