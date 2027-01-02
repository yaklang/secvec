package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// The two complete inputs exercise the original backend comparison.
// The third input has no known final length on the first delivery.
type actionInput struct {
	closed  *ragel.ClosedActions
	session secvec.FieldSession
}

func actionInputs(t testing.TB) []*actionInput {
	t.Helper()
	makeInput := func(pure bool) *actionInput {
		c, err := secvec.NewPayloadActionCheck(pure)
		if err != nil {
			t.Fatal(err)
		}
		if pure && c.HasC99Kernel() {
			t.Fatal("portable reader has native kernel")
		}
		t.Cleanup(func() {
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		})
		return &actionInput{closed: c}
	}
	return []*actionInput{makeInput(false), makeInput(true), {}}
}

func (r *actionInput) read(t *testing.T, raw []byte, visit func(ragel.FlowActions)) {
	t.Helper()
	if r.closed != nil {
		if err := r.closed.Scan(raw, visit); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := r.session.Reset(plans.FlowPayload, 0, func(secvec.FieldResult) {}); err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := r.session.ObserveActions(func(f secvec.FieldActionFacts) {
		n++
		if len(raw) == 0 {
			// The protocol commits an empty field without sealing a lexical
			// track. Both closed readers independently run the original oracle.
			x := f.Actions.Results()
			if f.Start != 0 || f.End != 0 || f.State != secvec.FieldEmpty || f.Actions.Status() != ragel.Partial || x.Available(ragel.TrackRaw) || x.Available(ragel.TrackDecoded) {
				t.Fatalf("unexpected empty state %d, status %d", f.State, f.Actions.Status())
			}
			return
		}
		if f.Start != 0 || f.End != len(raw) || f.Actions.Status() != 0 || f.Actions.Statistics().BytesTotal != len(raw) {
			t.Fatal("missing field actions", len(raw), f.Start, f.End, f.Actions.Status())
		}
		visit(f.Actions)
	}); err != nil {
		t.Fatal(err)
	}
	middle := len(raw) / 2
	if used, err := r.session.Feed(raw[:middle], false); err != nil || used != middle || n != 0 {
		t.Fatal("partial delivery", used, err, n)
	}
	if used, err := r.session.Feed(raw[middle:], true); err != nil || used != len(raw)-middle || n != 1 {
		t.Fatal("final delivery", used, err, n)
	}
	flow := r.session.Coverage().Flow
	if flow.ActionStarts != 1 || flow.ActionBytes != len(raw) || flow.ActionDropped != 0 {
		t.Fatal("non-unique action pass", flow)
	}
}

func namedFlag(t *testing.T, actions ragel.FlowActions, track ragel.TrackKind, name string) bool {
	t.Helper()
	value, ok := actions.Flag(track, name)
	if !ok {
		// Original negative assertions may also rule out inactive transforms.
		// A missing declaration on the raw track is always a schema failure.
		if _, bound := actions.Flag(ragel.TrackRaw, name); !bound {
			t.Fatalf("missing flag %q", name)
		}
		facts := actions.Results()
		if facts.Available(track) {
			t.Fatalf("missing flag %q on active track %d", name, track)
		}
	}
	return value
}
func namedSlot(t *testing.T, actions ragel.FlowActions, track ragel.TrackKind, name string) int32 {
	t.Helper()
	n, ok := actions.Slot(track, name)
	if !ok {
		t.Fatalf("missing slot %q on track %d", name, track)
	}
	return n
}

func namedRegister(t *testing.T, actions ragel.FlowActions, track ragel.TrackKind, name string) int32 {
	t.Helper()
	n, ok := actions.Register(track, name)
	if !ok {
		t.Fatalf("missing register %q on track %d", name, track)
	}
	return n
}

func TestActionReaderScope(t *testing.T) {
	readers := actionInputs(t)
	for _, raw := range [][]byte{[]byte("topic"), {}, []byte("line%20one"), {}, []byte("9")} {
		calls := 0
		for _, reader := range readers {
			reader.read(t, raw, func(a ragel.FlowActions) {
				calls++
				if _, ok := a.Flag(ragel.TrackRaw, "missing_test_flag"); ok {
					t.Error("unbound action appeared")
				}
				if a.Statistics().BytesTotal != len(raw) {
					t.Error("previous input retained")
				}
			})
		}
		want := len(readers)
		if len(raw) == 0 {
			want = 2
		}
		if calls != want {
			t.Fatalf("%d action results for %d bytes, want %d", calls, len(raw), want)
		}
	}
}

func namedHits(t *testing.T, actions ragel.FlowActions, track ragel.TrackKind, name string) uint16 {
	t.Helper()
	c, ok := actions.Chain(track, name)
	if !ok {
		t.Fatalf("missing chain %q on track %d", name, track)
	}
	return c.Hits
}
func namedUnfenced(t *testing.T, actions ragel.FlowActions, track ragel.TrackKind, name string) bool {
	t.Helper()
	b, ok := actions.UnfencedFlag(track, name)
	if !ok {
		t.Fatalf("missing flag %q on track %d", name, track)
	}
	return b
}
func anyNamedFlag(t *testing.T, actions ragel.FlowActions, name string) bool {
	t.Helper()
	return namedFlag(t, actions, ragel.TrackRaw, name) || namedFlag(t, actions, ragel.TrackDecoded, name) || namedFlag(t, actions, ragel.TrackBase64, name)
}

// Each reader has its own state. The declaration and lookup names are
// identical across kernels, including profiles without morphology.
func actionProfiles(t testing.TB, options secvec.PayloadActionOptions) []*ragel.ClosedActions {
	t.Helper()
	p, err := options.Compile()
	if err != nil {
		t.Fatal(err)
	}
	readers := make([]*ragel.ClosedActions, 0, 2)
	for _, pure := range []bool{false, true} {
		r, err := p.NewClosedActions(pure)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := r.Close(); err != nil {
				t.Error(err)
			}
		})
		readers = append(readers, r)
	}
	return readers
}
