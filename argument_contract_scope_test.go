//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
	"testing"
)

// The local ordinals are deliberately identical in the two messages.
// A reset must invalidate joins, without invalidating a committed tuple.
func TestArgumentContractTimingScope(t *testing.T) {
	plan, err := vecplan.TimingOperands()
	if err != nil {
		t.Fatal(err)
	}
	r, err := plan.NewReader()
	if err != nil {
		t.Fatal(err)
	}
	var names ragel.OperandNames
	capture := func(text string) ragel.OperandSummary {
		r.ResetWithNames(&names)
		src := []byte(text)
		r.Push(src)
		out := r.Finish()
		clear(src)
		if !out.Complete() {
			t.Fatal("timing field not committed")
		}
		return out
	}
	origin := capture("app.example.test")
	value := capture("\"" + timingPairs + "\"")
	wire := capture(timingWire(timingPairs))
	names.Reset()
	other := capture("web.example.test")
	if ok, observed := vecplan.TimingReport(&value, &wire, &origin); !observed || !ok {
		t.Fatal("lost detached timing tuple on reuse")
	}
	if ok, observed := vecplan.TimingReport(&value, &wire, &other); ok || observed {
		t.Fatalf("mixed unrelated name scopes: matched=%t observed=%t", ok, observed)
	}
	r.ResetWithNames(&names)
	r.Push([]byte("app.ex"))
	names.Reset()
	r.Push([]byte("ample.test"))
	stale := r.Finish()
	if stale.Complete() {
		t.Error("accepted a name scope reset during the field")
	}
}
