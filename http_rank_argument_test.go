//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A vote is obtained only from the committed actions. A covered empty vote
// and an unobserved role are independent outcomes.
func TestArgumentReductionContract(t *testing.T) {
	b := ragel.NewBuilder()
	if err := ObserveArgumentCommands(b); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, portable := range []bool{false, true} {
		reader, err := p.NewClosedActions(contractColumnOptions(), maxProofBytes, portable)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		for i, tt := range []struct {
			data    string
			loc     ParamLocation
			wire    bool
			want    HTTPBehavior
			changes uint32
		}{
			{"dir%20C%3A%5Cwork", LocBody, false, HTTPBehaviorCommand, 3},
			{"dir%20C%3A%5Cwork%", LocBody, false, 0, 0},
			{"dir%20C%3A%5Cwork", LocCookie, true, 0, 0},
			{"dir%20C%3A%5Cwork", LocCookie, false, HTTPBehaviorCommand, 3},
			{"directory listing", LocCookie, false, 0, 0},
			{"dir C:\\work", LocCookie, true, HTTPBehaviorCommand, 0},
			{"dir C:\\work", LocCookie, false, 0, 0},
		} {
			view := ragel.TrackDecoded
			if tt.wire {
				view = ragel.TrackRaw
			}
			data := []byte(tt.data)
			var facts HTTPCommandFacts
			contractScan(t, reader, data, func(actions ragel.FlowActions) { facts = CaptureHTTPCommand(actions) })
			clear(data)
			v := facts.Project(i, tt.loc, len(data), view)
			got, basis, changes, pending, ok := v.Evidence.Kind, v.Basis, v.Changes, v.Pending, v.Observed
			if got != 0 && (v.Evidence.Index != i || v.Evidence.Track != view || v.Evidence.Location != tt.loc) {
				t.Fatalf("case %d lost identity: %+v", i, v)
			}
			if !ok {
				t.Fatalf("case %d missing role", i)
			}
			if pending || got != tt.want || got != 0 && changes != tt.changes {
				t.Fatalf("case %d vote kind=%v changes=%d pending=%t", i, got, changes, pending)
			}
			if tt.loc == LocCookie && basis != HTTPBasisUnknown {
				t.Fatalf("unexpected basis for %d", i)
			}
			if tt.changes != 0 {
				if partial := facts.Project(i, tt.loc, len(data)+1, view); partial.Evidence.Kind != 0 || partial.Pending || partial.Observed {
					t.Fatalf("used partial coverage in case %d", i)
				}
			}
		}
	}
}
