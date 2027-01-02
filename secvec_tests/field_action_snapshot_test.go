//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestFieldActionSnapshot(t *testing.T) {
	var session sv.FieldSession
	var calls int
	for _, src := range []string{"plain", "%41B%43", "plain", "from os import path\n"} {
		raw := []byte(src)
		var row sv.FieldResult
		if err := session.Reset(plans.FlowPayload, 19, func(f sv.FieldResult) { row = f }); err != nil {
			t.Fatal(err)
		}
		prior := calls
		var snap ragel.StreamStats
		err := session.ObserveActions(func(f sv.FieldActionFacts) {
			calls++
			snap = f.Actions.Statistics()
			if f.Identity.Part != ragel.FlowContent || f.Role != plans.Content || f.Start != 19 || f.End != 19+len(raw) || snap.BytesTotal != len(raw) || f.Actions.Status() != 0 {
				t.Error("identity, coverage or width lost")
			}
			rawTrack, decoded := ragel.TrackRaw, ragel.TrackDecoded
			if _, ok := f.Actions.Flag(rawTrack, "morph_outer_json"); !ok {
				t.Error("missing declared flag")
			}
			if _, ok := f.Actions.Register(rawTrack, "script_element_end"); !ok {
				t.Error("missing declared register")
			}
			n, ok := f.Actions.Slot(rawTrack, "genre_src_decls")
			if !ok || (n > 0) != (src == "from os import path\n") {
				t.Errorf("source declarations %d %v", n, ok)
			}
			if _, ok := f.Actions.Slot(decoded, "genre_src_decls"); ok != snap.HasDecoded {
				t.Error("track availability lost")
			}
			if _, ok := f.Actions.Slot(rawTrack, "absent-test-slot"); ok {
				t.Error("unbound slot promoted to a known zero")
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = session.Feed(raw[:1], false); err != nil || calls != prior {
			t.Fatal(err)
		}
		clear(raw[:1])
		if err = session.ObserveActions(nil); err == nil {
			t.Fatal("late binding accepted")
		}
		if _, err = session.Feed(raw[1:], true); err != nil {
			t.Fatal(err)
		}
		clear(raw)
		if calls != prior+1 || row.Identity.Ordinal != 0 || snap.Freq[src[0]] == 0 || snap.HasDecoded != (src == "%41B%43") {
			t.Error("expired statistics or unmatched observer")
		}
		if n := session.Coverage().Flow; n.ActionStarts != 1 || n.ActionBytes != len(raw) || n.ActionDropped != 0 {
			t.Fatal(n)
		}
	}
	if err := session.Reset(plans.FlowQuery, 0, func(sv.FieldResult) {}); err != nil {
		t.Fatal(err)
	}
	prior := calls
	if _, err := session.Feed([]byte("a=1"), true); err != nil || calls != prior {
		t.Fatal("observer survived reset")
	}
}
