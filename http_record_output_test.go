//go:build minirehs_regions

package secvec

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	decision "github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans"
)

// The two ordinary names are inert data. Exercise the same program and
// typed output that serve Cookie slots without providing a raw visitor.
func TestCookieRecordOutput(t *testing.T) {
	prog, _ := declaredPayload()
	plan, err := prog.CompileRegionPlan(ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, SkipLegacyMaterialize: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	type example struct {
		src          string
		role         ragel.Role
		raw, decoded decision.RecordVerdict
	}
	// RegionIdentity.Role is an opaque subscriber ID. Check the mapping
	// from physical cookie events separately in TestCookieRecordRole.
	const (
		valueID ragel.Role = iota + 1
		nameID
		pairID
		fragmentID
	)
	const none = decision.NoRecord
	const pair = decision.HessianContainer
	const unknown = decision.Unobserved
	samples := []example{
		{"  HESSIAN 1.0 java.util.HashMap  ", valueID, pair, unknown},
		{"Hessian 1.0 java.util.Hash", pairID, none, unknown},
		{"he%73sian 1.0 java.util.HashMap", fragmentID, none, pair},
		{"Hessian 1.0", valueID, none, unknown},
		{"java.util.HashMap", nameID, none, unknown},
		{"  HESSIAN 1.0 java.util.HashMap  ", pairID, pair, unknown},
		{"a", valueID, unknown, unknown},
		{"alpha", valueID, unknown, unknown},
		{"alphas", valueID, none, unknown},
		{strings.Repeat("k", maxProofBytes), valueID, none, unknown},
		{strings.Repeat("k", maxProofBytes+1), valueID, unknown, unknown},
	}
	for _, share := range []bool{true, false} {
		count := 0
		if err := r.BeginPlan(0, plan, ragel.RegionLimits{}, func(int, []byte, *ragel.Scratch) { t.Fatal("exclusive output used the byte visitor") }); err != nil {
			t.Fatal(err)
		}
		err = r.SelectOutputs(func(f ragel.RegionOutput) {
			i := f.Index()
			if i != count {
				t.Fatalf("field order %d after %d", i, count)
			}
			s := samples[i%len(samples)]
			at := i * (maxProofBytes + 8)
			meta := f.Meta()
			span, ready := f.Facts().Range(ragel.TrackRaw, 0, meta.Width)
			if !ready || meta.Index != i || meta.Role != s.role || meta.Width != len(s.src) ||
				meta.RawStart != at || span.RawStart != at || span.RawEnd != at+len(s.src) {
				t.Fatalf("identity %d %+v span %+v", i, meta, span)
			}
			for _, tc := range []struct {
				track ragel.TrackKind
				want  decision.RecordVerdict
			}{{ragel.TrackRaw, s.raw}, {ragel.TrackDecoded, s.decoded}} {
				env, present := f.Facts().Envelope(tc.track)
				lit := f.Literals(tc.track)
				lex, lexical := lit.Lexical(recordWords)
				oct, layers, observed := lit.Octets(recordOctets)
				if tc.track == ragel.TrackDecoded && meta.DecodedLen == 0 {
					if present || lexical || observed || tc.want != unknown {
						t.Fatalf("missing view %d borrowed facts", i)
					}
					continue
				}
				if !present || !lexical || !observed {
					t.Fatalf("uncommitted field %d track %d: envelope %t lexical %t octets %t", i, tc.track, present, lexical, observed)
				}
				// A committed zero-layer result distinguishes a non-trigger from
				// an operand outside the declared evidence window. The record
				// policy, not an empty token span, decides the latter case.
				facts := decision.Record{
					Known:  recordSelection.OperandWidth(env.TrimLen),
					Length: env.TrimLen, Classes: decision.RecordClass(lex.Classes),
					Octets:      decision.OctetClass(oct.Bits[0] | uint64(oct.Head)),
					OctetLength: oct.Width, Layer: uint8(layers),
				}
				got := decision.RecordDecision(facts, false, false)
				if got != tc.want {
					t.Errorf("field %d track %d width %d got %d want %d", i, tc.track, env.TrimLen, got, tc.want)
				}
			}
			count++
		})
		if err != nil {
			t.Fatal(err)
		}
		if share {
			r.ReuseEqualRegions()
		} else {
			r.EnableArena()
		}
		for i := 0; i < 6*len(samples); i++ {
			s := samples[i%len(samples)]
			if err := r.OutputNext(ragel.RegionIdentity{Role: s.role, RawStart: i * (maxProofBytes + 8)}, true); err != nil {
				t.Fatal(err)
			}
			if ok, err := r.Push(i, []byte(s.src)); !ok || err != nil {
				t.Fatalf("push %d %v", i, err)
			}
		}
		if _, err := r.Finish(); err != nil || count != len(samples)*6 {
			t.Fatalf("finish %d %v", count, err)
		}
	}
}

func TestCookieRecordRole(t *testing.T) {
	// An assigned identifier, a name-only fragment, and a value have
	// distinct physical identities. The enclosing pair is carried by the
	// value's committed ListEvent, never borrowed from a neighbouring key.
	const base = 31
	input := []byte("id=blue; name; id=red")
	want := []struct {
		role               ragel.Role
		part               ragel.FlowPart
		start, end, parent int
		bare, item         bool
	}{
		{plans.CookieName, plans.FlowCookieName, 0, 2, 0, false, false},
		{plans.CookieValue, plans.FlowCookieValue, 3, 7, 0, false, true},
		{plans.CookieName, plans.FlowCookieName, 9, 13, 2, true, true},
		{plans.CookieName, plans.FlowCookieName, 15, 17, 3, false, false},
		{plans.CookieValue, plans.FlowCookieValue, 18, 21, 3, false, true},
	}
	var session FieldSession
	for cut := 0; cut <= len(input); cut++ {
		got := 0
		if err := session.Reset(plans.FlowCookie, base, func(r FieldResult) {
			if got >= len(want) {
				t.Fatalf("cut %d extra field %d", cut, got)
			}
			w := want[got]
			id := r.Identity
			if r.Role != w.role || id.Input != plans.FlowCookie || id.Part != w.part ||
				id.Ordinal != got || id.Parent != w.parent || id.Bare != w.bare || r.HasItem != w.item ||
				r.Facts.RawStart != base+w.start || r.Facts.RawEnd != base+w.end {
				t.Fatalf("cut %d field %d got role=%d ordinal=%d parent=%d part=%d bare=%v item=%v span=[%d,%d) want %+v", cut, got, r.Role, id.Ordinal, id.Parent, id.Part, id.Bare, r.HasItem, r.Facts.RawStart, r.Facts.RawEnd, w)
			}
			if w.item {
				start, equal := w.start, -1
				if !w.bare {
					start, equal = want[got-1].start, base+want[got-1].end
				}
				if r.Item.Start != base+start || r.Item.Equal != equal || r.Item.End != base+w.end || r.Item.Duplicate != (got == len(want)-1) {
					t.Fatalf("cut %d field %d wrong pair [%d,%d) equal=%d duplicate=%v", cut, got, r.Item.Start, r.Item.End, r.Item.Equal, r.Item.Duplicate)
				}
			}
			got++
		}); err != nil {
			t.Fatal(err)
		}
		for i, chunk := range [][]byte{input[:cut], nil, input[cut:]} {
			if n, err := session.Feed(chunk, i == 2); err != nil || n != len(chunk) {
				t.Fatal(cut, n, err)
			}
		}
		if got != len(want) || !session.Coverage().Done {
			t.Fatalf("cut %d delivered %d", cut, got)
		}
	}
}

func TestCookieRecordLayerOwnership(t *testing.T) {
	const positive = "  Hessian%201.0%20java.util.HashMap%20"
	const negative = "  Hessian%201.0%20java.util.HashTab%20"
	for index, tc := range []struct {
		src  string
		want decision.RecordVerdict
	}{
		{positive, decision.HessianContainer}, {negative, decision.NoRecord},
		{positive, decision.HessianContainer}, {negative, decision.NoRecord},
		{"red%00%2Bblue", decision.NoRecord}, {"hello+apple%2Bblue", decision.NoRecord},
	} {
		b := []byte(tc.src)
		// Each source owns the transport and lexical observations. The
		// last literal lookup borrows the first commit, including offsets.
		var cursors [2]ragel.LexicalCursor
		var layers [2]ragel.PercentProjection
		var words [2]ragel.LayerFacts
		var owner [2]*byte
		for pass, plan := range []*ragel.PercentPlan{containerPlan, formContainerPlan, containerPlan} {
			slot := pass % 2
			v := &layers[slot]
			if pass < 2 {
				buf := make([]byte, len(b))
				switch index {
				case 0, 1:
					r := cookieRecordText.StartPercent(nil, plan, buf, nil)
					if err := r.ObserveLexicon(recordWords, &cursors[slot]); err != nil {
						t.Fatal(err)
					}
					cut := bytes.IndexByte(b, '%') + 2
					r.Feed(b[:cut], false, nil)
					partial := r.Projection()
					if partial.CoversLexicon(recordWords, buf) {
						t.Fatal("published before field commit")
					}
					if status := r.Feed(b[cut:], true, nil); status != 0 {
						t.Fatalf("field %d status %v", index, status)
					}
					*v = r.Projection()
				case 2, 3:
					*v = plan.ProjectFieldLexical(buf, b, nil, recordWords, &cursors[slot])
				default:
					*v = plan.ProjectLexical(buf, b, nil, recordWords, &cursors[slot])
				}
			}
			text, _, ok, known := v.Read(plan)
			if !ok || !known || len(text) == 0 {
				t.Fatalf("missing spelling %d", index)
			}
			if pass < 2 {
				var storage [2 * recordWindow]byte
				layer, have := v.ProjectLayer(recordWords, text, recordSelection, storage[:])
				if !have {
					t.Fatalf("missing committed layer %d/%d", index, pass)
				}
				words[slot], owner[slot] = layer, &text[0]
			}
			layer := words[slot]
			out := projectRecord(layer.Lexical, layer.Start, layer.End-layer.Start, layer.Octets, int(layer.Layers))
			if out.verdict != tc.want || out.width != len(trimScalar(text)) {
				t.Fatalf("facts for %d/%d %+v", index, pass, out)
			}
			again, _, valid, committed := v.Read(plan)
			lex, start, end, have := v.Lexical(recordWords, again)
			if !valid || !committed || !have || &again[0] != owner[slot] || &text[0] != owner[slot] ||
				lex != layer.Lexical || start != layer.Start || end != layer.End {
				t.Fatal("recomputed owner")
			}
			for _, wrong := range [][]byte{text[1:], bytes.Clone(text)} {
				if _, _, _, have := v.Lexical(recordWords, wrong); have {
					t.Fatal("foreign layer")
				}
			}
			if pass != 0 && layers[1-slot].CoversLexicon(recordWords, text) {
				t.Fatal("borrowed the other transport's lexical facts")
			}
		}
	}
}
