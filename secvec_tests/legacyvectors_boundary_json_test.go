//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Component roles are local to the standalone JSON plan. A Body field on
// the enclosing HTTP cursor does not stand in for a JSON child.
const (
	keyRole ragel.Role = 41 + iota
	stringRole
	scalarRole
	fragmentRole
)

type member struct {
	event ragel.JSONEvent
	facts ragel.FieldFacts
}

func jsonMembers(t *testing.T, p *ragel.JSONContainerPlan, body string, base int, broken bool) []member {
	t.Helper()
	var r ragel.JSONContainerReader
	var stream ragel.GrammarStream
	var first []member
	for _, width := range []int{len(body), 1} {
		if err := r.ResetFields(p, base, &stream, nil); err != nil {
			t.Fatal(err)
		}
		var got []member
		b := []byte(body)
		for pos, steps := 0, 0; ; steps++ {
			end := min(pos+width, len(b))
			var e ragel.JSONEvent
			n, ok, err := r.Next(b[pos:end], end == len(b), &e)
			if err != nil || n < 0 || n > end-pos || steps > 3*len(b)+3 {
				t.Fatalf("JSON progress %d at %d: %v", n, pos, err)
			}
			clear(b[pos : pos+n])
			pos += n
			if !ok {
				if pos != end {
					t.Fatal("JSON left an unconsumed suffix")
				}
				if pos == len(b) {
					break
				}
				continue
			}
			switch e.Kind {
			case ragel.JSONStringValue, ragel.JSONScalarValue, ragel.JSONFragment:
				got = append(got, member{e, r.Field()})
			}
		}
		s := r.Summary()
		if s.RawBytes != len(body) || s.Broken != broken || s.Complete == broken || (s.Status&ragel.Invalid != 0) != broken || s.Status&(ragel.Pending|ragel.Partial) != 0 {
			t.Fatalf("JSON width=%d complete=%t broken=%t status=%v", s.RawBytes, s.Complete, s.Broken, s.Status)
		}
		if width == 1 {
			if !reflect.DeepEqual(got, first) {
				t.Fatal("JSON child identity or spelling changed at byte cuts")
			}
		} else {
			first = got
		}
	}
	return first
}

func TestBoundaryJSON(t *testing.T) {
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
		Paths: true, CheckDelimiters: true,
		Components: &ragel.JSONComponents{Plan: vecplan.View(ragel.JSONView), Key: keyRole, String: stringRole, Scalar: scalarRole, Fragment: fragmentRole},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A neighboring valid string differs only by the two closing tokens.
	// The bytes of the value and their half-open envelope do not change.
	t.Run("closed_string", func(t *testing.T) {
		tc := oldFlow(t, "broken_json")
		body := tc.req[48:] + "\"}"
		ms := jsonMembers(t, p, body, messageBase+48, false)
		pos := origins[tc.name][0]
		if len(ms) != 1 || ms[0].event.Kind != ragel.JSONStringValue {
			t.Fatal("closed value was not committed as a string")
		}
		f := &ms[0].facts
		if f.Role != stringRole || f.Status != 0 || f.RawStart != messageBase+pos.start || f.RawEnd != messageBase+pos.end {
			t.Fatalf("closed string [%d,%d) status=%v", f.RawStart, f.RawEnd, f.Status)
		}
		checkRawSlot(t, tc, 0, f)
		want := tc.fields[0]
		d := projectionOf(t, f, ragel.JSONView, want.value)
		checkStage(t, d, len(want.value), want.slot, remainingRaw[slotRef{tc.name, 0}])
	})
	for _, row := range []struct {
		flow        string
		start, slot int
		broken      bool
	}{
		{"mixed", 106, 2, false}, {"siblings", 48, 0, false}, {"rpc", 53, 0, false},
		{"article", 84, 1, false}, {"broken_json", 48, 0, true}, {"mislabeled", 65, 0, false},
	} {
		t.Run(row.flow, func(t *testing.T) {
			tc := oldFlow(t, row.flow)
			body := tc.req[row.start:]
			m, base := framedChild(t, tc, row.start, row.broken)
			if tc.name == "mislabeled" {
				// Declared form syntax must not silently classify an embedded JSON member
				// as a form value. Independently check the supplied JSON entity below.
				if m.flags&plans.Form == 0 || m.flags&plans.JSON != 0 {
					t.Error("lost declared form role")
				}
				f := m.at(t, plans.FormName, base+row.start, base+len(tc.req))
				projectionOf(t, f, ragel.RawView, body)
			} else {
				if m.flags&plans.JSON == 0 || m.flags&plans.Form != 0 {
					t.Error("lost declared JSON role")
				}
				f := m.at(t, plans.Body, base+row.start, base+len(tc.req))
				projectionOf(t, f, ragel.RawView, body)
			}

			// Separate component input, with the original message's absolute base.
			// No value bytes are taken from the parent callback for a second scan.
			members := jsonMembers(t, p, body, messageBase+row.start, row.broken)
			if len(members) != len(tc.fields)-row.slot {
				t.Fatalf("JSON children %d, want %d", len(members), len(tc.fields)-row.slot)
			}
			occurrences := map[string]int{}
			for i, item := range members {
				j := row.slot + i
				want := tc.fields[j]
				src := origins[tc.name][j]
				e, f := item.event, &item.facts
				left, right := e.Name.Start-messageBase, e.Name.End-messageBase
				if left < row.start || right < left || right > src.start || tc.req[left:right] != want.name || occurrences[want.name] != src.occurrence {
					t.Fatalf("slot %d lost key or occurrence at [%d,%d)", j, left, right)
				}
				occurrences[want.name]++
				inArray := row.flow == "siblings" && j < 3 || row.flow == "rpc" && j == 2
				if e.Array != inArray || (e.Member == (ragel.JSONSpan{})) != inArray {
					t.Fatalf("slot %d array/direct member identity changed", j)
				}
				if f.RawStart != messageBase+src.start || f.RawEnd != messageBase+src.end || f.Raw.Bytes != len(want.value) || tc.req[src.start:src.end] != want.value {
					t.Fatalf("slot %d source [%d,%d), want [%d,%d)", j, f.RawStart-messageBase, f.RawEnd-messageBase, src.start, src.end)
				}
				if row.broken {
					if !src.broken || f.Status&ragel.Invalid == 0 {
						t.Errorf("truncated string appeared complete, field status=%d", f.Status)
					}
					if projection, ok := projector.Project(*f, ragel.JSONView); ok && projection.Complete() {
						t.Error("incomplete JSON child offered a complete decoded vector")
					}
					continue
				}
				quote := tc.req[src.start-1] == '"'
				if quote && (f.Role != stringRole || e.Kind != ragel.JSONStringValue) || !quote && (f.Role != scalarRole || e.Kind != ragel.JSONScalarValue) {
					t.Fatalf("slot %d role=%d kind=%v", j, f.Role, e.Kind)
				}
				checkRawSlot(t, tc, j, f)
				if quote {
					text, anchor := want.value, want.slot
					patch := remainingRaw[slotRef{tc.name, j}]
					if tc.name == "mixed" {
						// Stored JSON escape and the percent-encoded query share a decoded
						// spelling. The wire envelope must still refer to the JSON field.
						text = "color blue+green"
						query := spellings[slotRef{"mixed", 0}]
						anchor, patch = query.derived, query.decoded
					}
					got := projectionOf(t, f, ragel.JSONView, text)
					checkStage(t, got, len(text), anchor, patch)
				}
			}
		})
	}
}
