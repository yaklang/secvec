package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestComposeFramedAndDirect(t *testing.T) {
	const offset = 150
	const key = "tally(unit)"
	for _, tc := range []struct {
		name, value, decoded string
		view                 ragel.GrammarView
		layers               int
	}{
		{"query-percent", "lime%20pie", "lime pie", ragel.PercentView, 1},
		{"form-percent", "lime%20pie", "lime pie", ragel.FormView, 1},
		{"form-plus", "lime+pie", "lime pie", ragel.FormView, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compile, roles := ragel.CompileQueryPlan, plans.Query()
			if tc.view == ragel.FormView {
				compile, roles = ragel.CompileFormPlan, plans.FormData()
			}
			plan, err := compile(ragel.FormSpec{})
			if err != nil {
				t.Fatal(err)
			}
			b := []byte(key + "=" + tc.value)
			cur := plan.Read(b)
			var workspace ragel.FormProjection
			if err := cur.Project(roles, offset, &workspace, nil); err != nil {
				t.Fatal(err)
			}
			var pair ragel.FormPair
			if !cur.Next(&pair, nil) {
				t.Fatal("missing pair")
			}
			k, v := workspace.Fields()
			fields := [2]ragel.FieldFacts{*k, *v}
			clear(b)

			var s ragel.GrammarStream
			var dst projector.Field
			for i, tcField := range []struct {
				text, selected string
				role           ragel.Role
				start, layers  int
			}{
				{key, key, roles.Key, offset, 0},
				{tc.value, tc.decoded, roles.Value, offset + len(key) + 1, tc.layers},
			} {
				s.Reset(vecplan.View(tc.view), nil)
				direct := partition(t, &s, tcField.role, tcField.start, tcField.text, 71)
				end := tcField.start + len(tcField.text)
				plain := vecplan.Payload([]byte(tcField.text))
				if _, ok := projector.Project(plain, tc.view); ok {
					t.Fatal("standalone spelling inherited a protocol decoder")
				}
				p := project(t, plain, ragel.RawView, 1, 0, len(tcField.text))
				for _, view := range []ragel.GrammarView{tc.view, ragel.RawView} {
					got := project(t, fields[i], view, tcField.role, tcField.start, end)
					want := project(t, direct, view, tcField.role, tcField.start, end)
					equalProjection(t, &got, &want)
					if view == ragel.RawView {
						sameCoordinates(t, len(tcField.text), &got, &p)
					} else {
						wantDim(t, &got, entropy, spellingEntropy(tcField.selected))
						wantDim(t, &got, lengthLog, math.Log1p(float64(len(tcField.selected)))/math.Log(4097))
					}
				}
				var ref projector.Field
				if !projector.Compose(&direct, &ref) || !projector.Compose(&fields[i], &dst) || dst != ref ||
					dst.Start != tcField.start || dst.End != end || dst.Layers != tcField.layers {
					t.Errorf("composition differs for role %d span [%d,%d), layers=%d", tcField.role, tcField.start, end, dst.Layers)
				}
			}
		})
	}
}

func TestComposeIncompleteDecodedSpelling(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		limit      int
		status     ragel.GrammarStatus
	}{
		{"cut-at-fork", "lime%20pie", 4, ragel.Overflow | ragel.Truncated},
		{"cut-after-fork", "lime%20pie", 5, ragel.Overflow | ragel.Truncated},
		{"unfinished", "lime%2", 0, ragel.Invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := vecplan.Compile(ragel.GrammarLimits{DerivedBytes: tc.limit})
			if err != nil {
				t.Fatal(err)
			}
			plan, err := base.WithView(ragel.PercentView)
			if err != nil {
				t.Fatal(err)
			}
			var s ragel.GrammarStream
			s.Reset(plan, nil)
			f := partition(t, &s, 21, 53, tc.text, 0)
			if f.Derived.Transform&tc.status != tc.status {
				t.Fatalf("wanted decoder status %v, got %v", tc.status, f.Derived.Transform)
			}
			seed := vecplan.Payload([]byte("1122"))
			p := project(t, seed, ragel.RawView, 1, 0, 4)
			var c projector.Field
			if !projector.Compose(&seed, &c) {
				t.Fatal("missing initial field")
			}
			buf := newTransferBuffer()
			transferChecked(t, &p, &buf, 256, true)
			reuseProjection(t, &p, f, ragel.PercentView, false)
			transferChecked(t, &p, &buf, 256, false)
			raw := project(t, f, ragel.RawView, 21, 53, 53+len(tc.text))
			wantDim(t, &raw, entropy, spellingEntropy(tc.text))
			if ok := projector.Compose(&f, &c); ok {
				// A complete raw spelling can stand on its own, never a
				// decoded prefix or a prefix borrowed from the previous field.
				if !raw.Complete() || c.Layers != 0 || c.Start != 53 || c.End != 53+len(tc.text) {
					t.Errorf("unusable decoded view composed as a complete field: raw complete=%t layers=%d span=[%d,%d)", raw.Complete(), c.Layers, c.Start, c.End)
				}
			} else if c != (projector.Field{}) {
				t.Error("failed Compose kept a previously committed field")
			}
			reuseProjection(t, &p, f, ragel.RawView, true)
			equalProjection(t, &p, &raw)
		})
	}
}

func TestComposeDecoderSwitchWithIdenticalSource(t *testing.T) {
	// Role, offset and bytes are deliberately identical. Only the plan
	// selects a decoder. A previous decoded result must not survive a switch.
	for _, tc := range []struct {
		text   string
		view   ragel.GrammarView
		layers int
	}{
		{"lime%20pie", ragel.PercentView, 1},
		{"lime+pie", ragel.FormView, 0},
	} {
		t.Run(tc.text, func(t *testing.T) {
			wire := []byte(tc.text)
			plain := vecplan.Payload(wire)
			var s ragel.GrammarStream
			s.Reset(vecplan.View(tc.view), nil)
			declared := partition(t, &s, 1, 0, tc.text, 97)
			clear(wire)
			raw := project(t, plain, ragel.RawView, 1, 0, len(tc.text))
			selected := project(t, declared, tc.view, 1, 0, len(tc.text))
			wantDim(t, &raw, symbolDensity, 1.0/float64(len(tc.text)))
			wantDim(t, &selected, symbolDensity, 0)
			var unbound, bound projector.Field
			unboundOK := projector.Compose(&plain, &unbound)
			if unboundOK && unbound.Layers != 0 || !unboundOK && unbound != (projector.Field{}) {
				t.Fatal("undeclared decoder produced encoding layers or a stale field")
			}
			if !projector.Compose(&declared, &bound) || bound.Layers != tc.layers {
				t.Fatal("explicit composition lost the selected spelling")
			}

			var p projector.Projection
			var dst projector.Field
			buf := newTransferBuffer()
			for _, decoded := range []bool{true, false, true, false} {
				f, want, ok := &plain, unbound, unboundOK
				if decoded {
					f, want, ok = &declared, bound, true
				}
				reuseProjection(t, &p, *f, tc.view, decoded)
				if decoded {
					equalProjection(t, &p, &selected)
				}
				transferChecked(t, &p, &buf, 128, decoded && selected.Complete())
				if success := projector.Compose(f, &dst); success != ok || dst != want {
					t.Fatalf("composition retained state from another plan, decoder enabled=%t", decoded)
				}
				reuseProjection(t, &p, *f, ragel.RawView, true)
				equalProjection(t, &p, &raw)
			}
		})
	}
}
