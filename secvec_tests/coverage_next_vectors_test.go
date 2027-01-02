//go:build minirehs_regions

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Each comparison has a single schema. Include the full field, parameter
// slot and HTTP result in the cross-build digest, not just the shared
// coordinates. Publish no input data or vector contents.
func TestNextCoverageWholeNumericVectors(t *testing.T) {
	h := sha256.New()
	vectors := 0
	add := func(values []float32) {
		t.Helper()
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], uint32(len(values)))
		h.Write(buf[:])
		for j, x := range values {
			if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
				t.Fatalf("nonfinite numeric readout at vector %d dimension %d", vectors, j)
			}
			binary.LittleEndian.PutUint32(buf[:], math.Float32bits(x))
			h.Write(buf[:])
		}
		vectors++
	}
	var ws sv.FlowWorkspace
	for _, tc := range []struct {
		label, text            string
		numerator, denominator int64
		nesting                float32
	}{
		{"left", "8-3-2", 3, 1, 0},
		{"left-group", "(8-3)-2", 3, 1, .14},
		{"right-group", "8-(3-2)", 7, 1, .14},
		{"fraction", "3/4", 3, 4, 0},
		{"divide-by-zero", "3/(4-4)", 0, 0, .14},
		{"decimal", "(0.5*8)/5", 4, 5, .14},
		{"scientific", "5e-1*8/5", 4, 5, 0},
		{"return-to-first", "8-3-2", 3, 1, 0},
	} {
		t.Run(tc.label, func(t *testing.T) {
			pair := tc.text + "=" + tc.text
			wire := strings.Replace(post(formType, pair), "/cart ", "/cart?"+pair+" ", 1)
			m := checkFrame(t, plans.Request(), wire)
			fields := m.only(plans.QueryName, plans.QueryValue, plans.FormName, plans.FormValue)
			if len(fields) != 4 || m.status != 0 {
				t.Fatalf("expression fields=%d status=%d", len(fields), m.status)
			}
			for i, f := range fields {
				x := f.Derived.Expr
				if x.Last.Numerator != tc.numerator || x.Last.Denominator != tc.denominator || x.Last.Known() != (tc.denominator != 0) || x.Assignments != 0 || x.Reductions == 0 {
					t.Errorf("raw key or value has wrong constant in slot %d: %+v", i, x.Last)
				}
			}
			text := []byte(tc.text)
			p := sv.EmbedPayload(text)
			q := sv.EmbedPayload2x(text)
			r := sv.EmbedPayload4x(text)
			if nextDifference(p[:], r[:len(p)]) >= 0 || nextDifference(q[:], r[:len(q)]) >= 0 || r[sv.DimBracketNesting] != tc.nesting {
				t.Error("numeric syntax changed nested payload readouts")
			}
			add(p[:])
			add(q[:])
			add(r[:])
			fresh := coverageDissect(t, new(sv.FlowWorkspace), wire, "")
			reused := coverageDissect(t, &ws, wire, "")
			direct := sv.EmbedHTTP2x([]byte(wire), nil, sv.FlowMeta{})
			if nextDifference(reused.Flow[:], direct[:]) >= 0 || nextDifference(reused.Flow[:], fresh.Flow[:]) >= 0 || len(fresh.Fields) != len(reused.Fields) {
				t.Fatal("whole numeric request differs after dissection or workspace reuse")
			}
			add(reused.Flow[:])
			places := map[sv.ParamLocation]float32{sv.LocQuery: .4, sv.LocBody: .6}
			for i, got := range reused.Fields {
				code, ok := places[got.Location]
				if !ok {
					if got.Location == sv.LocBody || got.Location == sv.LocQuery {
						t.Fatalf("duplicate numeric field at %d", i)
					}
					continue
				}
				want := fresh.Fields[i]
				if got.Location != want.Location || got.Value != tc.text || want.Value != tc.text ||
					nextDifference(got.Field[:], want.Field[:]) >= 0 || nextDifference(got.Slot[:], want.Slot[:]) >= 0 {
					t.Errorf("numeric field or complete parameter slot changed at %d", i)
				}
				if got.Field[sv.Dim2xParamLocCode] != code || got.Field[sv.Dim2xHasHTTPCtx] != 1 ||
					nextDifference(got.Field[:sv.Dim2xHasHTTPCtx], q[:sv.Dim2xHasHTTPCtx]) >= 0 {
					dim := nextDifference(got.Field[:sv.Dim2xHasHTTPCtx], q[:sv.Dim2xHasHTTPCtx])
					var detail string
					if dim >= 0 {
						detail = sv.AllDimSpecs()[dim].Name
						t.Logf("first numeric deviation d%d %s field=%g standalone=%g", dim, detail, got.Field[dim], q[dim])
					}
					t.Errorf("numeric slot %d lost payload coordinates or field context: dim=%d loc=%g/%g context=%g", i, dim, got.Field[sv.Dim2xParamLocCode], code, got.Field[sv.Dim2xHasHTTPCtx])
				}
				add(got.Field[:])
				add(got.Slot[:])
				delete(places, got.Location)
			}
			if len(places) != 0 {
				t.Fatalf("omitted %d numeric carriers", len(places))
			}
		})
	}
	if vectors != 64 {
		t.Errorf("collected %d of 64 expected numeric vectors", vectors)
	}
	t.Logf("workset digest vectors=%d float32-le SHA256=%x", vectors, h.Sum(nil))
}

// Keep the value fixed and change only the key. Profile all three
// candidate spans independently: the key, the value, and the pair. The
// latter two controls diagnose ownership, never replace the value oracle.
func TestNextCoverageNumericKeyIsolation(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{"letters", "qty", "3/4"},
		{"digits", "123", "3/4"},
		{"hyphen", "5-6", "3/4"},
		{"punctuation", "q.r", "3/4"},
		{"same-fraction", "3/4", "3/4"},
		{"other-fraction", "5/6", "3/4"},
		{"letters-slash", "a/b", "3/4"},
		{"function", "f(x)", "3/4"},
		{"group", "(5-6)", "3/4"},
		{"fraction-name-plain-value", "3/4", "mint"},
		{"group-name-plain-value", "(5-6)", "mint"},
		{"plain-name-group-value", "qty", "(5-6)"},
		{"simple-number", "qty", "24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := tc.key + "=" + tc.value
			plain := sv.EmbedPayload2xString(tc.value)
			whole := sv.EmbedPayload2xString(pair)
			key := sv.EmbedPayload2xString(tc.key)
			var ws sv.FlowWorkspace
			for _, q := range []bool{true, false} {
				kr, vr, loc := plans.FormName, plans.FormValue, sv.LocBody
				if q {
					kr, vr, loc = plans.QueryName, plans.QueryValue, sv.LocQuery
				}
				wire := nextPairWire(q, pair)
				msg := checkFrame(t, plans.Request(), wire)
				fields := msg.only(kr, vr)
				if len(fields) != 2 || fields[0].Role != kr || fields[1].Role != vr || fields[0].RawEnd+1 != fields[1].RawStart ||
					fields[0].Raw.Bytes != len(tc.key) || fields[1].Raw.Bytes != len(tc.value) {
					t.Fatalf("nonlocal key/value grammar boundary, query=%t", q)
				}
				out := coverageDissect(t, &ws, wire, "")
				n := 0
				for _, f := range out.Fields {
					if f.Location != loc {
						continue
					}
					n++
					if f.Value != tc.value {
						t.Fatal("public field replaced its value with another spelling")
					}
					const end = sv.Dim2xHasHTTPCtx
					field := f.Field[:end]
					valDiff := nextDifference(field, plain[:end])
					pairDiff := nextDifference(field, whole[:end])
					keyDiff := nextDifference(field, key[:end])
					t.Logf("projection span query=%t first-diff value=%d pair=%d key=%d length=%g/%g/%g", q, valDiff, pairDiff, keyDiff, f.Field[sv.DimPayloadLenLog], plain[sv.DimPayloadLenLog], whole[sv.DimPayloadLenLog])
					if valDiff >= 0 {
						t.Errorf("changing the key altered value projection at d%d query=%t, complete pair match=%t", valDiff, q, pairDiff < 0)
					}
				}
				if n != 1 {
					t.Errorf("expected one public value, got %d", n)
				}
			}
		})
	}
}

// Independent of the structured pair's own projection policy, a reused
// value lane must not lend its neighbor a different key's features.
func TestNextCoveragePairFence(t *testing.T) {
	var ws sv.FlowWorkspace
	for _, q := range []bool{true, false} {
		loc := sv.LocBody
		if q {
			loc = sv.LocQuery
		}
		for _, value := range []string{"mint", "3/4", "8-3-2"} {
			text := sv.EmbedPayload2xString(value)
			for _, structured := range []string{"f(x)", "a/b", "(5-6)"} {
				one := nextPairWire(q, structured+"="+value)
				isolated := coverageDissect(t, new(sv.FlowWorkspace), one, "")
				var single sv.PVec2x
				count := 0
				for _, p := range isolated.Fields {
					if p.Location == loc {
						single = p.Field
						count++
					}
				}
				if count != 1 {
					t.Fatalf("single structured parameter count=%d", count)
				}
				for _, special := range []int{0, 7, 8, 16, 1} {
					parts := make([]string, 17)
					for i := range parts {
						parts[i] = "qty=" + value
					}
					parts[special] = structured + "=" + value
					wire := nextPairWire(q, strings.Join(parts, "&"))
					fields := coverageDissect(t, &ws, wire, "")
					n := 0
					for _, f := range fields.Fields {
						if f.Location != loc {
							continue
						}
						if f.Value != value {
							t.Fatal("a different spelling entered the repeated value lane")
						}
						expected := text
						if n == special {
							expected = single
						}
						if j := nextDifference(f.Field[:sv.Dim2xHasHTTPCtx], expected[:sv.Dim2xHasHTTPCtx]); j >= 0 {
							t.Fatalf("key-sensitive projection crossed occurrences, query=%t special=%d slot=%d dimension=%d", q, special, n, j)
						}
						n++
					}
					if n != len(parts) {
						t.Fatalf("paired controls retained %d of %d fields", n, len(parts))
					}
				}
			}
		}
	}
}
