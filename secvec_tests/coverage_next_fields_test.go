//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func nextPairWire(query bool, pairs string) string {
	if query {
		return "GET /cart?" + pairs + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
	}
	return post(formType, pairs)
}

// Compare the complete vectors only within a schema and the same context.
// Query and form have distinct context coordinates after the payload prefix.
func TestNextCoverageFieldVectors(t *testing.T) {
	var ws sv.FlowWorkspace
	for _, tc := range []struct{ name, initial, neighbor string }{
		{"identifier", "PaperCase", "paperCase"},
		{"underscore", "PaperCase", "Paper_Case"},
		{"accent", "caf\u00e9", "cafe\u0301"},
		{"unit", "12kg", "12KG"},
		{"combining", "茶2", "茶２"},
		{"emoji", "tea🍵", "tea🫖"},
		{"hyphen", "green-tea", "green_tea"},
		{"decimal", "012.5", "120.5"},
		{"bracket", "fee(item)", "fee_item_"},
		{"number", "0000", "ABCD"},
		{"group", "8-(3-2)", "(8-3)-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, query := range []bool{true, false, true} {
				loc, code := sv.LocBody, float32(.6)
				if query {
					loc, code = sv.LocQuery, .4
				}
				a, b := tc.initial, tc.neighbor
				for pass := 0; pass < 3; pass++ {
					pair := "a=" + a + "&b=" + b + "&a=" + a
					wire := nextPairWire(query, pair)
					got := coverageDissect(t, &ws, wire, "")
					fresh := coverageDissect(t, new(sv.FlowWorkspace), wire, "")
					direct := sv.EmbedHTTP2x([]byte(wire), nil, sv.FlowMeta{})
					if nextDifference(got.Flow[:], fresh.Flow[:]) >= 0 || nextDifference(got.Flow[:], direct[:]) >= 0 || len(got.Fields) != len(fresh.Fields) {
						t.Fatalf("context projection depends on previous input, query=%t pass=%d", query, pass)
					}
					n := 0
					want := [3]string{a, b, a}
					for i, f := range got.Fields {
						clean := fresh.Fields[i]
						if f.Location != clean.Location || f.Value != clean.Value || nextDifference(f.Field[:], clean.Field[:]) >= 0 || nextDifference(f.Slot[:], clean.Slot[:]) >= 0 {
							t.Fatalf("workspace changed a complete field or slot vector, query=%t pass=%d slot=%d", query, pass, i)
						}
						if f.Location != loc {
							continue
						}
						if n >= len(want) || f.Value != want[n] || f.Field[sv.Dim2xParamLocCode] != code || f.Field[sv.Dim2xHasHTTPCtx] != 1 {
							t.Fatalf("mixed field lost its own value, context or ordinal, query=%t pass=%d occurrence=%d", query, pass, n)
						}
						payload := sv.EmbedPayload2xString(want[n])
						if dim := nextDifference(f.Field[:sv.Dim2xHasHTTPCtx], payload[:sv.Dim2xHasHTTPCtx]); dim >= 0 {
							t.Errorf("field and standalone text differ before context at coordinate %d, query=%t pass=%d occurrence=%d", dim, query, pass, n)
						}
						checkExplanation(t, f.Field[:])
						n++
					}
					if n != 3 {
						t.Fatalf("query=%t pass=%d: retained %d of three values", query, pass, n)
					}
					a, b = b, a
				}
			}
		})
	}
}

// A long item can have a selected window in the standalone API. Preserve a
// separate observation for that policy, and test the byte coverage at the
// field boundary independently. Avoid assuming which window is selected.
func TestNextCoverageSegmentBoundary(t *testing.T) {
	var ws sv.FlowWorkspace
	for _, width := range []int{1025, 1536, 2047, 2048, 2049, 3072, 3073, 4096} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			text := strings.Repeat("a", width-1) + "Z"
			blob := []byte(text)
			standalone := sv.EmbedPayload2x(blob)
			// A diagnostic comparison to the actual trailing 129 bytes
			// distinguishes selecting an entire window from clipping just
			// the length and entropy coordinates. Never use it as an oracle.
			tail := sv.EmbedPayload2x(blob[len(blob)-129:])
			t.Logf("segment width=%d first-coordinate-vs-tail=%d", width, nextDifference(standalone[:], tail[:]))
			batched := sv.EmbedPayload2xBatch([][]byte{[]byte("27"), blob}, make([]sv.PVec2x, 2))
			if len(batched) != 2 || nextDifference(standalone[:], batched[1][:]) >= 0 {
				t.Errorf("batch and scalar selected different projections at width %d", width)
			}
			entropy, length := nextByteMetrics(text)
			raw := vecplan.Payload(blob).Raw
			if raw.Bytes != width || raw.Mask != coverageAlphabet(text) {
				t.Fatalf("payload grammar does not own all %d bytes", width)
			}
			for _, q := range []bool{true, false} {
				wire := nextPairWire(q, "note="+text)
				m := checkFrame(t, plans.Request(), wire)
				loc, role := sv.LocBody, plans.FormValue
				if q {
					loc, role = sv.LocQuery, plans.QueryValue
				}
				fields := m.only(role)
				if len(fields) != 1 || fields[0].Raw != raw || fields[0].RawEnd-fields[0].RawStart != width || m.stats.MatcherSteps != 4+width {
					t.Errorf("field scanner cut a scalar at width %d query=%t, members=%d steps=%d", width, q, len(fields), m.stats.MatcherSteps)
				}
				fd := coverageDissect(t, &ws, wire, "")
				found := 0
				for _, f := range fd.Fields {
					if f.Location != loc {
						continue
					}
					found++
					if len(f.Value) != width || f.Value != text {
						t.Fatalf("field truncated width %d to %d bytes", width, len(f.Value))
					}
					if math.Abs(float64(f.Field[sv.DimShannonEntropy])-entropy) > 1e-6 || math.Abs(float64(f.Field[sv.DimPayloadLenLog])-length) > 1e-6 {
						t.Errorf("field histogram is not full length at width %d query=%t, length=%g entropy=%g", width, q, f.Field[sv.DimPayloadLenLog], f.Field[sv.DimShannonEntropy])
					}
					if dim := nextDifference(f.Field[:sv.Dim2xHasHTTPCtx], standalone[:sv.Dim2xHasHTTPCtx]); dim >= 0 {
						t.Errorf("long scalar and public field differ at width=%d query=%t coordinate=%d", width, q, dim)
					}
					t.Logf("width=%d query=%t field-length=%g payload-length=%g", width, q, f.Field[sv.DimPayloadLenLog], standalone[sv.DimPayloadLenLog])
				}
				if found != 1 {
					t.Errorf("width=%d query=%t retained %d public fields", width, q, found)
				}
			}
		})
	}
}

// These are the complete one- and two-digit domains including leading
// zeroes. The spelling owns its length while a number event owns its value.
func TestNextCoverageShortDecimals(t *testing.T) {
	var cursor ragel.MachineCursor
	var ws sv.FlowWorkspace
	for digits := 1; digits <= 2; digits++ {
		limit := 10
		if digits == 2 {
			limit = 100
		}
		t.Run(strconv.Itoa(digits), func(t *testing.T) {
			for value := 0; value < limit; value++ {
				text := fmt.Sprintf("%0*d", digits, value)
				payload := sv.EmbedPayload2xString(text)
				if payload[sv.DimNumericPurity] != 1 {
					t.Fatalf("pure decimal lost numeric coordinate at width=%d value=%d", digits, value)
				}
				for _, query := range []bool{true, false} {
					loc, role := sv.LocBody, plans.FormValue
					if query {
						loc, role = sv.LocQuery, plans.QueryValue
					}
					wire := nextPairWire(query, "qty="+text+"&units=kg")
					m := frame(t, &cursor, plans.Request(), wire, 1+value%7)
					f := m.only(role)
					if len(f) != 2 || f[0].Raw.Bytes != digits || f[0].Derived.Expr.Numbers != 1 || f[1].Derived.Expr.Numbers != 0 {
						t.Fatalf("decimal run lost width or crossed units at %d/%d query=%t", digits, value, query)
					}
					hits := 0
					for _, e := range m.events {
						if e.Kind != ragel.GrammarNumber || e.Field != f[0].Ordinal {
							continue
						}
						hits++
						if e.Value != (ragel.Constant{Numerator: int64(value), Denominator: 1}) || e.RawStart != f[0].RawStart || e.RawEnd != f[0].RawEnd || e.Role != role {
							t.Fatalf("wrong decimal value or source at %d/%d query=%t", digits, value, query)
						}
					}
					if hits != 1 {
						t.Fatalf("decimal committed %d times at %d/%d query=%t", hits, digits, value, query)
					}
					got := coverageDissect(t, &ws, wire, "")
					seen := 0
					for _, f := range got.Fields {
						if f.Location != loc {
							continue
						}
						if seen == 0 && (f.Value != text || nextDifference(f.Field[:sv.Dim2xHasHTTPCtx], payload[:sv.Dim2xHasHTTPCtx]) >= 0) {
							t.Fatalf("decimal projection parity failed at %d/%d query=%t", digits, value, query)
						}
						if seen == 1 && (f.Value != "kg" || f.Field[sv.DimNumericPurity] == 1) {
							t.Fatalf("decimal evidence leaked into the units field at %d/%d query=%t", digits, value, query)
						}
						seen++
					}
					if seen != 2 {
						t.Fatalf("expected two fields, got %d", seen)
					}
				}
			}
		})
	}
}

// Both carriers see the same spelling as a key AND as a value in one
// request. Count shared bytes before each carrier's first transformation
// independently. No assumption is made about physical cache admission.
func TestNextCoveragePairedViews(t *testing.T) {
	for _, tc := range []struct {
		name, raw, query, form string
		joinQuery, joinForm    int
	}{
		{"plus", "2+5", "2+5", "2 5", 3, 1},
		{"operator", "2%2b5", "2+5", "2+5", 1, 1},
		{"space", "blue%20sky", "blue sky", "blue sky", 4, 4},
		{"mixed", "tea+cup%2Bpot", "tea+cup+pot", "tea cup+pot", 7, 3},
		{"accent", "caf%C3%A9", "café", "café", 3, 3},
		{"multibyte", "茶%20cup", "茶 cup", "茶 cup", 3, 3},
		{"literal", "茶🍵", "茶🍵", "茶🍵", 7, 7},
		{"two-delimiters", "pear%26tea%3D2", "pear&tea=2", "pear&tea=2", 4, 4},
		{"one-transform", "tea%2520cup", "tea%20cup", "tea%20cup", 3, 3},
		{"assignment", "cost%3D3%2B4", "cost=3+4", "cost=3+4", 4, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := tc.raw + "=" + tc.raw
			wire := strings.Replace(post(formType, pair), "/cart ", "/cart?"+pair+" ", 1)
			first, last := base+len("POST /cart?"), base+len(wire)-len(pair)
			m := checkFrame(t, plans.Request(), wire)
			all := m.only(plans.QueryName, plans.QueryValue, plans.FormName, plans.FormValue)
			if len(all) != 4 || m.status != 0 {
				t.Fatalf("one physical pair per carrier expected, fields=%d status=%d", len(all), m.status)
			}
			raw := vecplan.Payload([]byte(tc.raw)).Raw
			roles := [4]ragel.Role{plans.QueryName, plans.QueryValue, plans.FormName, plans.FormValue}
			for i, f := range all {
				decoded, view, off := tc.query, ragel.PercentView, first
				if i >= 2 {
					decoded, view, off = tc.form, ragel.FormView, last
				}
				if i%2 == 1 {
					off += len(tc.raw) + 1
				}
				v := f.Derived
				if f.Role != roles[i] || f.RawStart != off || f.RawEnd != off+len(tc.raw) || f.Raw != raw || v.View != view || v.Transform != 0 ||
					v.Bytes != len(decoded) || v.Mask != coverageAlphabet(decoded) {
					t.Errorf("paired spelling, field location or decoder changed in physical slot %d", i)
				}
				expected := vecplan.Payload([]byte(decoded)).Raw
				if v.Expr.Reductions != expected.Expr.Reductions || v.Expr.Assignments != expected.Expr.Assignments || v.Expr.Last != expected.Expr.Last ||
					v.Expr.Numbers != expected.Expr.Numbers || v.Words != expected.Words || v.Classes != expected.Classes {
					t.Errorf("semantic projection differs from the independently spelled value in slot %d", i)
				}
				if decoded == "2+5" || decoded == "cost=3+4" {
					if v.Expr.Last != (ragel.Constant{Numerator: 7, Denominator: 1}) {
						t.Errorf("literal operator did not retain its numeric meaning at %d", i)
					}
				} else if decoded == "2 5" && v.Expr.Reductions != 0 {
					t.Errorf("form space was promoted to an operator in slot %d", i)
				}
			}
			wantJoined := 2 * (tc.joinQuery + tc.joinForm)
			wantSteps := 4*len(tc.raw) + 2*(len(tc.query)+len(tc.form)) - wantJoined
			if m.stats.JoinedBytes != wantJoined || m.stats.MatcherSteps != wantSteps {
				t.Errorf("paired view work joined=%d/%d steps=%d/%d", m.stats.JoinedBytes, wantJoined, m.stats.MatcherSteps, wantSteps)
			}
		})
	}
}

// OWS here is text within the parameter. Its raw width is part of the
// field, while the arithmetic evidence owns only its two operands and op.
func TestNextCoveragePaddedAmount(t *testing.T) {
	const expr = "12.50*2"
	for _, length := range []int{1, 7, 8, 15, 16, 31, 32, 63, 64, 65, 80, 82, 83, 84, 85, 86, 95, 96, 97, 112, 120, 125, 126, 127, 128, 129} {
		t.Run(strconv.Itoa(length), func(t *testing.T) {
			literal := strings.Repeat(" ", length) + expr + " "
			plain := observe(t, vecplan.AnyText(), literal, ragel.TreeOutput, true)
			want := ragel.Constant{Numerator: 25, Denominator: 1}
			if plain.facts.Raw.Expr.Last != want || plain.facts.Raw.Expr.Numbers != 2 || plain.facts.Raw.Expr.Reductions != 1 {
				t.Errorf("padding changed the scalar amount at width %d", length)
			}
			for _, q := range []bool{true, false} {
				space, role, view := "+", plans.FormValue, ragel.FormView
				if q {
					space, role, view = "%20", plans.QueryValue, ragel.PercentView
				}
				pad := strings.Repeat(space, length)
				wire := nextPairWire(q, "cost="+pad+expr+space+"&unit=kg")
				start := base + strings.Index(wire, expr)
				m := checkFrame(t, plans.Request(), wire)
				fields := m.only(role)
				if len(fields) != 2 || fields[0].RawStart != start-len(pad) || fields[0].RawEnd != start+len(expr)+len(space) ||
					fields[0].Derived.Bytes != len(literal) || fields[0].Derived.Expr.Last != want || fields[1].Derived.Expr.Numbers != 0 {
					t.Errorf("padding shifted the field or its unit, length=%d query=%t", length, q)
					continue
				}
				hits := 0
				for _, e := range m.events {
					if e.Field != fields[0].Ordinal || e.Kind != ragel.GrammarArithmetic || e.View != view && e.Also != view {
						continue
					}
					hits++
					if e.Op != ragel.Times || e.Start != length || e.End != length+len(expr) || e.RawStart != start || e.RawEnd != start+len(expr) ||
						e.Operator.RawStart != start+5 || e.Operator.RawEnd != start+6 || e.Value != want {
						t.Errorf("padding entered the arithmetic witness at length=%d query=%t", length, q)
					}
				}
				if hits != 1 {
					t.Errorf("padded amount count=%d length=%d query=%t events=%d dropped=%d status=%d field=%d view=%d expr=%d", hits, length, q, m.stats.Events, m.stats.Dropped, m.status, fields[0].Status, fields[0].Derived.Status, fields[0].Derived.Expr.Status)
				}
			}
		})
	}
}

// Same byte counts, same literal numbers, different grouping and result.
// A histogram-only or stale projection cannot satisfy both controls.
func TestNextCoverageGroupedReadout(t *testing.T) {
	const low = "(8-3)-(2)"
	const high = "8-((3-2))"
	a, b := nextByteMetrics(low)
	c, d := nextByteMetrics(high)
	if a != c || b != d {
		t.Fatal("the grouping controls must have identical byte metrics")
	}
	var ws sv.FlowWorkspace
	for _, tc := range []struct {
		label, raw string
		depth      int
		nesting    float32
		value      int64
	}{
		{"shallow", low, 1, .14, 3},
		{"deep", high, 2, .28, 7},
		{"after-deep", low, 1, .14, 3},
	} {
		t.Run(tc.label, func(t *testing.T) {
			o := observe(t, vecplan.AnyText(), tc.raw, ragel.TreeOutput, true)
			if o.stats.MaxDepth != tc.depth || o.facts.Raw.Expr.Last != (ragel.Constant{Numerator: tc.value, Denominator: 1}) || o.facts.Raw.Surface.Imbalance != 0 {
				t.Errorf("grouped expression lost order or depth: depth=%d value=%v", o.stats.MaxDepth, o.facts.Raw.Expr.Last)
			}
			// Count intervals in the actual materialized tree independently
			// of the cursor's depth metric. Siblings cannot increase depth.
			groups, deepest := 0, 0
			for _, e := range o.events {
				if e.Kind != ragel.GrammarGrouped {
					continue
				}
				groups++
				level := 1
				for _, parent := range o.events {
					if parent.Kind == ragel.GrammarGrouped && parent.Start < e.Start && parent.End > e.End {
						level++
					}
				}
				deepest = max(deepest, level)
			}
			if groups != 2 || deepest != tc.depth {
				t.Errorf("grouped AST has %d nodes and depth %d, want two nodes and depth %d", groups, deepest, tc.depth)
			}
			t.Logf("grouped readout tree-depth=%d max-depth=%d islands=%d", deepest, o.stats.MaxDepth, o.stats.IslandStarts)
			wide := sv.EmbedPayload4x([]byte(tc.raw))
			if wide[sv.DimBracketNesting] != tc.nesting || math.Abs(float64(wide[sv.DimShannonEntropy])-a) > 1e-6 {
				t.Errorf("grouping did not reach the structural coordinate: depth=%d score=%g", tc.depth, wide[sv.DimBracketNesting])
			}
			vectors := [][]float32{wide[:]}
			for _, q := range []bool{true, false} {
				loc := sv.LocBody
				if q {
					loc = sv.LocQuery
				}
				got := coverageDissect(t, &ws, nextPairWire(q, "qty="+tc.raw), "")
				n := 0
				for _, slot := range got.Fields {
					if slot.Location != loc {
						continue
					}
					n++
					if slot.Value != tc.raw || slot.Slot[sv.DimBracketNesting] != tc.nesting ||
						nextDifference(slot.Field[:sv.Dim2xHasHTTPCtx], wide[:sv.Dim2xHasHTTPCtx]) >= 0 {
						t.Errorf("carrier lost the grouped projection, query=%t", q)
					}
					vectors = append(vectors, slot.Field[:])
				}
				if n != 1 {
					t.Fatalf("grouped term projected %d times, query=%t", n, q)
				}
			}
			for i, v := range vectors {
				count := 0
				for _, f := range sv.ExplainSlice(v, 0) {
					if f.Index != sv.DimBracketNesting {
						continue
					}
					count++
					if f.Name != sv.AllDimSpecs()[sv.DimBracketNesting].Name || f.Value != tc.nesting {
						t.Errorf("nesting explanation disagrees with the parse at index %d", i)
					}
				}
				if count != 1 {
					t.Errorf("expected one nesting explanation, index=%d count=%d", i, count)
				}
			}
		})
	}
}

// A local scalar assignment is a text fact, not an evaluation environment
// shared by adjacent fields. Put the same name in both roles and carriers.
func TestNextCoverageAssignmentIsolation(t *testing.T) {
	const pairs = "cost%3D7=cost*2&cost%3D3=cost*2&cost=cost%3D2*3&cost=cost*2"
	wire := strings.Replace(post(formType, pairs), "/cart ", "/cart?"+pairs+" ", 1)
	m := checkFrame(t, plans.Request(), wire)
	for _, roles := range [][2]ragel.Role{{plans.QueryName, plans.QueryValue}, {plans.FormName, plans.FormValue}} {
		fields := m.only(roles[0], roles[1])
		if len(fields) != 8 || m.status != 0 {
			t.Fatalf("wrong scalar field count=%d status=%d", len(fields), m.status)
		}
		for i, f := range fields {
			x := f.Derived.Expr
			if f.Role != roles[i%2] || x.True+x.False+x.Unknown != 0 {
				t.Errorf("assignment traded roles with a comparison at %d", i)
			}
			switch i {
			case 0, 2, 5:
				want := map[int]int64{0: 7, 2: 3, 5: 6}[i]
				if x.Assignments != 1 || x.Last != (ragel.Constant{Numerator: want, Denominator: 1}) {
					t.Errorf("assignment in slot %d lost its own right-hand scalar: value=%v assignments=%d", i, x.Last, x.Assignments)
				}
			case 1, 3, 7:
				if x.Assignments != 0 || x.Reductions != 1 || x.Last.Known() || x.Numbers != 1 {
					t.Errorf("an earlier field bound the free identifier in slot %d", i)
				}
			default:
				if x.Assignments != 0 || x.Reductions != 0 || x.Numbers != 0 {
					t.Errorf("bare key inherited an earlier expression at %d", i)
				}
			}
		}
	}
}

func TestNextCoverageQuotedTransport(t *testing.T) {
	const raw = "%2212*3%22"
	const pairs = "note=" + raw + "&note=12*3&note=" + raw
	for _, q := range []bool{true, false} {
		wire := nextPairWire(q, pairs)
		m := checkFrame(t, plans.Request(), wire)
		role, view := plans.FormValue, ragel.FormView
		if q {
			role, view = plans.QueryValue, ragel.PercentView
		}
		values := m.only(role)
		if len(values) != 3 || m.status != 0 {
			t.Fatalf("quoted sibling count=%d status=%d", len(values), m.status)
		}
		for i, f := range values {
			x := f.Derived.Expr
			quoted, arithmetic := 0, 0
			for _, e := range m.events {
				if e.Field != f.Ordinal || e.View != view && e.Also != view {
					continue
				}
				switch e.Kind {
				case ragel.GrammarQuoted:
					quoted++
					if e.Start != 0 || e.End != 6 || e.RawStart != f.RawStart || e.RawEnd != f.RawEnd || e.RawEnd-e.RawStart != len(raw) {
						t.Errorf("escaped quotation in %d borrowed a sibling span, query=%t", i, q)
					}
				case ragel.GrammarArithmetic:
					arithmetic++
					if e.RawStart != f.RawStart || e.RawEnd != f.RawEnd || e.Value != (ragel.Constant{Numerator: 36, Denominator: 1}) {
						t.Errorf("arithmetic detached from unquoted sibling at %d", i)
					}
				}
			}
			if i == 1 {
				if quoted != 0 || arithmetic != 1 || x.Reductions != 1 || x.Last != (ragel.Constant{Numerator: 36, Denominator: 1}) {
					t.Errorf("surrounding quotes muted the unquoted arithmetic, query=%t", q)
				}
			} else if quoted != 1 || arithmetic != 0 || x.Reductions != 0 {
				t.Errorf("quoted bytes donated arithmetic at %d query=%t", i, q)
			}
		}
	}
}
