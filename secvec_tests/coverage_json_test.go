//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestCoverageJSONEscapedSpans(t *testing.T) {
	// A number in a string takes four different wire widths. Its number
	// event must refer to the original digits or escapes of this occurrence.
	const one = "12"
	for _, spelling := range []string{one, "1\\u0032", "\\u00312", "\\u0031\\u0032"} {
		t.Run(spelling, func(t *testing.T) {
			const left = "{\"before\":\"12\",\"cost\":\""
			wire := left + spelling + "\",\"after\":\"12\"}"
			p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
				Paths: true, Components: &ragel.JSONComponents{Plan: vecplan.View(ragel.JSONView), Key: jsonKey, String: jsonString},
			})
			if err != nil {
				t.Fatal(err)
			}
			result := readJSON(t, p, wire, len(left))
			if len(result.fields) != 6 {
				t.Fatalf("wrong member count %d", len(result.fields))
			}
			for i := 1; i <= 5; i += 2 {
				f := result.fields[i]
				if f.Derived.View != ragel.JSONView || f.Derived.Mask != coverageAlphabet(one) || f.Derived.Bytes != 2 || f.Derived.Transform != 0 {
					t.Errorf("decoded member %d has %d bytes; need two with the declared alphabet", i, f.Derived.Bytes)
				}
			}
			start := base + len(left)
			end := start + len(spelling)
			if f := result.fields[3]; f.RawStart != start || f.RawEnd != end || f.Raw.Mask != coverageAlphabet(spelling) {
				t.Error("middle member aliased a neighboring value")
			}
			count := 0
			for _, e := range result.nodes {
				if e.Kind != ragel.GrammarNumber || e.Field != 3 || e.View != ragel.JSONView && e.Also != ragel.JSONView {
					continue
				}
				count++
				if e.Role != jsonString || e.Value != (ragel.Constant{Numerator: 12, Denominator: 1}) || e.Start != 0 || e.End != 2 || e.RawStart != start || e.RawEnd != end {
					t.Errorf("JSON number event mapped to [%d,%d), expected [%d,%d)", e.RawStart, e.RawEnd, start, end)
				}
			}
			if count != 1 {
				t.Errorf("middle JSON number occurrences=%d want one", count)
			}
			for cut := 0; cut <= len(spelling); cut++ {
				if !reflect.DeepEqual(result, readJSON(t, p, wire, len(left)+cut)) {
					t.Fatalf("escape split changed facts at %d", cut)
				}
			}
		})
	}
}

// No lexical subscription here. Keep JSON framing independent from
// exhaustion of its optional event delivery or decoded-copy storage.
func TestCoverageJSONEventLimit(t *testing.T) {
	const wire = "{\"note\":\"mint\",\"size\":12}"
	var reader ragel.JSONContainerReader
	for _, limit := range []int{1, 8, 9, 10, 1, 10} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Limits: ragel.GrammarLimits{Events: limit}})
			if err != nil {
				t.Fatal(err)
			}
			if err := reader.Reset(p, base); err != nil {
				t.Fatal(err)
			}
			pos, seen, prev := 0, 0, base
			for steps := 0; ; steps++ {
				if steps > 2*len(wire)+2 {
					t.Fatal("event drain stalled")
				}
				var event ragel.JSONEvent
				n, ok, err := reader.Next([]byte(wire[pos:]), true, &event)
				if err != nil || n < 0 || n > len(wire)-pos {
					t.Fatalf("cursor pos=%d n=%d err=%v", pos, n, err)
				}
				pos += n
				if !ok {
					break
				}
				if event.Start < prev || event.End <= event.Start || event.End > base+pos {
					t.Fatal("nonlocal event offsets")
				}
				prev = event.End
				seen++
			}
			sum := reader.Summary()
			if pos != len(wire) || sum.RawBytes != len(wire) || sum.Broken || sum.SyntaxError || sum.Fields != 4 ||
				sum.Events != min(limit, 9) || sum.Events != seen || sum.Dropped != 9-min(limit, 9) || (sum.Status&ragel.Overflow != 0) != (limit < 9) {
				t.Errorf("JSON event budget leaked into framing: seen=%d consumed=%d facts=%+v", seen, pos, sum)
			}
		})
	}
}

func TestCoverageJSONNumberOwnership(t *testing.T) {
	const token = "120"
	const wire = "{\"price\":120,\"stock\":[120,120],\"note\":\"120\"}"
	plan, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Paths: true, Components: &ragel.JSONComponents{Plan: vecplan.AnyText(), Key: jsonKey, String: jsonString, Scalar: 43, Fragment: 44}})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []int{1, 5, len(wire)} {
		var reader ragel.JSONContainerReader
		var s ragel.GrammarStream
		var numbers []ragel.GrammarEvent
		if err := reader.ResetFields(plan, base, &s, func(e ragel.GrammarEvent) {
			if e.Kind == ragel.GrammarNumber {
				numbers = append(numbers, e)
			}
		}); err != nil {
			t.Fatal(err)
		}
		pos, count := 0, 0
		wants := []string{"price", "stock", "stock", "note"}
		for steps := 0; ; steps++ {
			var e ragel.JSONEvent
			last := min(pos+step, len(wire))
			part := []byte(wire[pos:last])
			n, ok, err := reader.Next(part, last == len(wire), &e)
			clear(part)
			if steps > 2*len(wire)+2 || err != nil || n < 0 || n > last-pos {
				t.Fatalf("number cursor pos=%d n=%d err=%v", pos, n, err)
			}
			pos += n
			if !ok {
				if pos != last {
					t.Fatal("JSON held input at a chunk boundary")
				}
				if pos == len(wire) {
					break
				}
				continue
			}
			if e.Kind != ragel.JSONScalarValue && e.Kind != ragel.JSONStringValue {
				continue
			}
			if count >= 4 || e.Name.Start < base || e.Name.End > e.Start || wire[e.Name.Start-base:e.Name.End-base] != wants[count] || e.Array != (count == 1 || count == 2) {
				t.Fatalf("number %d lost its physical parent at step %d", count, step)
			}
			f := reader.Field()
			lo, hi, role := e.Start, e.End, ragel.Role(43)
			if count == 3 {
				lo++
				hi--
				role = jsonString
			}
			if f.Role != role || f.RawStart != lo || f.RawEnd != hi || wire[lo-base:hi-base] != token || f.Raw.Expr.Numbers != 1 {
				t.Fatalf("scalar and string roles collided at occurrence %d", count)
			}
			if len(numbers) != count+1 || numbers[count].RawStart != lo || numbers[count].RawEnd != hi ||
				numbers[count].Role != role || numbers[count].Value != (ragel.Constant{Numerator: 120, Denominator: 1}) {
				t.Fatalf("stale number evidence at occurrence %d, events=%d", count, len(numbers))
			}
			count++
		}
		if count != 4 || !reader.Summary().Complete || s.Stats().Fields != 7 {
			t.Errorf("expected four separate values, got %d", count)
		}
	}
}

// Unlike the event limit, a depth limit constrains structural state.
// Reuse the reader after exceeding it and verify the next document starts
// from depth zero, even when the previous document ended at a chunk edge.
func TestCoverageJSONDepthReset(t *testing.T) {
	plan, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Paths: true, Limits: ragel.GrammarLimits{Depth: 3}})
	if err != nil {
		t.Fatal(err)
	}
	var reader ragel.JSONContainerReader
	for _, step := range []int{1, 3, 32} {
		for _, tc := range []struct {
			wire string
			deep bool
		}{
			{"[\"one\"]", false},
			{"[[[[[[\"deep\"]]]]]]", true},
			{"[\"two\"]", false},
		} {
			if err := reader.Reset(plan, base); err != nil {
				t.Fatal(err)
			}
			pos, values := 0, 0
			for n := 0; ; n++ {
				next := min(pos+step, len(tc.wire))
				var event ragel.JSONEvent
				consumed, ok, err := reader.Next([]byte(tc.wire[pos:next]), next == len(tc.wire), &event)
				if err != nil || consumed < 0 || consumed > next-pos || n > 3*len(tc.wire)+2 {
					t.Fatalf("depth cursor stopped advancing, pos=%d step=%d err=%v", pos, step, err)
				}
				pos += consumed
				if !ok {
					if pos != next {
						t.Fatalf("depth cursor left a gap at %d", pos)
					}
					if pos == len(tc.wire) {
						break
					}
					continue
				}
				if event.Kind == ragel.JSONStringValue {
					values++
					if !tc.deep && (event.Start != base+1 || event.End != base+len(tc.wire)-1 || !event.Array) {
						t.Errorf("following string retained an earlier parent, step=%d", step)
					}
				}
			}
			s := reader.Summary()
			if (s.Status&ragel.Overflow != 0) != tc.deep || s.RawBytes != len(tc.wire) {
				t.Errorf("JSON depth limit step=%d deep=%t status=%d consumed=%d", step, tc.deep, s.Status, s.RawBytes)
			}
			if !tc.deep && (!s.Complete || s.Status != 0 || values != 1) {
				t.Errorf("valid JSON after depth limit lost completion, step=%d", step)
			}
		}
	}
}

// A member and its sibling may contain adjacent pieces of a spelling
// without donating an identifier or a call to one another.
func TestCoverageJSONWordBoundaries(t *testing.T) {
	const doc = "{\"axios\":\"(mint)\",\"list\":[\"axios\",\"preaxios\",\"axios_2\",\"(axios)\",\"axios茶\",\"ax\",\"ios\",\"axios(mint)\",\"Axios\"]}"
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Paths: true, Components: &ragel.JSONComponents{
		Plan: vecplan.View(ragel.JSONView), Key: jsonKey, String: jsonString,
	}})
	if err != nil {
		t.Fatal(err)
	}
	inputs := []string{"axios", "(mint)", "list", "axios", "preaxios", "axios_2", "(axios)", "axios茶", "ax", "ios", "axios(mint)", "Axios"}
	want := map[int]int{0: 0, 3: 0, 6: 1, 10: 0}
	ref := readJSON(t, p, doc, len(doc))
	if len(ref.fields) != len(inputs) {
		t.Fatalf("JSON word fields=%d", len(ref.fields))
	}
	seen := make(map[int]int)
	for i, f := range ref.fields {
		_, isWord := want[i]
		if doc[f.RawStart-base:f.RawEnd-base] != inputs[i] || f.Raw.Has(vecplan.Axios) != isWord || f.Derived.Has(vecplan.Axios) != isWord ||
			vecplan.Project(f.Derived).Has(vecplan.NetworkCall) != (i == 10) {
			t.Errorf("JSON word or call inherited a neighboring component at %d", i)
		}
	}
	for _, e := range ref.nodes {
		if e.Kind != ragel.GrammarWord || e.Word != vecplan.Axios {
			continue
		}
		offset, ok := want[e.Field]
		if !ok || e.RawStart != ref.fields[e.Field].RawStart+offset || e.RawEnd != e.RawStart+5 || e.Role != ref.fields[e.Field].Role {
			t.Fatalf("unexpected JSON word at [%d,%d)", e.RawStart, e.RawEnd)
		}
		seen[e.Field]++
	}
	for i := range want {
		if seen[i] != 1 {
			t.Errorf("field %d generated %d events for the same keyword", i, seen[i])
		}
	}
	if ref.stats.RawBytes != ref.stats.MatcherSteps || ref.stats.JoinedBytes != ref.stats.RawBytes {
		t.Errorf("identical JSON view work raw=%d derived=%d joined=%d matcher=%d", ref.stats.RawBytes, ref.stats.DerivedBytes, ref.stats.JoinedBytes, ref.stats.MatcherSteps)
	}
	for split := 0; split < len(doc); split++ {
		if !reflect.DeepEqual(ref, readJSON(t, p, doc, split)) {
			t.Fatalf("JSON word identity changed at %d", split)
		}
	}
}

// Check what reaches a subscriber after a literal code point, independent
// of work counters. A joined event carries both views of the same span.
func TestCoverageJSONSharedEvents(t *testing.T) {
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Components: &ragel.JSONComponents{Plan: vecplan.View(ragel.JSONView), Key: jsonKey, String: jsonString}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, label string }{{"ascii", "tea"}, {"literal", "茶"}, {"supplementary", "🍵"}} {
		t.Run(tc.name, func(t *testing.T) {
			const head = "{\"n\":\""
			prefix := head + tc.label + " "
			doc := prefix + "42\"}"
			r := readJSON(t, p, doc, len(head)+1)
			count, raw, derived := 0, 0, 0
			for _, e := range r.nodes {
				if e.Kind != ragel.GrammarNumber {
					continue
				}
				count++
				if e.Field != 1 || e.Role != jsonString || e.RawStart != base+len(prefix) || e.RawEnd != base+len(prefix)+2 ||
					e.Value != (ragel.Constant{Numerator: 42, Denominator: 1}) || e.Start != len(tc.label)+1 || e.End != len(tc.label)+3 {
					t.Errorf("suffix number detached from the literal prefix, raw=[%d,%d)", e.RawStart, e.RawEnd)
				}
				if e.View == ragel.RawView {
					raw++
				}
				if e.View == ragel.JSONView || e.Also == ragel.JSONView {
					derived++
				}
			}
			if count != 1 || raw != 1 || derived != 1 {
				t.Errorf("identical numeric evidence delivered %d times, raw=%d derived=%d", count, raw, derived)
			}
		})
	}
}
