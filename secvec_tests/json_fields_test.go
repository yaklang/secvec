package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// These are local roles of the JSON component contract. The enclosing HTTP
// machine has a separate namespace. This test exercises the actual compiled
// container and its child cursor without extracting and reparsing strings.
const (
	jsonKey ragel.Role = 41 + iota
	jsonString
)

type jsonResult struct {
	fields  []ragel.FieldFacts
	nodes   []ragel.GrammarEvent
	tokens  []ragel.JSONEvent
	summary ragel.JSONSummary
	stats   ragel.GrammarStats
}

func readJSON(t *testing.T, p *ragel.JSONContainerPlan, input string, cut int) jsonResult {
	t.Helper()
	var got jsonResult
	var r ragel.JSONContainerReader
	var s ragel.GrammarStream
	if err := r.ResetFields(p, base, &s, func(e ragel.GrammarEvent) { got.nodes = append(got.nodes, e) }); err != nil {
		t.Fatal(err)
	}
	for i, b := range [][]byte{[]byte(input[:cut]), []byte(input[cut:]), nil} {
		for step := 0; ; step++ {
			if step > 2*len(input)+2 {
				t.Fatal("unterminated JSON drain")
			}
			var token ragel.JSONEvent
			n, ok, err := r.Next(b, i == 2, &token)
			if err != nil || n < 0 || n > len(b) {
				t.Fatalf("read=%d remaining=%d err=%v", n, len(b), err)
			}
			b = b[n:]
			if !ok {
				if len(b) != 0 {
					t.Fatalf("unconsumed JSON suffix %d", len(b))
				}
				break
			}
			got.tokens = append(got.tokens, token)
			if token.Kind == ragel.JSONKey || token.Kind == ragel.JSONStringValue {
				f := r.Field()
				wantRole := jsonString
				if token.Kind == ragel.JSONKey {
					wantRole = jsonKey
				}
				if f.Role != wantRole || f.RawStart != token.Start+1 || f.RawEnd != token.End-1 || f.Raw.Bytes != token.End-token.Start-2 {
					t.Fatalf("field role=%d span=[%d,%d) token=%+v", f.Role, f.RawStart, f.RawEnd, token)
				}
				got.fields = append(got.fields, f)
			}
		}
	}
	got.summary, got.stats = r.Summary(), s.Stats()
	if !got.summary.Complete || got.summary.RawBytes != len(input) || got.summary.Fields != len(got.fields) || got.stats.Fields != len(got.fields) {
		t.Fatalf("container=%+v content=%+v", got.summary, got.stats)
	}
	return got
}

func TestFeatureJSONChildProjection(t *testing.T) {
	plan, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
		Paths: true, Components: &ragel.JSONComponents{Plan: vecplan.View(ragel.JSONView), Key: jsonKey, String: jsonString},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, input  string
		raw, decoded []string
	}{
		{"shared", "{\"cost\":\"2+3*4\",\"axios\":\"(item)\"}", []string{"cost", "2+3*4", "axios", "(item)"}, []string{"cost", "2+3*4", "axios", "(item)"}},
		{"escaped", "{\"co\\u0073t\":\"2\\u002b3*4\",\"rows\":[\"line\\nend\",\"a\\u00e9\"]}", []string{"co\\u0073t", "2\\u002b3*4", "rows", "line\\nend", "a\\u00e9"}, []string{"cost", "2+3*4", "rows", "line\nend", "aé"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := readJSON(t, plan, tc.input, 0)
			if len(got.fields) != len(tc.raw) {
				t.Fatalf("fields=%d want %d", len(got.fields), len(tc.raw))
			}
			rawBytes, derivedBytes, shared := 0, 0, 0
			for i, f := range got.fields {
				raw, text := tc.raw[i], tc.decoded[i]
				rawBytes += len(raw)
				derivedBytes += len(text)
				for j := 0; j < len(raw) && raw[j] != '\\'; j++ {
					shared++
				}
				if tc.input[f.RawStart-base:f.RawEnd-base] != raw || f.Derived.View != ragel.JSONView || f.Derived.Bytes != len(text) || f.Derived.Transform != 0 {
					t.Errorf("field %d raw=%d derived bytes=%d want=%d view=%d transform=%d", i, f.Raw.Bytes, f.Derived.Bytes, len(text), f.Derived.View, f.Derived.Transform)
				}
				if f.Derived.Mask != vecplan.Payload([]byte(text)).Raw.Mask || vecplan.Project(f.Derived).Has(vecplan.NetworkCall) {
					t.Errorf("wrong character set or cross-field relation in field %d", i)
				}
			}
			x := got.fields[1].Derived.Expr
			if x.Numbers != 3 || x.Reductions != 2 || x.Last.Numerator != 14 || x.Last.Denominator != 1 {
				t.Errorf("decoded arithmetic %+v", x)
			}
			if got.stats.RawBytes != rawBytes || got.stats.DerivedBytes != derivedBytes || got.stats.JoinedBytes != shared ||
				got.stats.MatcherSteps != rawBytes+derivedBytes-shared {
				t.Errorf("shared prefix accounting %+v, want raw=%d derived=%d shared=%d steps=%d", got.stats, rawBytes, derivedBytes, shared, rawBytes+derivedBytes-shared)
			}
			plus := 0
			for _, e := range got.nodes {
				if e.Kind != ragel.GrammarArithmetic || e.Op != ragel.Add || (e.View != ragel.JSONView && e.Also != ragel.JSONView) {
					continue
				}
				plus++
				start := got.fields[1].RawStart
				if e.Role != jsonString || e.Field != 1 || e.Start != 0 || e.End != 5 || e.RawStart != start || e.RawEnd != start+len(tc.raw[1]) ||
					e.Operator.Start != 1 || e.Operator.End != 2 || e.Operator.RawStart != start+1 || e.Operator.RawEnd != start+len(tc.raw[1])-3 {
					t.Errorf("bad mapped addition %+v", e)
				}
			}
			if plus != 1 {
				t.Errorf("decoded additions=%d, want 1", plus)
			}
			for cut := 1; cut <= len(tc.input); cut++ {
				if other := readJSON(t, plan, tc.input, cut); !reflect.DeepEqual(other, got) {
					t.Fatalf("JSON event, projection or accounting differs at cut %d", cut)
				}
			}
		})
	}
}

// Old TestJSONContainerFramingOffsets and TestJSONKeyProjectionKeepsIdentity.
// A key export applies to its direct value only. Identical names below a
// sibling, in an array, or across a record boundary have independent spans.
func TestFeatureJSONReferenceScopes(t *testing.T) {
	const keyMatch, direct ragel.FactID = 1, 2
	grammar, err := ragel.CompileSchema(ragel.Schema{
		Words: []ragel.Word{{ID: 1, Text: "title", Match: ragel.WordExact}},
		Grammar: ragel.Grammar{Rules: []ragel.Production{
			{ID: keyMatch, Test: ragel.AllOf(ragel.InRole(jsonKey), ragel.HasWord(1)), Export: true},
			ragel.When(direct, ragel.AllOf(ragel.InRole(jsonString), ragel.Prior(keyMatch))),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
		Records: ragel.JSONLines, Paths: true,
		Components: &ragel.JSONComponents{Plan: grammar, Key: jsonKey, String: jsonString},
	})
	if err != nil {
		t.Fatal(err)
	}
	const src = "{\"title\":\"red\",\"notes\":{\"title\":\"blue\",\"text\":\"gold\"},\"title\":[\"mint\"],\"\":\"grey\"}\n{\"text\":\"white\"}"
	full := readJSON(t, plan, src, 0)
	for cut := 1; cut <= len(src); cut++ {
		if !reflect.DeepEqual(full, readJSON(t, plan, src, cut)) {
			t.Fatalf("field or path changed at cut %d", cut)
		}
	}
	names := []string{"title", "title", "text", "title", "", "text"}
	values := []string{"red", "blue", "gold", "mint", "grey", "white"}
	value, field, records := 0, 0, 0
	for _, e := range full.tokens {
		if e.RecordBreak {
			records++
		}
		if e.Kind != ragel.JSONKey && e.Kind != ragel.JSONStringValue {
			continue
		}
		f := full.fields[field]
		field++
		if e.Kind == ragel.JSONKey {
			continue
		}
		if value >= len(names) || e.Name.Start <= base || e.Name.End < e.Name.Start || e.Name.End > f.RawStart || e.Scope < base || e.Scope >= e.Start {
			t.Fatalf("value=%d invalid scope %+v", value, e)
		}
		if src[e.Name.Start-base:e.Name.End-base] != names[value] || src[f.RawStart-base:f.RawEnd-base] != values[value] || e.Array != (value == 3) {
			t.Fatalf("wrong lexical parent for value=%d", value)
		}
		if on, known := f.Get(direct); !known || on != (value < 2) {
			t.Errorf("field %d inherited direct key=%t known=%t", value, on, known)
		}
		if value == 3 && e.Member != (ragel.JSONSpan{}) {
			t.Errorf("array child adopted a direct member %+v", e.Member)
		}
		value++
	}
	if value != len(values) || records != 1 {
		t.Fatalf("strings=%d record breaks=%d", value, records)
	}
}

// TestJSONContainerFieldRecovery. Compare the exact committed prefix,
// recovery and later sibling with the same cursor after an abnormal EOF.
func TestFeatureJSONRecovery(t *testing.T) {
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Paths: true, CheckDelimiters: true,
		Components: &ragel.JSONComponents{Plan: vecplan.AnyText(), Key: jsonKey, String: jsonString, Scalar: 43, Fragment: 44},
	})
	if err != nil {
		t.Fatal(err)
	}
	var r ragel.JSONContainerReader
	var s ragel.GrammarStream
	for _, tc := range []struct {
		name, wire              string
		complete, broken, after bool
	}{
		{"unfinished", "{\"first\":\"mint\",\"notes\":[\"blue\"", false, true, false},
		{"escape", "{\"first\":\"mint\",\"bad\":\"x\\q\",\"after\":\"blue\"}", false, false, true},
		{"restored", "{\"first\":\"mint\",\"after\":\"blue\"}", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, width := range []int{len(tc.wire), 1, 5} {
				if err := r.ResetFields(p, base, &s, nil); err != nil {
					t.Fatal(err)
				}
				prefix, after, pos := 0, 0, 0
				for steps := 0; ; steps++ {
					end := min(len(tc.wire), pos+width)
					var e ragel.JSONEvent
					data := []byte(tc.wire[pos:end])
					n, ok, err := r.Next(data, end == len(tc.wire), &e)
					clear(data)
					if err != nil || n < 0 || n > end-pos || steps > 2*len(tc.wire)+2 {
						t.Fatalf("at %d n=%d err=%v", pos, n, err)
					}
					pos += n
					if !ok {
						if pos != end {
							t.Fatal("input held after drain")
						}
						if end == len(tc.wire) {
							break
						}
						continue
					}
					if e.Kind != ragel.JSONStringValue || e.Member.Start <= base {
						continue
					}
					f := r.Field()
					key := tc.wire[e.Member.Start-base : e.Member.End-base]
					want := ""
					switch key {
					case "first":
						prefix++
						want = "mint"
					case "after":
						after++
						want = "blue"
					default:
						continue
					}
					if f.Role != jsonString || f.Status != 0 || f.RawStart != e.Start+1 || f.RawEnd != e.End-1 || tc.wire[f.RawStart-base:f.RawEnd-base] != want {
						t.Fatalf("lost good sibling at [%d,%d), status=%d", e.Start, e.End, f.Status)
					}
				}
				sum := r.Summary()
				if prefix != 1 || (after == 1) != tc.after || after > 1 || sum.RawBytes != len(tc.wire) || sum.Complete != tc.complete || sum.Broken != tc.broken || (sum.Status&ragel.Invalid != 0) == tc.complete || sum.Status&(ragel.Partial|ragel.Pending) != 0 {
					t.Errorf("width=%d prefix=%d after=%d complete=%t broken=%t status=%d", width, prefix, after, sum.Complete, sum.Broken, sum.Status)
				}
			}
		})
	}
}
