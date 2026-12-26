package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Keep the pre-existing wire parity suite independent of the HTTP
// adapter. No second delimiter parser is linked into production.
func hasMismatchedJSONClose(b []byte) bool {
	facts := jsonFieldRequest{close: true}.read(b)
	return jsonMismatchedClose(facts, len(b))
}

func TestJSONFieldIndexParity(t *testing.T) {
	for _, tc := range []struct {
		src      string
		mismatch bool
	}{
		{"{\"note\":\"blue\"}", false},
		{"{\"note\":\"blue\"]", true},
		{"{\"note\":\"blue\"]more", false},
		{"{\"note\":\"blue\"}} tail", true},
		{"{\"item\":[\"title]\",3]}", false},
		{"{\"item\":[\"title]\",3}", true},
		{"{\"item\":[1, 2}  ]}", false},
		{"{\"label\":\"a\\\"b\",\"n\":1e-2}", false},
		{"{\"label\":\"月亮\",\"note\":\"\\u674e\"}", false},
		{"{\"entry\":\"{\\\"label\\\":\\\"blue\\\"}\",\"ok\":true}", false},
		{"{\"label\":\"blue\",\"note\":\"unclosed", false},
		{" \t{\"color\":\"green\"]  ", true},
	} {
		b := []byte(tc.src)
		var m [4]uint64
		for _, ch := range b {
			m[ch>>6] |= 1 << (ch & 63)
		}
		var before quoteIndex
		before.requiresArgument(b)
		used := before
		got := jsonParserDifferentialIndexed(b, &m, &used)
		plain := jsonParserDifferentialMasked(b, true, &m)
		if used != before || got != plain || (got.chain == "mismatched_delimiter") != tc.mismatch {
			t.Fatalf("indexed input=%q indexed=%+v regular=%+v", tc.src, got, plain)
		}
		var collected quoteIndex
		v := jsonFieldRequest{quotes: &collected, close: true, scalars: true, layout: true}.read(b)
		if collected != before {
			t.Fatalf("quote index changed for %q", tc.src)
		}
		if len(trimScalar(b)) == len(b) {
			if got := jsonFieldDifferential(b, nil, &v, nil); got != jsonParserDifferential(b, true) {
				t.Fatalf("first pass %q %+v", tc.src, got)
			}
		}
	}
}

func TestJSONFieldMemberScope(t *testing.T) {
	var members jsonTypedMembers
	for _, tc := range []struct {
		body      string
		different bool
	}{
		{"{\"x\":1,\"x\":2}", true},
		{"{\"x\":1,\"x\":1}", false},
		{"{\"color\":\"blue\",\"color\":\"red\"}", true},
		{"{\"color\":\"blue\",\"color\":\"blue\"}", false},
		{"{\"n\":1, \"n\" : 1.0}", true},
		{"{\"a\":{\"x\":1,\"x\":2},\"b\":3}", false},
		{"{\"label\":[1,2],\"label\":[1, 2]}", true},
		{"{\"note\":{\"x\":1},\"note\":{\"x\":1}}", false},
		{"{\"n\":\"blue\",\"\\u006e\":\"red\"}", false},
		{"{\"label\":\"blue\",\"note\":\"green\"}", false},
	} {
		b := []byte(tc.body)
		got := jsonArgumentWithMembers(b, &members)
		want := structuredArgument(b)
		if want.family == "" {
			want = jsonParserDifferential(b, false)
		}
		if got != want || members.conflict != tc.different || hasDuplicateTypedJSONKey(b) != tc.different {
			t.Fatalf("%q combined=%v original=%v conflict=%v", b, got, want, members.conflict)
		}
	}
	var names []string
	for i := 0; i < 17; i++ {
		names = append(names, fmt.Sprintf("\"label%d\":1", i))
	}
	for _, i := range []int{15, 16} {
		b := []byte("{" + strings.Join(names, ",") + fmt.Sprintf(",\"label%d\":2}", i))
		jsonArgumentWithMembers(b, &members)
		if members.conflict != (i < 16) || hasDuplicateTypedJSONKey(b) != members.conflict {
			t.Fatal(i, members.conflict)
		}
	}
}

func TestJSONFieldWireIsolation(t *testing.T) {
	p := jsonBodyPlan(&httpRegionBudget{screen: true}, jsonSingle)
	for _, body := range []string{
		"{\"label\":\"green\",\"n\":1.3e-2}",
		"{\"label\":\"before\", \"color\":\"blue\" ]",
		"{\"label\":\"after\",\"other\":true}",
	} {
		b := []byte(body)
		c := p.Read(b, 0)
		var e ragel.JSONEvent
		for c.Next(&e) {
		}
		v := c.CloseMismatch()
		if got, want := jsonContainerDifferential(b, v), jsonParserDifferential(b, true); got != want {
			t.Fatal(body, got, want)
		}
		if (v.Found != 0) != strings.HasSuffix(body, "]") {
			t.Fatal(body, v)
		}
	}
}

func TestJSONFieldActivation(t *testing.T) {
	p := jsonBodyPlan(&httpRegionBudget{screen: true}, jsonSingle)
	for _, tc := range []struct {
		raw   string
		marks bool
	}{
		{"{\"title\":\"\\u2028\"}", true},
		{strings.Repeat(" ", 520) + "{\"title\":\"\\u2028\"}", true},
		{"{\"title\":\"" + strings.Repeat("a", 520) + "\\u2028\"}", false},
		{"[\"book\\u2028\"]", false},
	} {
		c := p.Read([]byte(tc.raw), 0)
		var e ragel.JSONEvent
		count := 0
		for c.Next(&e) {
			if e.Kind == ragel.JSONStringValue {
				count++
				if c.TextMarks().EscapedLine != tc.marks || (c.field.to > c.field.from) != tc.marks {
					t.Fatalf("len=%d expected marks=%t", len(tc.raw), tc.marks)
				}
			}
		}
		if count != 1 {
			t.Fatal("expected one value", count)
		}
	}
}
