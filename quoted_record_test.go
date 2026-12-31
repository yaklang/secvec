package secvec

import (
	"fmt"
	"github.com/yaklang/secvec/vecplan"
	"strings"
	"testing"
)

func TestQuotedRecordSharedView(t *testing.T) {
	for _, tc := range []struct {
		text   string
		active bool
	}{
		{`{"report":["January","February"],"description":"ready"}`, false},
		{`{" name ":"today"}`, false},
		{`{"user":"demo"}`, true},
		{`{"  user  ":"demo"}`, true},
		{`{"view":"a\"b"}`, true},
		{`{"a":["   Content-Length  ","1"]}`, true},
		{`["literal [ ] { }"]`, false},
		{`["unterminated`, false},
		{`["inside;value"]`, true},
		{`["report ?v"]`, true},
		{`["ok","计划"]`, true},
		{"[" + strings.Repeat(`"",`, 681) + `""]`, false},
	} {
		b := []byte(tc.text)
		var idx quoteIndex
		idx.scan(b, true, true, true, nil)
		if idx.requiresArgument(b) != tc.active {
			t.Errorf("role analysis for %.48q = %t", b, idx.active)
		}
		var x, y argumentFacts
		f, ok := readArgumentView(b, nil, &x, &idx)
		g, ok2 := readArgumentView(b, nil, &y, nil)
		if f != g || ok != ok2 || x != y {
			t.Errorf("argument views differ for %.48q", b)
		}
	}
}

func TestQuotedRecordObservationLimits(t *testing.T) {
	for _, tc := range []struct{ data, kind string }{
		{"{" + strings.Repeat("[", 43) + strings.Repeat("]", 43) + "}", ""},
		{"{" + strings.Repeat("[", 44), "deep_nesting"},
		{"{\"key\":\"" + strings.Repeat("[", 70) + "\"}", ""},
		{"{\"" + strings.Repeat("a", 1023) + "\":0}", ""},
		{"{\"" + strings.Repeat("a", 1024) + "\":0}", "oversized_key"},
		{"{\"" + strings.Repeat("a", 8485) + "\":0}", "oversized_key"},
		{"{\"" + strings.Repeat("a", 1050) + "\n\":0}", ""},
		{"{" + strings.Repeat(" ", 8191) + strings.Repeat("[", 46), ""},
		{"{" + strings.Repeat("\"AnyOf\":[],", 5) + "\"other\":0}", "schema_bomb"},
		{`{"$Defs":{"a":{"$ref":"#/$defs/a"}}}`, "schema_bomb"},
		{`{"$Defs":{"a":{"$ref":"#/$defs/a","type":"file"}}}`, ""},
	} {
		b := []byte(tc.data)
		m := computeBytePresenceMask(b)
		want := scalarProof{}
		if tc.kind != "" {
			want = scalarProof{ClassJSONParser, tc.kind}
		}
		var index quoteIndex
		if got := index.scan(b, true, true, true, &m); got != want {
			t.Errorf("size=%d prefix=%.26q: got %+v want %+v", len(b), b, got, want)
		}
	}
}

func TestQuotedRecordMemberProjections(t *testing.T) {
	var fast, container quoteIndex
	for i, k := range vecplan.Members() {
		upper := strings.ToUpper(k.Key)
		encoded := fmt.Sprintf("\\u%04x%s", k.Key[0], upper[1:])
		for _, v := range []string{k.Key, upper, encoded, "  " + k.Key + "  ", "_" + k.Key + "_", "" + k.Key + "."} {
			// Empty and single-byte keys adjacent to a hit must remain unbound.
			src := []byte("{\"\":1,\"" + v + "\":0,\"a\":\"plain\",\"\":[],\"shade\":{}}")
			want := argumentMember([]byte(v))
			if v == encoded && want != k.Role {
				t.Fatalf("entry %d decoded role %d want %d", i, want, k.Role)
			}
			fast.scan(src, false, false, false, nil)
			container = quoteIndex{}
			jsonFieldRequest{quotes: &container}.readContainer(src)
			for j, q := range []*quoteIndex{&fast, &container} {
				const first = 7
				if !q.record.Complete() || q.member(first, first+len(v)) != want || q.member(2, 2) != vecplan.MemberOther ||
					q.member(first+len(v)+5, first+len(v)+6) != vecplan.MemberOther {
					t.Fatalf("reader %d entry %d got %d want %d", j, i, q.member(first, first+len(v)), want)
				}
			}
		}
	}
}
