package secvec

import (
	"fmt"
	"github.com/yaklang/secvec/plans"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestJSONContainerClosingParity(t *testing.T) {

	cases := 0
	check := func(input string) {
		cases++
		t.Helper()
		raw := []byte(input)
		b := trimScalar(raw)
		var c documentFactCheck
		c.open(raw, 0)
		var e ragel.JSONEvent
		for c.next(&e) {
		}
		close := c.observation()
		end := cap(raw) - cap(b) + len(b)
		if got, want := jsonMismatchedClose(close, end), hasMismatchedJSONClose(b); got != want {
			t.Fatalf("source=%q close=%+v end=%d got=%t want=%t", input, close, end, got, want)
		}
		if got, want := observedDifference(raw, close), jsonParserDifferential(raw, true); got != want {
			t.Fatalf("source=%q got=%+v want=%+v", input, got, want)
		}
	}
	for _, name := range []string{"label", "t\\u0069tle", "a\\\"b", "color"} {
		for _, v := range []string{"0", "3.14", "3.0e-2", "1e", "-", "-.25", "01", "+1", ".3", " true", "null", "tr", "1 2", "\"a,b\"", "\"\\u00zz\"", "\"text]\"", "\"桌子\"", "[4,5]", "{\"name\":\"x\"}"} {
			for _, tail := range []string{"}", "]", "]abc", "]  \n", "] {}", "}]next", "} ]", "},]", ",\"n\":1]", " \t]"} {
				check("{\"" + name + "\": " + v + tail)
			}
		}
	}
	check("\v{\"item\":0]")
	check("\f {\"item\":0]")
	for _, depth := range []int{1, 2, 29, 30, 31, 32} {
		check(" \r\n{\"list\":" + strings.Repeat("[", depth) + "\"v\"}]\t ")
		check("{\"list\":" + strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth) + "]")
	}
	for _, s := range []string{"{\"a\": [true, 2}]}", "{\"a\": }]", "{\"a\":null, \"bad\"]", "{\"item\":[1,2}  ]}", "{\"a\":{}]", "{\"a\":1,]", "{\"a\":{]", "{\"a\":[0,\"]\", \"x\" ]}", "{\"one\":\"{\\\"label\\\":\\\"ok\\\"}\"]"} {
		check(s)
	}
	t.Logf("compared %d closing positions and decisions", cases)
}

// Ordinary, escaped and malformed fields all go through the production
// dissection entry point. The earlier field survives a later failure.
func TestJSONContainerWireProjection(t *testing.T) {
	for _, tc := range []struct {
		body            string
		format          plans.JSONFormat
		want            string
		broken, invalid bool
	}{
		{"{\"colors\":[\"red\",{\"t\":\"ink\"},[\"blue\"],4],\"empty\":\"\"}", plans.JSONSingle, "colors=red,t=ink,colors=blue,colors=4,empty=", false, false},
		{"{\"a\":\"first\",\"b\":notready,\"next\":\"ok\"}", plans.JSONSingle, "a=first,b=notready,next=ok", false, true},
		{"{\"k\":\"before\", bad data,\"after\":12}", plans.JSONSingle, "k=before,_json_fragment=bad data,after=12", false, true},
		{"{\"v\":\"\\u00z\",\"n\":\"after\"}", plans.JSONSingle, "v=\\u00z,n=after", false, true},
		{"{\"item\":[\"blue\"},\"next\":\"green\"}", plans.JSONSingle, "item=blue,next=green", true, true},
		{"{\"color\":\"blue\",\"note\":\"unfinished", plans.JSONSingle, "color=blue,note=unfinished", true, true},
		{"{\"label\":\"\\u0061\"}\r\n{\"note\":\"\\u0062\"}", plans.JSONLines, "label=\\u0061,note=\\u0062", false, false},
		{"{\"name\":\"a\"}\r\nnote: {\"name\":\"b\"}", plans.JSONInText, "name=a,_text=note: ,name=b", false, false},
		{"{name:'蓝色'}[{color:'blue'}]", plans.JSONContainers | plans.JSONSingleQuotes | plans.JSONBareKeys, "name=蓝色,color=blue", false, false},
		{"{\"t\\u0069tle\":\"{\\\"book\\\":\\\"blue\\\"}\",\"next\":\"red\"}", plans.JSONSingle, "t\\u0069tle={\\\"book\\\":\\\"blue\\\"},next=red", false, false},
	} {
		name := "outer"
		if strings.Contains(tc.body, "book") {
			name = "embedded"
		}
		t.Run(name, func(t *testing.T) {
			for _, boundaries := range []bool{false, true} {
				b := []byte(tc.body)
				v := new(httpParamViews)
				pb := httpParamBatch{views: v, regions: &httpRegionBudget{screen: true, jsonRoot: true, jsonBoundariesOnly: boundaries, decodeBytes: 8192}}
				pb.init()
				var sources [][]byte
				collectDocumentEvents(b, &pb, tc.format, math.MaxInt, &sources)
				var got []string
				for i, slot := range pb.slots {
					if m := v.fields[i]; m.broken != (tc.broken || slot.name == "_json_fragment") {
						t.Fatalf("%q field=%s broken=%t", b, slot.name, m.broken)
					}
					if slot.value != string(sources[i]) {
						t.Fatalf("raw identity %q", b)
					}
					got = append(got, fmt.Sprintf("%s=%s", slot.name, slot.value))
				}
				if strings.Join(got, ",") != tc.want || (pb.stats.Issues&HTTPJSONFraming != 0) != tc.invalid {
					t.Fatalf("input %q got %q issues %#x", b, got, pb.stats.Issues)
				}
			}
		})
	}
}

func TestJSONContainerFieldRecovery(t *testing.T) {
	const rawRecord = "{\\\"title\\\":\\\"Book\\\"}"
	for _, tc := range []struct {
		body    string
		invalid bool
	}{
		{"{\"entry\":\"{\\\"title\\\":\\\"ok\xe2\x82\\\"}\",\"next\":\"kept\"}", true},
		{"{\"entry\":\"{\\\"title\\\":\\\"青绿\\\"}\",\"next\":\"kept\"}", false},
		{"{\"entry\":\"{\\\"n\\\":0,}\",\"next\":\"kept\"}", false},
		{"{\"a\":1 \"color\\u0073\":2,\"next\":\"kept\"}", true},
		{"{\"" + rawRecord + "\":\"a\",\"next\":\"kept\"}", false},
		{"{\"title\":\"Book\",\"next\":\"kept\"}", false},
	} {
		for _, boundaries := range []bool{true, false} {
			b := []byte(tc.body)
			pb := httpParamBatch{views: new(httpParamViews), regions: &httpRegionBudget{screen: true, jsonRoot: true, jsonBoundariesOnly: boundaries, decodeBytes: 8192}}
			pb.init()
			var sources [][]byte
			collectDocumentEvents(b, &pb, plans.JSONSingle, math.MaxInt, &sources)
			if (pb.stats.Issues&HTTPJSONFraming != 0) != tc.invalid || len(pb.slots) < 2 {
				t.Fatalf("body %q stats=%+v", tc.body, pb.stats)
			}
			if strings.HasPrefix(tc.body, "{\""+rawRecord) && pb.slots[0].name != rawRecord {
				t.Fatalf("record key %q", pb.slots[0].name)
			}
			n := len(pb.slots) - 1
			last := pb.slots[n]
			if last.name != "next" || last.value != "kept" || pb.views.fields[n].quotedRecord || pb.views.fields[n].broken ||
				len(sources[n]) != 4 || &sources[n][0] != &b[len(b)-6] {
				t.Fatalf("raw sibling lost for %q", tc.body)
			}
		}
	}
}
