package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func jsonRecord(body string) string {
	return fmt.Sprintf("POST /orders HTTP/1.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}
func TestJSONScope(t *testing.T) {
	const data = "{\"items\":[{\"qty\":\"2\\u0030\"},{\"qty\":20}],\"note\":\"\",\"opt\":null}"
	msg := jsonRecord(data)
	ref := parse(t, plans.Request(), msg, 0)
	if ref.status != 0 || len(ref.values(plans.Body)) != 0 {
		t.Fatalf("opaque or malformed record %v", ref.status)
	}
	names, strings, nums := ref.values(plans.JSONName), ref.values(plans.JSONString), ref.values(plans.JSONLiteral)
	if len(names) != 5 || len(strings) != 2 || len(nums) != 2 {
		t.Fatalf("productions %d %d %d", len(names), len(strings), len(nums))
	}
	a, b := strings[0], nums[0]
	if a.Scope.Depth != 3 || a.Scope.Parent != b.Scope.Parent || a.Scope.ID == b.Scope.ID || names[1].Scope != a.Scope || names[2].Scope != b.Scope || strings[1].Scope != names[0].Scope {
		t.Fatalf("detached scopes %+v %+v", a.Scope, b.Scope)
	}
	if a.Derived.View != ragel.JSONView || a.Derived.Bytes != 2 || a.Derived.Mask != b.Raw.Mask || a.Raw.Bytes != 7 || msg[a.RawStart-offset:a.RawEnd-offset] != "2\\u0030" || strings[1].RawStart != strings[1].RawEnd {
		t.Fatal("wrong spelling or ownership")
	}
	for cut := -1; cut <= len(msg); cut++ {
		if got := parse(t, plans.Request(), msg, cut); !reflect.DeepEqual(got, ref) {
			t.Fatalf("cut %d changed output", cut)
		}
	}
}

func TestJSONRecovery(t *testing.T) {
	for _, tc := range []struct {
		data  string
		issue ragel.GrammarStatus
	}{
		{"[1,]", ragel.Invalid}, {"{\"x\":01,\"y\":false}", ragel.Invalid}, {"{\"x\":\"a\\z\",\"y\":true}", ragel.Invalid}, {"{\"x\":[1,2", ragel.Partial}, {"{\"x\":true}", 0}, {"[1,-3.5e-1,null,false]", 0},
		{strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65), ragel.Overflow},
	} {
		got := parse(t, plans.Request(), jsonRecord(tc.data), -1)
		if tc.issue == 0 && got.status != 0 || tc.issue != 0 && got.status&tc.issue == 0 {
			t.Errorf("size=%d status=%d want %d", len(tc.data), got.status, tc.issue)
		}
		if strings.Contains(tc.data, "\"y\"") && len(got.values(plans.JSONName)) != 2 {
			t.Fatal("recovery lost next sibling")
		}
	}
}
