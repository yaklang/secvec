package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestLegacyChildrenJSONScopes(t *testing.T) {
	d := legacyChildDoc{data: "{"}
	d.quote(plans.JSONName, "茶")
	d.data += ":["
	d.quote(plans.JSONString, "")
	d.data += ",{"
	d.quote(plans.JSONName, "a")
	d.data += ":"
	d.quote(plans.JSONString, "\\uD83D\\uDCD9")
	d.data += ","
	d.quote(plans.JSONName, "a")
	d.data += ":"
	d.add(plans.JSONLiteral, "false")
	d.data += "},["
	d.add(plans.JSONLiteral, "null")
	d.data += ","
	d.add(plans.JSONLiteral, "-2.5e+1")
	d.data += "]],"
	d.quote(plans.JSONName, "茶")
	d.data += ":"
	d.quote(plans.JSONString, "青")
	d.data += ","
	d.quote(plans.JSONName, "")
	d.data += ":"
	d.add(plans.JSONLiteral, "true")
	d.data += "}"
	for _, dir := range legacyChildDirections() {
		for _, tc := range []struct {
			name string
			cuts []int
		}{
			{"fixed", nil},
			{"chunked", []int{d.spans[0].lo + 1, d.spans[3].lo + 2, d.spans[3].lo + 6, d.spans[3].lo + 10, d.spans[5].lo + 2, d.spans[7].lo + 4, d.spans[9].lo + 2}},
		} {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				f := dir.frame(t, "application/json; charset=utf-8", d.data, tc.cuts)
				x := f.cuts(t)
				f.match(t, d, x)
				if x.status != 0 {
					t.Fatal("valid nested document", x.status)
				}
				v := x.fields
				root, array, object, nested := v[0].Scope, v[1].Scope, v[2].Scope, v[6].Scope
				if root.ID == 0 || root.Depth != 1 || array.Depth != 2 || array.Parent != root.ID || object.Depth != 3 || nested.Depth != 3 ||
					object.Parent != array.ID || nested.Parent != array.ID || object.ID == nested.ID || v[7].Scope != nested {
					t.Fatalf("container ownership: root %+v array %+v object %+v nested %+v", root, array, object, nested)
				}
				for _, i := range []int{3, 4, 5} {
					if v[i].Scope != object {
						t.Fatal("repeated member left its object", i)
					}
				}
				for _, i := range []int{8, 9, 10, 11} {
					if v[i].Scope != root {
						t.Fatal("root scope not restored", i)
					}
				}
				a := v[3].Derived
				if a.View != ragel.JSONView || a.Bytes != len("📙") || a.Mask != ragel.BuildByteSetMask("📙") || a.Transform&(ragel.Invalid|ragel.Recovered) != 0 {
					t.Fatalf("surrogate pair view %d bytes %d transform %d", a.View, a.Bytes, a.Transform)
				}
			})
		}
	}
}

// The escapes below have hand-written, independent UTF-8 spellings. The
// caller splits between the UTF-16 units as well as inside each hex word.
func TestLegacyChildrenJSONUnicode(t *testing.T) {
	for _, tc := range []struct {
		name, raw, text string
		bad             bool
	}{
		{"first-pair", "\\uD800\\uDC00", "\U00010000", false},
		{"last-pair", "\\udbff\\udfff", "\U0010ffff", false},
		{"mixed-case", "a\\uD83d\\uDcD9茶", "a📙茶", false},
		{"literal-backslash", "\\\\uD83D", "\\uD83D", false},
		{"escaped-quote", "茶\\\"蓝\\\\色", "茶\"蓝\\色", false},
		{"high", "\\uD83D", "", true},
		{"low", "\\uDCD9", "", true},
		{"reversed", "\\uDCD9\\uD83D", "", true},
		{"ordinary-after-high", "\\uD83D\\u0041", "", true},
		{"truncated-unit", "a\\uD8", "", true},
	} {
		for _, dir := range legacyChildDirections() {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				d := legacyChildDoc{data: "{"}
				d.quote(plans.JSONName, "n\\u0061me")
				d.data += ":"
				d.quote(plans.JSONString, tc.raw)
				d.data += ","
				d.quote(plans.JSONName, "fresh")
				d.data += ":"
				d.quote(plans.JSONString, "gr\\u0065en")
				d.data += "}"
				var cuts []int
				for pos := d.spans[1].lo + 1; pos < d.spans[1].hi; pos++ {
					cuts = append(cuts, pos)
				}
				for _, breaks := range [][]int{nil, cuts} {
					f := dir.frame(t, "application/json", d.data, breaks)
					x := f.cuts(t)
					f.match(t, d, x)
					const issue = ragel.Invalid | ragel.Recovered
					for _, sibling := range []struct {
						index int
						text  string
					}{{0, "name"}, {3, "green"}} {
						i, text := sibling.index, sibling.text
						v := x.fields[i]
						if v.Status != 0 || v.Derived.View != ragel.JSONView || v.Derived.Transform&issue != 0 || v.Derived.Bytes != len(text) || v.Derived.Mask != ragel.BuildByteSetMask(text) {
							t.Errorf("child %d: expected %q, status %d view %d bytes %d transform %d", i, text, v.Status, v.Derived.View, v.Derived.Bytes, v.Derived.Transform)
						}
					}
					v := x.fields[1]
					if v.Scope != x.fields[0].Scope || v.Scope != x.fields[3].Scope {
						t.Fatal("string left its object")
					}
					if tc.bad {
						if x.status&ragel.Invalid == 0 || v.Derived.Transform&issue != issue {
							t.Errorf("malformed unit, chunked %v: message %d transform %d", breaks != nil, x.status, v.Derived.Transform)
						}
					} else if x.status != 0 || v.Status != 0 || v.Derived.View != ragel.JSONView || v.Derived.Transform&issue != 0 || v.Derived.Bytes != len(tc.text) || v.Derived.Mask != ragel.BuildByteSetMask(tc.text) {
						t.Errorf("valid spelling, chunked %v: status %d field %d view %d bytes %d want %d transform %d", breaks != nil, x.status, v.Status, v.Derived.View, v.Derived.Bytes, len(tc.text), v.Derived.Transform)
					}
				}
			})
		}
	}
}

// A high surrogate at field end cannot borrow a low surrogate from a
// sibling. Nor can either taint an independently valid pair afterwards.
func TestLegacyChildrenJSONSurrogateIsolation(t *testing.T) {
	d := legacyChildDoc{data: "["}
	for i, text := range []string{"\\ud83d", "\\udcd9", "\\uD83D\\uDCD9"} {
		if i > 0 {
			d.data += ","
		}
		d.quote(plans.JSONString, text)
	}
	d.data += "]"
	for _, dir := range legacyChildDirections() {
		t.Run(dir.name, func(t *testing.T) {
			f := dir.frame(t, "application/json", d.data, []int{d.spans[0].lo + 3, d.spans[1].lo + 2, d.spans[2].lo + 6})
			x := f.cuts(t)
			f.match(t, d, x)
			const bad = ragel.Invalid | ragel.Recovered
			for i := range 2 {
				if x.fields[i].Derived.Transform&bad != bad {
					t.Errorf("unpaired unit in child %d: transform %d", i, x.fields[i].Derived.Transform)
				}
			}
			last := x.fields[2].Derived
			if x.status&ragel.Invalid == 0 || last.Transform&bad != 0 || last.Bytes != 4 || last.Mask != ragel.BuildByteSetMask("📙") {
				t.Fatalf("message %d, final pair %d bytes transform %d", x.status, last.Bytes, last.Transform)
			}
		})
	}
}

func TestLegacyChildrenJSONKeyView(t *testing.T) {
	for _, tc := range []struct {
		name, spelling, decoded string
		bad                     bool
	}{
		{"quote", "a\\\"b", "a\"b", false},
		{"quote-hex", "a\\u0022b", "a\"b", false},
		{"two-quotes", "\\\"tea\\\"", "\"tea\"", false},
		{"pair", "茶\\ud83d\\udcd9", "茶📙", false},
		{"high", "\\ud83d", "", true},
		{"low", "\\udcd9", "", true},
	} {
		d := legacyChildDoc{data: "{"}
		d.quote(plans.JSONName, tc.spelling)
		d.data += ":"
		d.quote(plans.JSONString, "bl\\u0075e")
		d.data += ","
		d.quote(plans.JSONName, "fresh")
		d.data += ":"
		d.add(plans.JSONLiteral, "true")
		d.data += "}"
		for _, dir := range legacyChildDirections() {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				for _, breaks := range [][]int{nil, {d.spans[0].lo + 1, d.spans[0].hi - 1, d.spans[1].lo + 4}} {
					f := dir.frame(t, "application/json", d.data, breaks)
					x := f.cuts(t)
					f.match(t, d, x)
					key, val := x.fields[0], x.fields[1]
					const issue = ragel.Invalid | ragel.Recovered
					if key.Scope != val.Scope || key.Scope != x.fields[2].Scope || key.Scope != x.fields[3].Scope ||
						val.Status|x.fields[2].Status|x.fields[3].Status != 0 || val.Derived.View != ragel.JSONView ||
						val.Derived.Bytes != 4 || val.Derived.Mask != ragel.BuildByteSetMask("blue") {
						t.Fatal("key changed the value or its next sibling")
					}
					if tc.bad {
						if x.status&ragel.Invalid == 0 || key.Derived.Transform&issue != issue {
							t.Errorf("unpaired unit in key: status %d transform %d", x.status, key.Derived.Transform)
						}
					} else {
						if key.Derived.View != ragel.JSONView || key.Derived.Bytes != len(tc.decoded) || key.Derived.Mask != ragel.BuildByteSetMask(tc.decoded) {
							t.Errorf("key %q: view %d bytes %d, want %q", tc.spelling, key.Derived.View, key.Derived.Bytes, tc.decoded)
						}
						if x.status != 0 || key.Status != 0 || key.Derived.Transform&issue != 0 {
							t.Errorf("valid key, chunked %v: message %d field %d transform %d", breaks != nil, x.status, key.Status, key.Derived.Transform)
						}
					}
				}
			})
		}
	}
}
