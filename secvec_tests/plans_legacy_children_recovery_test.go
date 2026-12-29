package secvec_tests

import (
	"encoding/json"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestLegacyChildrenJSONEscapeNeighbors(t *testing.T) {
	for _, tc := range []struct{ name, spelling, decoded string }{
		{"plain", "tea", "tea"},
		{"one-quote", "a\\\"b", "a\"b"},
		{"two-quotes", "\\\"tea\\\"", "\"tea\""},
		{"hex-quote", "a\\u0022b", "a\"b"},
		{"one-backslash", "a\\\\b", "a\\b"},
		{"two-backslashes", "a\\\\b\\\\c", "a\\b\\c"},
		{"slash", "a\\/b", "a/b"},
		{"unicode-only", "茶蓝色", "茶蓝色"},
		{"quote-and-backslash", "a\\\"b\\\\c", "a\"b\\c"},
	} {
		d := legacyChildDoc{data: "["}
		d.quote(plans.JSONString, tc.spelling)
		d.data += ","
		d.add(plans.JSONLiteral, "17")
		d.data += "]"
		if !json.Valid([]byte(d.data)) {
			t.Fatal("invalid fixture", tc.name)
		}
		for _, dir := range legacyChildDirections() {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				f := dir.frame(t, "application/json", d.data, nil)
				x := f.cuts(t)
				f.match(t, d, x)
				v := x.fields[0]
				if tc.spelling != tc.decoded && (v.Derived.View != ragel.JSONView || v.Derived.Bytes != len(tc.decoded) || v.Derived.Mask != ragel.BuildByteSetMask(tc.decoded)) {
					t.Errorf("wrong decoded text: view %d bytes %d want %d", v.Derived.View, v.Derived.Bytes, len(tc.decoded))
				}
				if x.status != 0 || v.Status != 0 || x.fields[1].Status != 0 || v.Derived.Transform&(ragel.Invalid|ragel.Recovered) != 0 {
					t.Errorf("valid JSON: status %d invalid=%v recovered=%v field=%d transform=%d next=%d",
						x.status, x.status&ragel.Invalid != 0, x.status&ragel.Recovered != 0, v.Status, v.Derived.Transform, x.fields[1].Status)
				}
			})
		}
	}
}

// Only the damaged interval can contain provisional output. A field may
// neither span it into the next sibling nor absorb an earlier committed one.
func (f legacyChildFrame) outside(t *testing.T, x legacyChildTrace, lo, hi int) legacyChildTrace {
	t.Helper()
	var intact legacyChildTrace
	for _, v := range x.fields {
		switch {
		case v.RawEnd <= lo || v.RawStart >= hi:
			intact.fields = append(intact.fields, v)
		case v.RawStart < lo || v.RawEnd > hi:
			t.Fatalf("role %d [%d,%d) straddled damaged region [%d,%d)", v.Role, v.RawStart, v.RawEnd, lo, hi)
		}
	}
	return intact
}

func TestLegacyChildrenJSONLocalRecovery(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"number", "01"}, {"escape", "\"a\\z\""}, {"short-escape", "\"a\\u0\""}, {"extra-comma", "[1,]"},
	} {
		d := legacyChildDoc{data: "{"}
		d.quote(plans.JSONName, "a")
		d.data += ":"
		d.quote(plans.JSONString, "绿")
		d.data += ","
		d.quote(plans.JSONName, "item")
		d.data += ":"
		bad := len(d.data)
		d.data += tc.value
		end := len(d.data)
		d.data += ","
		d.quote(plans.JSONName, "item")
		d.data += ":"
		d.add(plans.JSONLiteral, "false")
		d.data += "}"
		if json.Valid([]byte(d.data)) {
			t.Fatal("unexpectedly valid fixture", tc.name)
		}
		for _, dir := range legacyChildDirections() {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				for _, breaks := range [][]int{nil, {bad + 1, end + 1, d.spans[4].lo + 2}} {
					f := dir.frame(t, "application/json", d.data, breaks)
					x := f.cuts(t)
					if x.status&ragel.Invalid == 0 {
						t.Errorf("lost syntax error, chunked %v status %d", breaks != nil, x.status)
					}
					y := f.outside(t, x, f.pos[bad], f.pos[end-1]+1)
					f.match(t, d, y)
					for i, v := range y.fields {
						if v.Scope != y.fields[0].Scope || v.Status&(ragel.Invalid|ragel.Recovered) != 0 {
							t.Errorf("healthy child %d scope %+v status %d", i, v.Scope, v.Status)
						}
					}
				}
			})
		}
	}
}

func TestLegacyChildrenJSONTruncated(t *testing.T) {
	for _, tc := range []struct{ name, tail string }{
		{"array", "[1,2"}, {"open-string", "\"茶"}, {"escape", "\"blue\\"}, {"high-surrogate", "\"\\uD83D"}, {"pair", "\"\\uD83D\\uDC"},
	} {
		d := legacyChildDoc{data: "{"}
		d.quote(plans.JSONName, "ready")
		d.data += ":"
		d.add(plans.JSONLiteral, "true")
		d.data += ","
		d.quote(plans.JSONName, "later")
		d.data += ":"
		at := len(d.data)
		d.data += tc.tail
		for _, dir := range legacyChildDirections() {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				for _, breaks := range [][]int{nil, {at + 1, len(d.data) - 1}} {
					f := dir.frame(t, "application/json", d.data, breaks)
					x := f.cuts(t)
					if x.status&ragel.Partial == 0 {
						t.Errorf("incomplete JSON status %d, chunked %v", x.status, breaks != nil)
					}
					earlier := f.outside(t, x, f.pos[at], f.pos[len(d.data)]+1)
					f.match(t, d, earlier)
				}
			})
		}
	}
}

func TestLegacyChildrenMIMETruncated(t *testing.T) {
	for _, dir := range legacyChildDirections() {
		for _, tc := range []struct{ name, tail string }{
			{"data", "青色"}, {"short-marker", "青色\r\n--ir"}, {"longer-marker", "青色\r\n--irisleaf"},
		} {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				d := legacyChildDoc{data: "--iris\r\n"}
				d.partHeader("X-Label", "first")
				d.data += "\r\n"
				d.add(plans.PartData, "complete")
				d.data += "\r\n--iris\r\n"
				d.partHeader("X-Label", "second")
				d.data += "\r\n"
				d.add(plans.PartData, tc.tail)
				for _, breaks := range [][]int{nil, {d.spans[2].lo + 3, d.spans[5].lo + 1, len(d.data) - 1}} {
					f := dir.frame(t, legacyChildMIME, d.data, breaks)
					x := f.cuts(t)
					if x.status&ragel.Partial == 0 {
						t.Errorf("missing closing delimiter, status %d", x.status)
					}
					f.match(t, d, x)
					if x.fields[2].Scope.ID == x.fields[5].Scope.ID {
						t.Fatal("truncated field merged into complete part")
					}
				}
			})
		}
	}
}

func TestLegacyChildrenMIMEHeaderRecovery(t *testing.T) {
	d := legacyChildDoc{data: "--iris\r\n"}
	d.partHeader("X-Note", "first")
	bad := len(d.data)
	d.data += "Unfinished label\r\n"
	end := len(d.data)
	d.partHeader("X-Note", "second")
	d.data += "\r\n"
	d.add(plans.PartData, "green")
	d.data += "\r\n--iris\r\n\r\n"
	d.add(plans.PartData, "next")
	d.data += "\r\n--iris--\r\n"
	for _, dir := range legacyChildDirections() {
		t.Run(dir.name, func(t *testing.T) {
			for _, breaks := range [][]int{nil, {bad + 3, end - 1, d.spans[4].lo + 1}} {
				f := dir.frame(t, legacyChildMIME, d.data, breaks)
				x := f.cuts(t)
				if x.status&ragel.Invalid == 0 {
					t.Errorf("missing local issue, status %d", x.status)
				}
				y := f.outside(t, x, f.pos[bad], f.pos[end-1]+1)
				f.match(t, d, y)
				if y.fields[0].Scope != y.fields[4].Scope || y.fields[4].Scope == y.fields[5].Scope {
					t.Fatal("recovery changed part ownership")
				}
			}
		})
	}
}
