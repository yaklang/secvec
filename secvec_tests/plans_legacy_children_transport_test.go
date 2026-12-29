package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// End the transport inside a multibyte scalar. The promised length remains
// unchanged. No following message is supplied until this stream reaches EOF.
func TestLegacyChildrenShortTransport(t *testing.T) {
	j := legacyChildDoc{data: "{"}
	j.quote(plans.JSONName, "done")
	j.data += ":"
	j.quote(plans.JSONString, "blue")
	j.data += ","
	j.quote(plans.JSONName, "more")
	j.data += ":"
	m := legacyChildDoc{data: "--iris\r\n"}
	m.partHeader("X-Label", "first")
	m.data += "\r\n"
	m.add(plans.PartData, "blue")
	m.data += "\r\n--iris\r\n"
	m.partHeader("X-Label", "second")
	m.data += "\r\n"
	for _, tc := range []struct {
		name, media string
		prefix      legacyChildDoc
		tail        string
		keep        int
		role        ragel.Role
	}{
		{"json", "application/json", j, "\"茶语\"}", 2, plans.JSONString},
		{"mime", legacyChildMIME, m, "茶语\r\n--iris--\r\n", 1, plans.PartData},
	} {
		for _, dir := range legacyChildDirections() {
			for _, mode := range []string{"fixed", "chunked"} {
				t.Run(dir.name+"/"+tc.name+"/"+mode, func(t *testing.T) {
					prefix := len(tc.prefix.data)
					var breaks []int
					if mode == "chunked" {
						breaks = []int{tc.prefix.spans[1].lo + 1, prefix - 1}
					}
					f := dir.frame(t, tc.media, tc.prefix.data+tc.tail, breaks)
					limit := prefix + tc.keep
					f.wire = f.wire[:f.pos[limit]-f.base]
					f.pos = f.pos[:limit+1]
					var c ragel.MachineCursor
					want := f.read(t, &c, "")
					if want.status&ragel.Partial == 0 {
						t.Errorf("short transport reported status %d", want.status)
					}
					good := f.outside(t, want, f.pos[prefix], f.pos[limit]+1)
					f.match(t, tc.prefix, good)
					for _, v := range want.fields {
						if v.RawStart >= f.pos[prefix] && v.Role != tc.role {
							t.Fatalf("partial child acquired role %d", v.Role)
						}
					}
					for cut := 0; cut <= len(f.wire); cut++ {
						if got := f.read(t, &c, "", cut, cut); !reflect.DeepEqual(got, want) {
							t.Fatalf("child commit changed at transport cut %d", cut)
						}
					}
					// A fresh record at the new origin must not finish the abandoned
					// scalar or inherit its container, pending delimiter or byte debt.
					const body = "[false]"
					next := dir.frame(t, "application/json", body, nil)
					next.base += len(f.wire)
					for i := range next.pos {
						next.pos[i] += len(f.wire)
					}
					got := next.read(t, &c, "", len(next.wire)-1)
					if got.status != 0 || len(got.fields) != 1 || got.fields[0].Role != plans.JSONLiteral || got.fields[0].Scope.Depth != 1 ||
						got.fields[0].RawStart != next.pos[1] || got.fields[0].RawEnd != next.pos[6] {
						t.Fatalf("fresh record status %d children %d", got.status, len(got.fields))
					}
				})
			}
		}
	}
}

func TestLegacyChildrenJSONChunkEdges(t *testing.T) {
	d := legacyChildDoc{data: "{"}
	d.quote(plans.JSONName, "")
	d.data += ":"
	d.quote(plans.JSONString, "")
	d.data += ","
	d.quote(plans.JSONName, "读")
	d.data += ":"
	d.quote(plans.JSONString, "蓝")
	d.data += ","
	d.quote(plans.JSONName, "num")
	d.data += ":"
	d.add(plans.JSONLiteral, "123")
	d.data += "}"
	for _, dir := range legacyChildDirections() {
		t.Run(dir.name+"/outside", func(t *testing.T) {
			// Framing on either side of a token is not a gap within it.
			var breaks []int
			for _, v := range d.spans[2:] {
				breaks = append(breaks, v.lo, v.hi)
			}
			f := dir.frame(t, "application/json", d.data, breaks)
			x := f.cuts(t)
			f.match(t, d, x)
			if x.status != 0 {
				t.Fatal("aligned chunks", x.status)
			}
		})
		t.Run(dir.name+"/empty", func(t *testing.T) {
			f := dir.frame(t, "application/json", d.data, []int{d.spans[0].lo, d.spans[1].lo})
			x := f.cuts(t)
			if x.status != 0 || len(x.fields) != len(d.spans) {
				t.Fatalf("status %d children %d", x.status, len(x.fields))
			}
			for i, w := range d.spans[:2] {
				v := x.fields[i]
				// A zero-width token has two adjacent physical edges across a
				// gap. Neither its span nor its byte set may include metadata.
				left, right := f.pos[w.lo-1]+1, f.pos[w.lo]
				if v.Role != w.role || v.Raw.Bytes != 0 || v.Raw.Mask != ragel.BuildByteSetMask("") || v.RawStart != v.RawEnd ||
					v.RawStart != left && v.RawStart != right {
					t.Fatalf("empty child %d [%d,%d), adjacent edges %d and %d", i, v.RawStart, v.RawEnd, left, right)
				}
			}
			f.match(t, legacyChildDoc{d.data, d.spans[2:]}, legacyChildTrace{fields: x.fields[2:]})
		})
	}
}
