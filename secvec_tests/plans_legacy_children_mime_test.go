package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/plans"
)

func (d *legacyChildDoc) partHeader(name, value string) {
	d.add(plans.PartName, name)
	d.data += ":"
	if len(value) > 0 {
		d.data += " "
	}
	d.add(plans.PartHeader, value)
	d.data += "\r\n"
}

const legacyChildMIME = "multipart/form-data; boundary=iris"
const legacyChildQuotedMIME = "multipart/mixed; note=\"mint; tea\"; BOUNDARY = \"iris\""

func TestLegacyChildrenMIMEScopes(t *testing.T) {
	d := legacyChildDoc{data: "--iris\r\n"}
	d.partHeader("Content-Disposition", "form-data; name=\"label\"")
	d.partHeader("X-Note", "青色")
	d.partHeader("X-Note", "blue: sky")
	d.data += "\r\n"
	d.add(plans.PartData, "青色")
	d.data += "\r\n--iris\r\n"
	d.partHeader("Content-Disposition", "form-data; name=\"label\"")
	d.partHeader("X-Note", "blue: sky")
	d.data += "\r\n"
	d.add(plans.PartData, "blue: sky")
	d.data += "\r\n--iris--\r\n"
	// Split a header name, a quoted parameter, a multibyte header value,
	// payload data and both kinds of actual delimiter.
	s := d.spans
	breaks := []int{3, s[0].lo + 7, s[1].hi - 3, s[3].lo + 1, s[6].lo + 2, s[6].hi + 4, s[8].lo + 6, s[11].lo + 4, len(d.data) - 3}
	for _, dir := range legacyChildDirections() {
		for _, tc := range []struct {
			name, media string
			breaks      []int
		}{{"fixed", legacyChildMIME, nil}, {"chunked", legacyChildQuotedMIME, breaks}} {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				f := dir.frame(t, tc.media, d.data, tc.breaks)
				x := f.cuts(t)
				f.match(t, d, x)
				if x.status != 0 {
					t.Fatal("complete multipart", x.status)
				}
				first, second := x.fields[6].Scope, x.fields[11].Scope
				if first.ID == 0 || second.ID == 0 || first.ID == second.ID || first.Parent != second.Parent {
					t.Fatalf("physical parts %+v and %+v", first, second)
				}
				for i, v := range x.fields {
					if i <= 6 && v.Scope != first || i > 6 && v.Scope != second {
						t.Fatalf("field %d assigned to unrelated part %+v", i, v.Scope)
					}
				}
			})
		}
	}
}

func TestLegacyChildrenMIMEEmpty(t *testing.T) {
	for _, dir := range legacyChildDirections() {
		for _, name := range []string{"empty-header", "empty-data", "no-headers"} {
			t.Run(dir.name+"/"+name, func(t *testing.T) {
				d := legacyChildDoc{data: "--iris\r\n"}
				if name == "empty-header" {
					d.partHeader("X-Label", "")
				}
				if name == "empty-data" {
					d.partHeader("X-Label", "one")
				}
				d.data += "\r\n"
				data := "one"
				if name == "empty-data" {
					data = ""
				}
				d.add(plans.PartData, data)
				d.data += "\r\n--iris\r\n\r\n"
				d.add(plans.PartData, "two")
				d.data += "\r\n--iris--\r\n"
				f := dir.frame(t, legacyChildMIME, d.data, nil)
				x := f.cuts(t)
				f.match(t, d, x)
				if x.status != 0 {
					t.Fatal("empty member", x.status)
				}
				a, b := x.fields[len(x.fields)-2], x.fields[len(x.fields)-1]
				if a.Scope.ID == b.Scope.ID || a.Scope.ID == 0 || b.Scope.ID == 0 {
					t.Fatal("collapsed adjacent parts")
				}
			})
		}
	}
}

func TestLegacyChildrenMIMEPrefix(t *testing.T) {
	for _, tc := range []struct{ name, line string }{
		{"longer", "--irisbloom"}, {"case", "--IRIS"}, {"shorter", "--iri"},
		{"embedded", "seeds --iris"}, {"one-dash", "--iris-petal"},
	} {
		for _, dir := range legacyChildDirections() {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				d := legacyChildDoc{data: "--iris\r\n\r\n"}
				d.add(plans.PartData, "茶\r\n"+tc.line+"\r\ngreen")
				d.data += "\r\n--iris\r\n\r\n"
				d.add(plans.PartData, "mint")
				d.data += "\r\n--iris--\r\n"
				at := d.spans[0].lo + len("茶\r\n")
				// Both a rejected prefix and a real delimiter cross chunk metadata.
				for _, cuts := range [][]int{nil, {1, d.spans[0].lo + 1, at + 2, at + len(tc.line) - 1, d.spans[0].hi + 1, d.spans[0].hi + 7, d.spans[1].lo + 1, len(d.data) - 4}} {
					f := dir.frame(t, legacyChildMIME, d.data, cuts)
					x := f.cuts(t)
					f.match(t, d, x)
					if x.status != 0 {
						t.Fatalf("ordinary part data, breaks %v status %d", cuts, x.status)
					}
				}
			})
		}
	}
}
