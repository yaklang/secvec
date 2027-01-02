//go:build minirehs_regions

package secvec_tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type coveragePatchKey struct{ test, carrier, field string }

// Read identifiers and field ownership from the local control table.
// Its detector, decision fixtures and model are not part of these tests.
func coveragePatchKeys(t *testing.T) map[string]coveragePatchKey {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "business_history_test.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]coveragePatchKey{}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "TestFeatureBusinessPatchControls" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			array, ok := lit.Type.(*ast.ArrayType)
			if !ok {
				return true
			}
			typ, ok := array.Elt.(*ast.Ident)
			if !ok || typ.Name != "patch" {
				return true
			}
			for _, elt := range lit.Elts {
				row, ok := elt.(*ast.CompositeLit)
				if !ok || len(row.Elts) != 7 {
					t.Fatal("unexpected business patch table shape")
				}
				var parts [6]string
				for _, i := range []int{0, 1, 2, 4, 5} {
					s, ok := row.Elts[i].(*ast.BasicLit)
					if !ok || s.Kind != token.STRING {
						t.Fatal("patch identifier is not a literal")
					}
					v, err := strconv.Unquote(s.Value)
					if err != nil || v == "" {
						t.Fatal("invalid patch identifier")
					}
					parts[i] = v
				}
				key := parts[0] + "/" + parts[2]
				if _, exists := ids[key]; exists {
					t.Fatalf("duplicate local patch identifier %s", key)
				}
				ids[key] = coveragePatchKey{parts[1], parts[4], parts[5]}
			}
			return false
		})
	}
	return ids
}

type coverageControl struct {
	id, carrier, path, key, spelling, decoded string
}

// Independent adjacent cases preserve the field responsibility of the
// original benign controls. Within each case, both neighboring fields
// carry the same literal. A value search cannot identify the middle one.
var coverageControls = []coverageControl{
	{"82fe772/calendar", "query", "/calendar/2027/01/02", "view", "weekly", "weekly"},
	{"82fe772/directory", "query", "/docs/fruit/index.html", "lang", "fr-CA", "fr-CA"},
	{"98a23fe/spaces", "query", "/catalog", "caption", "green%20tea", "green tea"},
	{"98a23fe/form-delimiters", "form", "", "caption", "tea%26cup%3Dmint", "tea&cup=mint"},
	{"5c45124/icon", "json", "", "icon", "https://assets.example.test/icons/pear.png", "https://assets.example.test/icons/pear.png"},
	{"5c45124/image", "query", "/gallery", "image", "assets/mint.jpg", "assets/mint.jpg"},
	{"c4df1e5/thumbnail", "json", "", "caption", "青梅", "青梅"},
	{"4f36b1a/handler", "query", "/upload/handler", "display", "badge.png", "badge.png"},
	{"4f36b1a/progress", "query", "/upload/status", "name", "menu.txt", "menu.txt"},
	{"1a1f241/document", "json", "", "title", "Chapter 3, Reading", "Chapter 3, Reading"},
	{"8212bb0/measurement", "form", "", "amount", "320.25", "320.25"},
	{"b255751/theme", "cookie", "", "theme", "spring", "spring"},
	{"bf3760d/formula", "json", "", "note", "price(tax(unit))", "price(tax(unit))"},
	{"f15dc16/number", "form", "", "item", "4096", "4096"},
}

func TestCoverageInventoryPatchReferences(t *testing.T) {
	keys := coveragePatchKeys(t)
	cases := coverageRows(t, "cases", coverageCaseHeader)
	links := map[string]int{}
	for _, r := range cases {
		if strings.Contains(","+r[5]+",", ",business,") && strings.Contains(","+r[5]+",", ",neighbor,") {
			links[r[1]]++
		}
	}
	if len(keys) != 14 {
		t.Fatalf("expected 14 local patch identifiers, got %d", len(keys))
	}
	for _, tc := range coverageControls {
		old, ok := keys[tc.id]
		if !ok || links[old.test] != 1 || old.carrier != tc.carrier || old.field != tc.key {
			t.Errorf("missing matching assertion, carrier or field for %s in %s", tc.id, old.test)
		}
		delete(keys, tc.id)
	}
	if len(keys) != 0 {
		t.Errorf("unpaired local patch identifiers %v", keys)
	}
}

// These cases have an independent oracle for the original byte interval,
// decoded alphabet and field order. Decoding must not introduce a new pair.
func TestCoverageHTTPBusinessNeighbors(t *testing.T) {
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Paths: true, Components: &ragel.JSONComponents{
		Plan: vecplan.View(ragel.JSONView), Key: jsonKey, String: jsonString,
	}})
	if err != nil {
		t.Fatal(err)
	}
	var ws sv.FlowWorkspace
	// Exercise both fields of the thumbnail regression. The original
	// selected field was the caption. Its sibling is a separate control.
	controls := append(coverageControls, coverageControl{"c4df1e5/thumbnail-sibling", "json", "", "thumbnail", "/gallery/plum.webp", "/gallery/plum.webp"})
	for _, tc := range controls {
		t.Run(tc.id, func(t *testing.T) {
			var wire string
			var a, b int
			var raw, decoded [4]uint64
			var width int
			var code float32
			switch tc.carrier {
			case "json":
				left := "{\"left\":\"" + tc.spelling + "\",\"" + tc.key + "\":\""
				body := left + tc.spelling + "\",\"right\":\"" + tc.spelling + "\"}"
				r := readJSON(t, p, body, len(left)+1)
				if len(r.fields) != 6 || r.fields[2].Role != jsonKey || r.fields[3].Role != jsonString || body[r.fields[2].RawStart-base:r.fields[2].RawEnd-base] != tc.key {
					t.Fatalf("neighbor lost its JSON role, fields=%d", len(r.fields))
				}
				f := r.fields[3]
				a, b = f.RawStart-base-len(left), f.RawEnd-base-len(left)
				raw, decoded, width = f.Raw.Mask, f.Derived.Mask, f.Derived.Bytes
				wire = post("application/json", body)
				code = .6
			case "form", "query", "cookie":
				sep := "&"
				if tc.carrier == "cookie" {
					sep = "; "
				}
				left := "left=" + tc.spelling + sep + tc.key + "="
				body := left + tc.spelling + sep + "right=" + tc.spelling
				var nameRole, valueRole ragel.Role
				var prefix string
				switch tc.carrier {
				case "query":
					prefix = "GET " + tc.path + "?"
					wire = prefix + body + " HTTP/1.1\r\n\r\n"
					nameRole, valueRole, code = plans.QueryName, plans.QueryValue, .4
				case "cookie":
					prefix = "GET / HTTP/1.1\r\nCookie: "
					wire = prefix + body + "\r\n\r\n"
					nameRole, valueRole, code = plans.CookieName, plans.CookieValue, 1
				case "form":
					wire = post(formType, body)
					prefix = wire[:len(wire)-len(body)]
					nameRole, valueRole, code = plans.FormName, plans.FormValue, .6
				}
				m := checkFrame(t, plans.Request(), wire)
				fields := m.only(nameRole, valueRole)
				if m.status != 0 || len(fields) != 6 || fields[2].Role != nameRole || fields[3].Role != valueRole || wire[fields[2].RawStart-base:fields[2].RawEnd-base] != tc.key {
					t.Fatalf("neighbor lost its parameter role, fields=%d", len(fields))
				}
				f := fields[3]
				off := base + len(prefix) + len(left)
				a, b = f.RawStart-off, f.RawEnd-off
				raw, decoded, width = f.Raw.Mask, f.Derived.Mask, f.Derived.Bytes
			default:
				t.Fatalf("unhandled carrier %s", tc.carrier)
			}
			if a != 0 || b != len(tc.spelling) || width != len(tc.decoded) || raw != coverageAlphabet(tc.spelling) || decoded != coverageAlphabet(tc.decoded) {
				t.Errorf("neighbor changed the middle occurrence, relative span=[%d,%d) decoded=%d", a, b, width)
			}
			fresh := coverageDissect(t, new(sv.FlowWorkspace), wire, "")
			hot := coverageDissect(t, &ws, wire, "")
			if len(hot.Fields) != len(fresh.Fields) || hot.Flow != fresh.Flow {
				t.Fatal("neighbor changed after workspace reuse")
			}
			found := 0
			for i, slot := range hot.Fields {
				if slot != fresh.Fields[i] {
					t.Fatalf("reused neighbor differs in field %d", i)
				}
				if slot.Field[sv.Dim2xParamLocCode] != code {
					continue
				}
				found++
				if slot.Value != tc.spelling && slot.Value != tc.decoded {
					t.Errorf("unrelated field in neighbor location at %d", i)
				}
			}
			if found != 3 {
				t.Errorf("expected three neighboring values at the same location, got %d", found)
			}
		})
	}
}

func TestCoverageJSONAdjacentCaption(t *testing.T) {
	const label = "青梅"
	const start = "{\"thumbnail\":\"/gallery/plum.webp\",\"caption\":\""
	const doc = start + label + "\",\"alt\":\"" + label + "\"}"
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{Paths: true, Components: &ragel.JSONComponents{
		Plan: vecplan.View(ragel.JSONView), Key: jsonKey, String: jsonString,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for cut := len(start); cut <= len(start)+len(label); cut++ {
		x := readJSON(t, p, doc, cut)
		if len(x.fields) != 6 {
			t.Fatalf("missing caption sibling at split %d", cut)
		}
		c := x.fields[3]
		if c.RawStart != base+len(start) || c.RawEnd != base+len(start)+len(label) || c.Derived.Mask != coverageAlphabet(label) ||
			c.Role != jsonString || x.fields[5].RawStart <= c.RawEnd || x.fields[1].RawEnd >= c.RawStart {
			t.Errorf("caption aliased the thumbnail or equal adjacent string at %d", cut)
		}
		found := 0
		for _, e := range x.tokens {
			if e.Kind == ragel.JSONStringValue && e.Start+1 == c.RawStart {
				found++
				if e.Name.Start < base || e.Name.End < e.Name.Start || e.Name.End > e.Start || doc[e.Name.Start-base:e.Name.End-base] != "caption" {
					t.Errorf("caption did not retain its direct member at %d", cut)
				}
			}
		}
		if found != 1 {
			t.Errorf("caption projected %d times at %d", found, cut)
		}
	}
}
