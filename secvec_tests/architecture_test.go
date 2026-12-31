//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/yaklang/secvec"

type sourceAudit struct {
	violations []string
	rescans    map[string]int
}

// Match import identities even if local names change. This deliberately
// measures build dependencies and explicit capabilities, not executions.
func (a *sourceAudit) inspect(t *testing.T, pkg, file string, src any) []string {
	t.Helper()
	set := token.NewFileSet()
	f, err := parser.ParseFile(set, file, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	report := func(n ast.Node, reason string) {
		a.violations = append(a.violations, fmt.Sprintf("%s %s", set.Position(n.Pos()), reason))
	}
	var imports []string
	aliases := map[string]string{}
	isProject := pkg == module+"/projector" || strings.HasPrefix(pkg, module+"/projector/")
	isVec := pkg == module+"/vecplan" || strings.HasPrefix(pkg, module+"/vecplan/")
	isPlan := pkg == module+"/plans" || strings.HasPrefix(pkg, module+"/plans/")
	for _, im := range f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		id := path.Base(p)
		if im.Name != nil {
			id = im.Name.Name
		}
		aliases[id] = p
		local := p == module || strings.HasPrefix(p, module+"/")
		switch {
		case strings.Contains("/"+p+"/", "/internal/wire/"):
			report(im, "wire dependency")
		case isVec && (p == module || p == module+"/plans" || strings.HasPrefix(p, module+"/plans/")):
			report(im, "vecplan depends on protocol or detector")
		case isPlan && p == module:
			report(im, "plan depends on detector")
		case isPlan && p == module+"/vecplan" && id == ".":
			report(im, "implicit text entry")
		case local:
			imports = append(imports, p)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.SelectorExpr:
			ident, _ := v.X.(*ast.Ident)
			var p string
			if ident != nil {
				p = aliases[ident.Name]
			}
			switch {
			case v.Sel.Name == "EvalOn":
				report(v, "deferred evaluation of an existing field")
			case isProject && forbiddenProjectionMethod(v.Sel.Name):
				report(v, "projection accessed a parser, byte source or matching operation")
			case v.Sel.Name == "ActionBuffer", v.Sel.Name == "MarkCleanComplete":
				report(v, "retired raw field access or incomplete projection override")
			case v.Sel.Name == "RescanViews", v.Sel.Name == "BeginOutput", v.Sel.Name == "ActivateOutput", v.Sel.Name == "BeginNormalized":
				if a.rescans == nil {
					a.rescans = map[string]int{}
				}
				a.rescans[file]++
			case isPlan && p == module+"/vecplan" && v.Sel.Name == "Payload":
				report(v, "standalone payload re-entry from framing")
			case p == "github.com/yaklang/minirehs/ragel" && v.Sel.Name == "RegionVisitor":
				report(v, "raw region callback")
			case (isPlan || isVec) && p == "github.com/yaklang/minirehs/ragel" && (v.Sel.Name == "RegionScanner" || v.Sel.Name == "Scratch"):
				report(v, "mutable scan state in declarations")
			}
		case *ast.CallExpr:
			// .Raw is a ViewFacts value and .Bytes is its integer width.
			// Calling a source accessor is a separate capability.
			if sel, ok := v.Fun.(*ast.SelectorExpr); isProject && ok && (sel.Sel.Name == "Raw" || sel.Sel.Name == "Bytes") {
				report(sel, "projection requested source material")
			}
		case *ast.ArrayType:
			if name, ok := v.Elt.(*ast.Ident); ok && isProject && v.Len == nil && (name.Name == "byte" || name.Name == "uint8") {
				report(v, "borrowed bytes in projection")
			}
		case *ast.FuncDecl:
			switch v.Name.Name {
			case "isZeroSyntaxCleanASCII", "hashFieldBuffer", "MarkCleanComplete", "scalarGenericProduct", "selectionFacts", "hasMixedNonHexBase64":
				report(v, "retired field reader")
			}
			if v.Name.Name == "consume" && v.Recv != nil {
				ast.Inspect(v.Recv, func(x ast.Node) bool {
					if id, ok := x.(*ast.Ident); ok && id.Name == "HTTPRegionWorkspace" {
						report(v, "retired HTTP consumer")
					}
					return true
				})
			}
		}
		return true
	})
	return imports
}

func TestFeatureBoundaryRejectsReentry(t *testing.T) {
	// Test the gate itself without introducing a production callback,
	// compiling a nonexistent API, or writing any file.
	cases := []struct {
		pkg, src    string
		bad, replay int
	}{
		{"", "package probe\nfunc field(){ _=out.ActionBuffer }", 1, 0},
		{"/projector", "package probe\nfunc field(){ row.MarkCleanComplete() }", 1, 0},
		{"", "package probe\nfunc scalarGenericProduct() {}", 1, 0},
		{"/projector", "package probe\nfunc (f *facts) project(){method:=f.raw.Read;func(){_=method()}()}", 1, 0},
		{"/projector", "package probe\ntype view struct { raw []byte }; func (v *view) via(){_=func()byte{return v.raw[0]}}", 1, 0},
		{"/projector", "package probe\nfunc project(){m:=r.Match; _=func(){m();m()}}", 1, 0},
		{"", "package probe\nfunc consume(){fn:=x.EvalOn;_=func(){fn()}}", 1, 0},
		{"/plans", "package probe\nimport alias \"github.com/yaklang/secvec/vecplan\"\nvar ref=alias.Payload", 1, 0},
		{"/plans", "package probe\nimport alias \"github.com/yaklang/secvec/vecplan\"\nvar ref=alias.AnyText", 0, 0},
		{"/vecplan", "package probe\nimport _ \"github.com/yaklang/secvec/plans/cookie\"", 1, 0},
		{"/internal/adapter", "package probe\nimport _ \"github.com/yaklang/secvec/internal/wire/part\"", 1, 0},
		{"", "package probe\nfunc (x *HTTPRegionWorkspace) consume(){}", 1, 0},
		{"", "package probe\nfunc field(){ _=out.RescanViews() }", 0, 1},
		{"", "package probe\nfunc field(){ _=out.Facts() }", 0, 0},
		{"", "package probe\nfunc field(){ _=rule.BeginOutput }", 0, 1},
		{"", "package probe\nfunc field(){ _=x.ActivateOutput(out) }", 0, 1},
		{"/internal/adapter", "package probe\nfunc field(){ _=x.BeginNormalized(raw,scratch) }", 0, 1},
		{"", "package probe\nfunc field(){ _=grammar.SymbolActivation(out.Facts()) }", 0, 0},
	}
	for i, c := range cases {
		var a sourceAudit
		a.inspect(t, module+c.pkg, "example.go", c.src)
		if len(a.violations) != c.bad || a.rescans["example.go"] != c.replay {
			t.Fatalf("fixture %d violations=%v rescans=%v", i, a.violations, a.rescans)
		}
	}
}

func TestFeatureProductionBoundary(t *testing.T) {
	ctx := build.Default
	ctx.BuildTags = append([]string{"minirehs_regions"}, ctx.BuildTags...)
	seen := map[string]bool{}
	var a sourceAudit
	var walk func(string)
	walk = func(pkg string) {
		if seen[pkg] {
			return
		}
		seen[pkg] = true
		dir := filepath.Join("..", filepath.FromSlash(strings.TrimPrefix(pkg, module)))
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range files {
			name := ent.Name()
			if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			ok, err := ctx.MatchFile(dir, name)
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				continue
			}
			for _, dep := range a.inspect(t, pkg, filepath.Join(dir, name), nil) {
				walk(dep)
			}
		}
	}
	walk(module)
	for _, p := range []string{module + "/plans", module + "/vecplan", module + "/projector"} {
		if !seen[p] {
			t.Errorf("production import graph does not reach %s", p)
		}
	}
	for _, v := range a.violations {
		t.Error(v)
	}
	t.Run("committed-field-reads", func(t *testing.T) {
		var sites []string
		total := 0
		for file, n := range a.rescans {
			total += n
			sites = append(sites, fmt.Sprintf("%s=%d", file, n))
		}
		sort.Strings(sites)
		if total != 0 {
			t.Errorf("production still builds %d explicit byte-rescan handles in %d files (static sites, not runtime counts): %s", total, len(sites), strings.Join(sites, ", "))
		}
	})
}

func forbiddenProjectionMethod(name string) bool {
	switch name {
	case "Reader", "Read", "Open", "ReadView", "ReadDerived", "RawBytesView", "Feed", "FeedChunk", "Scan", "Match", "Find", "Index", "IndexByte", "Contains", "Parse", "Decode", "DecodeString", "Scratch", "FlowOutput", "RegionOutput", "RegionScanner", "FlowCursor", "MachineCursor", "GrammarStream", "ReduceField", "ActionBuffer", "ExtentMaterial":
		return true
	}
	return false
}
