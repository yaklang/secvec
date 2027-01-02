//go:build secvec_accuracy_wip

package secvec_tests

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"testing"
)

// There is one owner for a scalar source. Outside the entry point even
// helper functions must operate on typed facts. Examine uses, not just a
// denylist of familiar helper names.
func checkScalarSource(src []byte) error {
	f, err := parser.ParseFile(token.NewFileSet(), "projection.go", src, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	owners := 0
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		var arg string
		for _, p := range fn.Type.Params.List {
			if _, ok := p.Type.(*ast.ArrayType); ok {
				if fn.Name.Name != "project" || len(p.Names) != 1 || arg != "" {
					return errors.New("other input owner")
				}
				arg = p.Names[0].Name
			}
		}
		legal := map[*ast.Ident]bool{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && len(call.Args) > 0 {
				if v, ok := call.Args[0].(*ast.Ident); ok && v.Name == arg {
					switch fun := call.Fun.(type) {
					case *ast.Ident:
						if fun.Name == "len" && len(call.Args) == 1 {
							legal[v] = true
						}
					case *ast.SelectorExpr:
						if fun.Sel.Name == "FeedReduced" {
							legal[v] = true
							owners++
						}
					}
				}
			}
			if id, ok := n.(*ast.Ident); ok && id.Name == arg && !legal[id] {
				err = errors.New("raw access outside text cursor")
			}
			return err == nil
		})
		if err != nil {
			return err
		}
	}
	if owners != 1 {
		return errors.New("expected exactly one text cursor")
	}
	return nil
}

func TestScalarSourceOwnership(t *testing.T) {
	src, err := os.ReadFile("../http_scalar_flow.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkScalarSource(src); err != nil {
		t.Fatal(err)
	}
	for _, injected := range []string{"_ = raw[0]", "_ = raw[:2]", "b := raw; _ = b", "helper(raw)", "r.FeedReduced(raw,true,nil)"} {
		probe := "package secvec\nfunc project(raw []byte){r.FeedReduced(raw,true,nil);" + injected + "}"
		if checkScalarSource([]byte(probe)) == nil {
			t.Error("detector accepted a second owner", injected)
		}
	}
}
