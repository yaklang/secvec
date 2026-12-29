package secvec_tests

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Walk the computation underneath the detached result, not the acquisition
// code. An unreviewed call must fail closed, including through a local helper.
// RoleComplexity is the StreamStats arithmetic reduction in Minirehs.
func detachedContentBoundary(files map[string]any) error {
	fset := token.NewFileSet()
	funcs := map[string]*ast.FuncDecl{}
	for file, src := range files {
		tree, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, node := range tree.Decls {
			f, ok := node.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := f.Name.Name
			if f.Recv != nil {
				receiver := f.Recv.List[0].Type
				if ptr, ok := receiver.(*ast.StarExpr); ok {
					receiver = ptr.X
				}
				id, ok := receiver.(*ast.Ident)
				if !ok {
					continue
				}
				name = id.Name + "." + name
			}
			funcs[name] = f
		}
	}
	queue := []string{"ContentObservation.Vector", "ContentObservation.Views"}
	seen := map[string]bool{}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		f := funcs[name]
		if f == nil || f.Body == nil {
			return fmt.Errorf("unaudited projection dependency %s", name)
		}
		var violation error
		ast.Inspect(f.Body, func(n ast.Node) bool {
			if violation != nil {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				switch fn.Name {
				case "len", "copy", "min", "max", "float32", "float64", "int":
				default:
					queue = append(queue, fn.Name)
				}
			case *ast.SelectorExpr:
				id, _ := fn.X.(*ast.Ident)
				if id != nil {
					switch id.Name + "." + fn.Sel.Name {
					case "math.Sqrt", "math.Log2", "math.Abs", "bits.OnesCount64", "bits.TrailingZeros64", "s.RoleComplexity":
						return true
					case "o.Vector":
						queue = append(queue, "ContentObservation.Vector")
						return true
					case "v.beginNormalized":
						queue = append(queue, "ContentViews.beginNormalized")
						return true
					}
				}
				violation = fmt.Errorf("%s: %s calls unaudited method %s", fset.Position(fn.Pos()), name, fn.Sel.Name)
			default:
				violation = fmt.Errorf("%s: %s invokes an indirect dependency", fset.Position(call.Pos()), name)
			}
			return true
		})
		if violation != nil {
			return violation
		}
	}
	return nil
}

func TestDetachedFactsContentBoundary(t *testing.T) {
	for _, bad := range []string{"o.RescanViews()", "o.EvalOn()", "o.FeedChunk()", "o.Scan()", "o.ReadDerived()", "o.Decode()"} {
		src := "package fixture\nfunc (o *ContentObservation) Vector(){helper()}\nfunc (o *ContentObservation) Views(){}\nfunc helper(){" + bad + "}"
		err := detachedContentBoundary(map[string]any{"fixture.go": src})
		if err == nil || !strings.Contains(err.Error(), "helper calls unaudited method") {
			t.Fatalf("failed to reject %q: %v", bad, err)
		}
	}
	if err := detachedContentBoundary(map[string]any{
		filepath.Join("..", "content_vector.go"):     nil,
		filepath.Join("..", "content_normalized.go"): nil,
	}); err != nil {
		t.Fatal(err)
	}
}
