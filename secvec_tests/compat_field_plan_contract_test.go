package secvec_tests

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
)

// Inspect every build variant. A later platform or diagnostic file must
// not put the detector, policy code or a second scanner into the compiler.
func declarationSources(t *testing.T) []string {
	t.Helper()
	var all []string
	for _, dir := range []string{"internal/fieldplan", "plans", "plans/cookie", "vecplan"} {
		files, err := filepath.Glob(filepath.Join("..", dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		before := len(all)
		for _, f := range files {
			if !strings.HasSuffix(f, "_test.go") {
				all = append(all, f)
			}
		}
		if len(all) == before {
			t.Fatalf("missing declarations in %s", dir)
		}
	}
	return all
}

func checkDeclaration(f *ast.File) error {
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return err
		}
		if imp.Name != nil {
			return fmt.Errorf("aliased import %s", path)
		}
		switch path {
		case "math/bits", "regexp", "strings", "sync", "github.com/yaklang/minirehs/ragel":
		case "github.com/yaklang/secvec/vecplan", "github.com/yaklang/secvec/plans/cookie", "errors":
			if f.Name.Name != "plans" {
				return fmt.Errorf("invalid declaration dependency %s -> %s", f.Name.Name, path)
			}
		case "github.com/yaklang/secvec/internal/fieldplan":
			if f.Name.Name == "cookieplan" || f.Name.Name == "vecplan" || f.Name.Name == "plans" {
				continue
			}
			fallthrough
		default:
			return fmt.Errorf("unexpected dependency %q", path)
		}
	}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, spec := range g.Specs {
			for _, id := range spec.(*ast.ValueSpec).Names {
				if id.IsExported() {
					return fmt.Errorf("assignable declaration %s", id.Name)
				}
			}
		}
	}
	return nil
}

func TestFieldPlanDependencyDirection(t *testing.T) {
	files := token.NewFileSet()
	for _, name := range declarationSources(t) {
		f, err := parser.ParseFile(files, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkDeclaration(f); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, code := range []string{
		"package vecplan\nimport \"github.com/yaklang/secvec/plans\"",
		"package vecplan\nimport \"github.com/yaklang/secvec/plans/cookie\"",
		"package plans\nimport \"github.com/yaklang/secvec\"",
		"package plans\nimport \"github.com/yaklang/secvec/internal/wire\"",
	} {
		f, err := parser.ParseFile(files, "injected.go", code, parser.SkipObjectResolution)
		if err != nil || checkDeclaration(f) == nil {
			t.Error("dependency gate admitted", code)
		}
	}
	for _, bad := range []string{
		"import \"github.com/yaklang/secvec/internal/fielddecision\"",
		"import _ \"github.com/yaklang/secvec\"",
		"import lookup \"strings\"",
		"var (local, Published = 1,2)",
	} {
		f, err := parser.ParseFile(files, "injected.go", "package plans\n"+bad, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if checkDeclaration(f) == nil {
			t.Error("dependency gate admitted", bad)
		}
	}
}

func assertPrivateTable[T comparable](t *testing.T, read func() []T) {
	t.Helper()
	a, b := read(), read()
	if len(a) == 0 || len(a) != len(b) || &a[0] == &b[0] || a[0] != b[0] {
		t.Fatal("missing or shared dictionary")
	}
}

func TestFieldPlanDictionariesAreDetached(t *testing.T) {
	assertPrivateTable(t, fieldplan.PrototypeLiterals)
	assertPrivateTable(t, fieldplan.CommonReserved)
	assertPrivateTable(t, fieldplan.CommonNameWords)
	assertPrivateTable(t, fieldplan.PrototypeTerms)
	assertPrivateTable(t, fieldplan.RecordKeyParts)
	assertPrivateTable(t, plans.RequestParameterKeys)
	if plans.RequestHead() != plans.RequestHead() || plans.ResponseHead() != plans.ResponseHead() || plans.ResponseHead() == plans.RequestHead() {
		t.Fatal("incorrect plan sharing")
	}
}
