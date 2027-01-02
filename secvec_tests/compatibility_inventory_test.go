//go:build secvec_accuracy_wip

package secvec_tests

import (
	"encoding/csv"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Sources and gaps partition the original 1,548 root, plans and vecplan
// entries. Unified records the 61 pre-existing tests from two subpackages.
// A gap requires the original test to remain at its original location.
// This check never runs another package or awards coverage for a gap.
func TestCompatibilityLocations(t *testing.T) {
	type source struct {
		build string
		names map[string]bool
	}
	files := map[string]source{}
	readSource := func(path string) source {
		if f, ok := files[path]; ok {
			return f
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		syntax, err := parser.ParseFile(token.NewFileSet(), path, b, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(path) == path {
			if syntax.Name.Name != "secvec_tests" {
				t.Errorf("%s: not part of the common package", path)
			}
			for _, imp := range syntax.Imports {
				name, err := strconv.Unquote(imp.Path.Value)
				if err != nil || name == "os/exec" || name == "github.com/yaklang/secvec/internal/wire" {
					t.Errorf("%s: unexpected import %s", path, imp.Path.Value)
				}
			}
			// Registered compatibility cases consume results. Inspect
			// selector syntax so comments and source-gate fixtures cannot
			// be mistaken for calls to a mutable lane.
			ast.Inspect(syntax, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "NewScratch", "ScanStream", "NormBytes", "B64Bytes":
						t.Errorf("%s: direct lane access via %s", path, sel.Sel.Name)
					}
				}
				return true
			})
			if strings.Contains(string(b), "\n//go:linkname ") {
				t.Errorf("%s: private symbol link", path)
			}
		}
		f := source{build: "default", names: make(map[string]bool)}
		if line, _, _ := strings.Cut(string(b), "\n"); strings.HasPrefix(line, "//go:build ") {
			f.build = strings.TrimSpace(strings.TrimPrefix(line, "//go:build "))
		}
		for _, decl := range syntax.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
				f.names[fn.Name.Name] = true
			}
		}
		files[path] = f
		return f
	}
	seen := map[string]string{}
	retained, unified := 0, 0
	for _, list := range []string{"sources", "gaps", "unified"} {
		p := filepath.Join("testdata", "compatibility_"+list+".tsv")
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		table := csv.NewReader(f)
		table.Comma = '\t'
		table.FieldsPerRecord = 4
		if list == "gaps" {
			table.FieldsPerRecord++
		}
		rows, err := table.ReadAll()
		f.Close()
		if err != nil || len(rows) == 0 {
			t.Fatalf("%s: invalid inventory: %v", p, err)
		}
		for i, r := range rows[1:] {
			from, name, target, build := r[0], r[1], r[2], r[3]
			if !filepath.IsLocal(from) || !strings.HasSuffix(from, "_test.go") || !token.IsIdentifier(name) || !filepath.IsLocal(target) || filepath.Base(target) != target {
				t.Fatalf("%s:%d: invalid source or entry point", p, i+2)
			}
			if old, ok := seen[name]; ok {
				t.Fatalf("%s recorded twice in %s and %s", name, old, p)
			}
			seen[name] = p
			if list == "gaps" {
				target = filepath.Join("..", from)
				retained++
			} else if !strings.HasSuffix(target, "_test.go") {
				t.Fatalf("%s:%d: not a local test file", p, i+2)
			}
			if list == "unified" {
				unified++
			}
			if list != "gaps" {
				prev := filepath.Join("..", from)
				if _, err := os.Stat(prev); err == nil {
					if readSource(prev).names[name] {
						t.Errorf("%s is still defined in %s", name, prev)
					}
				} else if !os.IsNotExist(err) {
					t.Fatal(err)
				}
			}
			impl := readSource(target)
			if !impl.names[name] || impl.build != build {
				t.Errorf("%s:%d: missing %s in %s with build constraint %q", p, i+2, name, target, build)
			}
		}
	}
	if unified != 61 {
		t.Fatalf("%d of 61 subpackage tests recorded", unified)
	}
	original := len(seen) - unified
	if original != 1548 {
		t.Fatalf("accounted for %d of 1548 original tests, examples, fuzz targets and benchmarks", original)
	}
	t.Logf("%d migrated, %d retained, %d existing subpackage tests unified", original-retained, retained, unified)
}
