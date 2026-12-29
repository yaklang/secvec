//go:build secvec_facts_contract

package secvec_tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// These FlowActions methods can replay raw bytes into a fresh accumulator.
// Inspect method values too. This is a migration guard for known API edges,
// not a runtime count. Revisit when Minirehs exposes committed summaries.
func TestDetachedFactsNoDeferredScan(t *testing.T) {
	fs := token.NewFileSet()
	for _, dir := range []string{"..", "../projector", "../vecplan", "../plans"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("missing sources in %s (%v)", dir, err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fs, path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "SelectWindow", "PartitionPrefix", "PartitionTail", "NextPartition", "NextPartitionWithLimit":
					t.Errorf("%s %s can replay input; subscribe to committed window/partition facts instead", fs.Position(sel.Sel.Pos()), sel.Sel.Name)
				}
				return true
			})
		}
	}
}
