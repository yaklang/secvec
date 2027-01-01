//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This is an append-only overlay on the 796 pending IDs. The frozen
// inventory still owns its own TestCoverage selector. Run this increment
// separately with -run '^TestNextCoverage'. A link is an assertion, not a
// result. Partial links cover a specific behavior and related links cover
// neighboring controls only. Neither changes the original case status.
func TestNextCoverageIndex(t *testing.T) {
	pending := map[coverageCaseKey]bool{}
	for _, row := range coverageRows(t, "cases", coverageCaseHeader) {
		if row[4] == "pending" {
			pending[coverageCaseKey{row[0], row[1]}] = true
		}
	}
	if len(pending) != 796 {
		t.Fatalf("unexpected pending workset size %d", len(pending))
	}

	// Historical file strings are opaque IDs. Only this increment's local
	// Go test files are eligible source files for the executable link.
	files, err := filepath.Glob("coverage_next_*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]*ast.File{}
	tests := map[string]string{}
	for _, f := range files {
		if f == "coverage_next_index_test.go" {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		sources[f] = tree
		for _, node := range tree.Decls {
			fn, ok := node.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "TestNextCoverage") {
				continue
			}
			tests[fn.Name.Name] = f
		}
	}
	data, err := os.ReadFile("coverage_next_index.tsv")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	const header = "source\ttest\tentry\tcapability\tscope\tfile\trunnable\tguard\tdiagnostic\tassertion\tremaining"
	if lines[0] != header || len(lines) < 2 {
		t.Fatal("empty or malformed next index")
	}
	linked := map[string]bool{}
	historical := map[coverageCaseKey]string{}
	sites := map[[3]string]bool{}
	links := map[[4]string]bool{}
	for i, line := range lines[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 11 {
			t.Fatalf("next index line %d has %d columns", i+2, len(fields))
		}
		for _, value := range fields {
			if value == "" || strings.TrimSpace(value) != value {
				t.Fatalf("empty or untrimmed cell in line %d", i+2)
			}
		}
		key := coverageCaseKey{fields[0], fields[1]}
		scope, f, fn, guard, msg := fields[4], fields[5], fields[6], fields[7], fields[8]
		if !pending[key] || scope != "partial" && scope != "related" {
			t.Fatalf("invalid increment disposition for %v", key)
		}
		if prev := historical[key]; prev != "" && prev != scope {
			t.Errorf("mixed dispositions for %v", key)
		}
		historical[key] = scope
		if sources[f] == nil || tests[fn] != f {
			t.Fatalf("unknown local target %s in %s", fn, f)
		}
		link := [4]string{key.source, key.test, fn, msg}
		if links[link] {
			t.Fatalf("duplicate behavior link at line %d", i+2)
		}
		links[link] = true
		if n := coverageAssertionCount(sources[f], fn, guard, msg); n != 1 {
			t.Errorf("line %d maps to %d conditional assertions, want one in %s for %s", i+2, n, fn, guard)
		}
		sites[[3]string{f, fn, msg}] = true
		linked[fn] = true
	}
	for fn := range tests {
		if !linked[fn] {
			t.Errorf("unmapped behavior test %s", fn)
		}
	}
	partial, adjacent := 0, 0
	for _, scope := range historical {
		if scope == "partial" {
			partial++
		} else {
			adjacent++
		}
	}
	t.Logf("next ledger pending=%d partial=%d related=%d without-link=%d links=%d conditions=%d tests=%d",
		len(pending), partial, adjacent, len(pending)-len(historical), len(links), len(sites), len(linked))
}
