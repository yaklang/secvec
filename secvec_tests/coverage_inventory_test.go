//go:build minirehs_regions

package secvec_tests

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The source snapshot contains names only. Paths from that snapshot are
// opaque identifiers, never paths to open. Entry and capability route the
// backlog. Only manually assigned assertion IDs reference concrete checks.
// Partial = a shared, directly asserted behavior. Related = a nearby check,
// with the actual historical condition still unverified. Neither denotes a
// port of the whole original test or its data. Existing tests are inspected,
// never called here. Run the TestCoverage group to exercise the new checks.
//
// Basis distinguishes local-patch (paired control), prior-anchor (existing
// migration group), contract (new behavioral comparison with no prior
// anchor) and index (routing only). No original test body is loaded.
const coverageCaseHeader = "source\ttest\tentry\tcapability\tstate\tassertions\tgap\tbasis"

type coverageCaseKey struct{ source, test string }

func coverageLedger(t *testing.T) []coverageCaseKey {
	t.Helper()
	b, err := os.ReadFile("testdata/main_ad30494.tsv")
	if err != nil {
		t.Fatal(err)
	}
	const digest = "2306631d07d004d5bd3c10bc2f42cd1abafca614fc95770c776bd1617a7e47fc"
	if fmt.Sprintf("%x", sha256.Sum256(b)) != digest {
		t.Fatal("history differs from the frozen ad30494 name inventory")
	}
	seen := map[coverageCaseKey]bool{}
	files := map[string]bool{}
	names := map[string]int{}
	var keys []coverageCaseKey
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		cols := strings.Split(line, "\t")
		if files[cols[0]] {
			t.Fatalf("duplicate historical source %s", cols[0])
		}
		files[cols[0]] = true
		for _, fn := range cols[1:] {
			key := coverageCaseKey{cols[0], fn}
			if seen[key] || !token.IsIdentifier(fn) || !strings.HasPrefix(fn, "Test") {
				t.Fatalf("bad historical key %v", key)
			}
			seen[key] = true
			names[fn]++
			keys = append(keys, key)
		}
	}
	if len(keys) != 1351 || len(files) != 393 || len(names) != 1349 || names["TestProjectionBoundaries"] != 2 || names["TestBusinessRelations"] != 2 {
		t.Fatalf("ledger lost a source-qualified test: %d sources %d names %d cases", len(files), len(names), len(keys))
	}
	return keys
}

func coverageRows(t *testing.T, name, header string) [][]string {
	t.Helper()
	b, err := os.ReadFile("testdata/coverage_" + name + ".tsv")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if lines[0] != header {
		t.Fatalf("invalid %s table header", name)
	}
	width := strings.Count(header, "\t") + 1
	rows := make([][]string, 0, len(lines)-1)
	for i, line := range lines[1:] {
		row := strings.Split(line, "\t")
		if len(row) != width {
			t.Fatalf("%s line %d: %d columns, want %d", name, i+2, len(row), width)
		}
		for _, cell := range row {
			if cell == "" || strings.TrimSpace(cell) != cell {
				t.Fatalf("empty or untrimmed column in %s line %d", name, i+2)
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func coverageMentions(node ast.Node, name string) bool {
	if node == nil {
		return false
	}
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return !found
	})
	return found
}

// An optional "producer:condition" also pins the initializer. At least
// one value from that assignment must feed the tested condition.
func coverageGuard(branch *ast.IfStmt, guard string) bool {
	producer, condition, linked := strings.Cut(guard, ":")
	if !linked {
		return coverageMentions(branch.Cond, guard)
	}
	init, ok := branch.Init.(*ast.AssignStmt)
	if !ok || len(init.Rhs) != 1 || !coverageMentions(init.Rhs[0], producer) || !coverageMentions(branch.Cond, condition) {
		return false
	}
	for _, lhs := range init.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" && coverageMentions(branch.Cond, id.Name) {
			return true
		}
	}
	return false
}

// Pin both the tested condition and the failure branch. A declaration,
// a nearby comment, a log message or a helper with a similar name earns
// no reference. This is a source integrity check, not execution evidence.
func coverageAssertionCount(file *ast.File, name, guard, diagnostic string) int {
	matches := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != name || fn.Body == nil || fn.Type.Results != nil || fn.Type.Params.NumFields() != 1 {
			continue
		}
		param := fn.Type.Params.List[0]
		ptr, ok := param.Type.(*ast.StarExpr)
		if !ok || len(param.Names) != 1 || param.Names[0].Name != "t" {
			continue
		}
		typ, ok := ptr.X.(*ast.SelectorExpr)
		if !ok || typ.Sel.Name != "T" {
			continue
		}
		pkg, ok := typ.X.(*ast.Ident)
		if !ok || pkg.Name != "testing" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			branch, ok := node.(*ast.IfStmt)
			if !ok {
				return true
			}
			if !coverageGuard(branch, guard) {
				return true
			}
			for _, stmt := range branch.Body.List {
				expr, ok := stmt.(*ast.ExprStmt)
				if !ok {
					continue
				}
				call, ok := expr.X.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					continue
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				receiver, ok := sel.X.(*ast.Ident)
				if !ok || receiver.Name != "t" {
					continue
				}
				switch sel.Sel.Name {
				case "Fatal", "Fatalf", "Error", "Errorf":
					msg, ok := call.Args[0].(*ast.BasicLit)
					if !ok || msg.Kind != token.STRING {
						continue
					}
					if s, err := strconv.Unquote(msg.Value); err == nil && s == diagnostic {
						matches++
					}
				}
			}
			return true
		})
	}
	return matches
}

func TestCoverageInventoryRejectsNameOnly(t *testing.T) {
	// Non-executed syntax fixtures for the reference checker itself.
	for _, tc := range []struct {
		body string
		want int
	}{
		{"", 0},
		{"t.Fatal(\"lost role\")", 0},
		{"if other != 1 { t.Fatal(\"lost role\") }", 0},
		{"if role != 1 { t.Log(\"lost role\") }", 0},
		{"if role != 1 { t.Fatal(\"lost span\") }", 0},
		{"if role != 1 { t.Error(\"lost role\") }", 1},
		{"if role != 1 { t.Error(\"lost role\") }; if role == 7 { t.Error(\"lost role\") }", 2},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "fixture_test.go", "package sample\nfunc TestSample(t *testing.T){"+tc.body+"}", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if got := coverageAssertionCount(file, "TestSample", "role", "lost role"); got != tc.want {
			t.Errorf("source reference matched %d guards, want %d", got, tc.want)
		}
	}
}

func TestCoverageInventoryInitializer(t *testing.T) {
	for _, tc := range []struct {
		condition string
		want      int
	}{
		{"value := read(); !same(value, want)", 1},
		{"value := read(); !same(other, want)", 0},
		{"value := lookup(); !same(value, want)", 0},
		{"value := read(); !diff(value, want)", 0},
	} {
		src := "package sample\nfunc TestSample(t *testing.T) {if " + tc.condition + " {t.Error(\"different\")}}"
		f, err := parser.ParseFile(token.NewFileSet(), "fixture_test.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if got := coverageAssertionCount(f, "TestSample", "read:same", "different"); got != tc.want {
			t.Errorf("initializer links=%d want %d", got, tc.want)
		}
	}
}

func coverageReferences(t *testing.T) map[string]string {
	t.Helper()
	owners := map[string]string{}
	sources := map[string]*ast.File{}
	registered := map[string]bool{}
	pins := map[[3]string]string{}
	for _, r := range coverageRows(t, "assertions", "id\towner\tfile\ttest\tguard\tdiagnostic\tbehavior") {
		id, owner, src, fn, guard, msg := r[0], r[1], r[2], r[3], r[4], r[5]
		left, right, both := strings.Cut(guard, ":")
		if owners[id] != "" || id == "-" || strings.Contains(id, ",") || !token.IsIdentifier(left) || (both && !token.IsIdentifier(right)) {
			t.Fatalf("bad assertion identity %s", id)
		}
		if !filepath.IsLocal(src) || src != filepath.Base(src) || !strings.HasSuffix(src, "_test.go") {
			t.Fatalf("nonlocal assertion file %s", src)
		}
		if !(owner == "new" && strings.HasPrefix(fn, "TestCoverage") && strings.HasPrefix(src, "coverage_") || owner == "existing" && strings.HasPrefix(fn, "TestFeature") && !strings.HasPrefix(src, "coverage_")) {
			t.Fatalf("wrong owner for %s in %s", fn, src)
		}
		if sources[src] == nil {
			f, err := parser.ParseFile(token.NewFileSet(), src, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if f.Name.Name != "secvec_tests" {
				t.Fatalf("foreign package %s", src)
			}
			sources[src] = f
		}
		pin := [3]string{src, fn, msg}
		if prev := pins[pin]; prev != "" {
			t.Fatalf("%s and %s duplicate the same assertion", prev, id)
		}
		pins[pin] = id
		if n := coverageAssertionCount(sources[src], fn, guard, msg); n != 1 {
			t.Errorf("%s maps to %d conditional checks in %s/%s for %s, want one", id, n, src, fn, guard)
		}
		owners[id] = owner
		if owner == "new" {
			registered[fn] = true
		}
	}
	// Keep new public behavior tests from silently falling out of this
	// index. Inventory self-checks are not behavioral coverage.
	paths, err := filepath.Glob("coverage_*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if path == "coverage_inventory_test.go" {
			continue
		}
		f := sources[path]
		if f == nil {
			f, err = parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			name := fn.Name.Name
			if strings.HasPrefix(name, "TestCoverage") && !strings.HasPrefix(name, "TestCoverageInventory") && !registered[name] {
				t.Errorf("unmapped behavior test in %s/%s", path, name)
			}
		}
	}
	return owners
}

func TestCoverageInventory(t *testing.T) {
	ledger := coverageLedger(t)
	owners := coverageReferences(t)
	rows := coverageRows(t, "cases", coverageCaseHeader)
	if len(rows) != len(ledger) {
		t.Fatalf("%d coverage rows, want %d", len(rows), len(ledger))
	}
	anchors := map[string]bool{}
	for _, m := range migrations {
		for _, old := range strings.Fields(m.historical) {
			anchors["Test"+old] = false
		}
	}
	used := map[string]bool{}
	byEntry := map[string][4]int{}
	byOrigin := map[string]int{}
	byBasis := map[string]int{}
	var totals [4]int
	for i, r := range rows {
		key := coverageCaseKey{r[0], r[1]}
		if key != ledger[i] {
			t.Fatalf("out-of-order or missing historical key at row %d: got %v want %v", i+2, key, ledger[i])
		}
		entry, capability, state, refs, gap := r[2], r[3], r[4], r[5], r[6]
		if entry == "-" || capability == "-" || len(gap) < 12 {
			t.Fatalf("incomplete disposition for %v", key)
		}
		idx := -1
		switch state {
		case "partial":
			idx = 0
		case "related":
			idx = 1
		case "pending":
			idx = 2
		case "excluded":
			idx = 3
		default:
			t.Fatalf("unknown disposition %s for %v", state, key)
		}
		if (idx < 2) != (refs != "-") {
			t.Fatalf("references conflict with %s for %v", state, key)
		}
		basis := "index"
		if refs != "-" {
			basis = "contract"
			origin := ""
			local := map[string]bool{}
			for _, id := range strings.Split(refs, ",") {
				owner := owners[id]
				if local[id] || owner == "" {
					t.Fatalf("bad or repeated reference %s for %v", id, key)
				}
				local[id], used[id] = true, true
				if origin == "" {
					origin = owner
				} else if origin != owner {
					origin = "both"
				}
			}
			byOrigin[state+"/"+origin]++
			if _, ok := anchors[key.test]; ok {
				anchors[key.test] = true
				basis = "prior-anchor"
			}
			if local["business"] || local["neighbor"] {
				if !local["business"] || !local["neighbor"] || basis != "prior-anchor" {
					t.Errorf("unpaired patch reference %v", key)
				}
				basis = "local-patch"
			}
		}
		if basis != r[7] {
			t.Errorf("incorrect mapping basis for %v: got %s, want %s", key, r[7], basis)
		}
		byBasis[basis]++
		counts := byEntry[entry]
		counts[idx]++
		byEntry[entry] = counts
		totals[idx]++
	}
	for a, ok := range anchors {
		if !ok {
			t.Errorf("original migration anchor %s has no linked condition", a)
		}
	}
	for id := range owners {
		if !used[id] {
			t.Errorf("orphaned assertion %s", id)
		}
	}
	var entries []string
	for e := range byEntry {
		entries = append(entries, e)
	}
	sort.Strings(entries)
	t.Logf("%d source-qualified cases, %d original anchors, %d distinct assertion sites. Partial / related / pending / excluded = %v; references by owner %v", len(ledger), len(anchors), len(owners), totals, byOrigin)
	t.Logf("reference basis %v", byBasis)
	for _, e := range entries {
		t.Logf("%s %v", e, byEntry[e])
	}
}
