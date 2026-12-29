package secvec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestArchGate permanently enforces SecVec v0.4.5 architectural health across
// BOTH default and `-tags minirehs_regions` builds:
//   - ZeroLegacyResurrection: bans retired legacy entry points, EOF tiers, and byte bridges.
//   - ZeroRawByteBackdoor: bans any runtime TrackBytes() / RawInput() call across SecVec.
//   - ZeroRuntimeContainsAndRegexp: enforces zero regexp and zero runtime strings/bytes
//     scans in all rules_*.go and HTTP hot-path core files, with strict monotonic ratchets
//     on remaining Knife-3 legacy files.
//   - ZeroRuntimeRuleSliceLoops: bans new runtime literal string-slice loops in rules_*.go
//     and HTTP hot-path core files.
//   - FileBloatGuard: caps http_compiled_plans.go line count.
//   - SelfCheck: verifies scan coverage floor and forbids t.Skip in this gate.
func TestArchGate(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	type parsedFile struct {
		name string
		src  string
		file *ast.File
	}
	var goFiles []parsedFile
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), raw, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		goFiles = append(goFiles, parsedFile{name: name, src: string(raw), file: f})
	}

	t.Run("ZeroLegacyResurrection", func(t *testing.T) {
		bannedIdents := map[string]bool{
			"RegionEOFTier":           true,
			"RegionEOFTier0":          true,
			"RegionEOFTier1":          true,
			"RegionEOFTier2":          true,
			"DeferredRegionObserver":  true,
			"progZeroHits":            true,
			"trySkipPreC99ZeroSignal": true,
			"ProjectRegion":           true,
			"ProjectRegionJSONKeys":   true,
			"BorrowView":              true,
			"CopyTrackPrefix":         true,
			"ReadSpan":                true,
			"RunAutomaton":            true,
			"MatchPrefixAt":           true,
			"EqualSpans":              true,
			"FocusSlice":              true,
			"ObserveTrackState":       true,
			"SetMessageOrigin":        true,
		}

		for _, pf := range goFiles {
			for _, imp := range pf.file.Imports {
				if p, err := strconv.Unquote(imp.Path.Value); err == nil && strings.Contains(p, "internal/regionbridge") {
					t.Errorf("%s:%d: forbidden import %q", pf.name, fset.Position(imp.Pos()).Line, p)
				}
			}
			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FuncDecl:
					if x.Recv != nil && x.Name.Name == "consume" && secVecRecvName(x.Recv) == "HTTPRegionWorkspace" {
						t.Errorf("%s:%d: retired HTTPRegionWorkspace.consume must never be resurrected",
							pf.name, fset.Position(x.Pos()).Line)
					}
					if bannedIdents[x.Name.Name] {
						t.Errorf("%s:%d: forbidden retired/backdoor function %s",
							pf.name, fset.Position(x.Pos()).Line, x.Name.Name)
					}
				case *ast.TypeSpec:
					if bannedIdents[x.Name.Name] {
						t.Errorf("%s:%d: forbidden retired/backdoor type %s",
							pf.name, fset.Position(x.Pos()).Line, x.Name.Name)
					}
				case *ast.SelectorExpr:
					if bannedIdents[x.Sel.Name] {
						t.Errorf("%s:%d: forbidden retired/backdoor selector .%s",
							pf.name, fset.Position(x.Pos()).Line, x.Sel.Name)
					}
				case *ast.Ident:
					if bannedIdents[x.Name] {
						t.Errorf("%s:%d: forbidden retired/backdoor identifier %s",
							pf.name, fset.Position(x.Pos()).Line, x.Name)
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if sel, ok := unwrapSecVecParen(lhs).(*ast.SelectorExpr); ok && sel.Sel.Name == "visit" {
							if id, ok := unwrapSecVecParen(sel.X).(*ast.Ident); ok && id.Name == "w" {
								t.Errorf("%s:%d: retired w.visit assignment must never be resurrected",
									pf.name, fset.Position(x.Pos()).Line)
							}
						}
					}
				}
				return true
			})
		}
	})

	t.Run("ZeroRawByteBackdoor", func(t *testing.T) {
		for _, pf := range goFiles {
			ast.Inspect(pf.file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := unwrapSecVecParen(call.Fun).(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if sel.Sel.Name == "TrackBytes" || sel.Sel.Name == "RawInput" {
					t.Errorf("%s:%d: forbidden raw-byte backdoor call .%s()",
						pf.name, fset.Position(call.Pos()).Line, sel.Sel.Name)
				}
				return true
			})
		}
	})

	t.Run("ZeroStdlibWrapperEscapeHatches", func(t *testing.T) {
		bannedRagelWrappers := map[string]bool{
			"IndexBytes":           true,
			"HasPrefixBytes":       true,
			"HasSuffixBytes":       true,
			"HasPrefixString":      true,
			"HasSuffixString":      true,
			"CountByte":            true,
			"EqualFoldASCII":       true,
			"EqualFoldASCIIString": true,
		}
		for _, pf := range goFiles {
			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if id, ok := unwrapSecVecParen(x.X).(*ast.Ident); ok && id.Name == "ragel" && bannedRagelWrappers[x.Sel.Name] {
						t.Errorf("%s:%d: forbidden stdlib wrapper escape hatch ragel.%s; use real multi-pattern compiled plan or direct parsing",
							pf.name, fset.Position(x.Pos()).Line, x.Sel.Name)
					}
				case *ast.CallExpr:
					if sel, ok := unwrapSecVecParen(x.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "CompileBytePatternPlan" && len(x.Args) == 1 {
						if id, ok := unwrapSecVecParen(sel.X).(*ast.Ident); ok && id.Name == "ragel" {
							if count, ok := literalBytePatternCount(x.Args[0]); ok && count < 2 {
								t.Errorf("%s:%d: forbidden single-pattern BytePatternPlan (%d pattern); merge into a shared multi-pattern BytePatternPlan or DelimitedBlockPlan",
									pf.name, fset.Position(x.Pos()).Line, count)
							}
						}
					} else if id, ok := unwrapSecVecParen(x.Fun).(*ast.Ident); ok && id.Name == "mustBytePatternPlan" && !x.Ellipsis.IsValid() && len(x.Args) < 2 {
						t.Errorf("%s:%d: forbidden single-pattern mustBytePatternPlan (%d pattern); merge into a shared multi-pattern BytePatternPlan or DelimitedBlockPlan",
							pf.name, fset.Position(x.Pos()).Line, len(x.Args))
					}
				}
				return true
			})
		}
	})

	t.Run("ZeroRuntimeContainsAndRegexp", func(t *testing.T) {
		// Zero regexp imports across ALL non-test Go files in SecVec.
		legacyRegexpAllow := map[string]bool{}
		// Monotonic ratchet for runtime strings/bytes search/fold/split ops on Knife-3 legacy files.
		// All rules_*.go and HTTP hot-path core files have an unconditional ceiling of 0.
		// Batch 1 (18 files / 66 ops) and Batch 2 (7 files / 166 ops) burned to 0;
		// only Batch 3 (12 HTTP framing/body-dissection files / 119 ops) remains.
		legacyStrOpsRatchet := map[string]int{
			"http_deobfuscate.go":    16,
			"http_flow.go":           29,
			"http_framing.go":        2,
			"http_json.go":           1,
			"http_media_plan.go":     2,
			"http_multipart.go":      8,
			"http_multipart_plan.go": 1,
			"http_protocols.go":      48,
			"http_rpc.go":            1,
			"http_start_plan.go":     1,
			"http_structural.go":     1,
			"http_wire_integrity.go": 9,
		}

		for _, pf := range goFiles {
			hasRegexp := false
			for _, imp := range pf.file.Imports {
				if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == "regexp" {
					hasRegexp = true
					if !legacyRegexpAllow[pf.name] {
						t.Errorf("%s:%d: forbidden import \"regexp\" (only Knife-3 ratchet files allowed)",
							pf.name, fset.Position(imp.Pos()).Line)
					}
				}
			}
			if legacyRegexpAllow[pf.name] && !hasRegexp {
				t.Logf("ratchet tightening opportunity: remove %s from legacyRegexpAllow", pf.name)
			}

			runtimeOps := 0
			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || isSecVecCompileTimeFunc(fn.Name.Name) {
					continue
				}
				ast.Inspect(fn.Body, func(bn ast.Node) bool {
					call, ok := bn.(*ast.CallExpr)
					if !ok {
						return true
					}
					if isBannedStringBytesOp(call.Fun) {
						runtimeOps++
						if isSecVecZeroToleranceFile(pf.name) {
							t.Errorf("%s:%d: forbidden runtime string/bytes scan in zero-tolerance file (%s)",
								pf.name, fset.Position(call.Pos()).Line, fn.Name.Name)
						}
					}
					return true
				})
			}

			if isSecVecZeroToleranceFile(pf.name) {
				continue
			}
			limit, listed := legacyStrOpsRatchet[pf.name]
			if runtimeOps > limit {
				t.Errorf("%s: runtime string/bytes ops = %d exceeds ratchet ceiling %d",
					pf.name, runtimeOps, limit)
			} else if listed && runtimeOps < limit {
				t.Logf("ratchet tightening opportunity: %s strOps %d -> %d", pf.name, limit, runtimeOps)
			}
		}
	})

	t.Run("ZeroRuntimeRuleSliceLoops", func(t *testing.T) {
		// All rules_*.go and HTTP hot-path core files must stay strictly at 0.
		legacyRuleLoopRatchet := map[string]int{}

		for _, pf := range goFiles {
			if !isSecVecZeroToleranceFile(pf.name) {
				continue
			}
			loops := 0
			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || isSecVecCompileTimeFunc(fn.Name.Name) {
					continue
				}
				ast.Inspect(fn.Body, func(bn ast.Node) bool {
					rng, ok := bn.(*ast.RangeStmt)
					if !ok {
						return true
					}
					if isLiteralStringSliceRange(rng.X) {
						loops++
					}
					return true
				})
			}
			limit, listed := legacyRuleLoopRatchet[pf.name]
			if loops > limit {
				t.Errorf("%s: runtime literal string-slice loops = %d exceeds ratchet ceiling %d",
					pf.name, loops, limit)
			} else if listed && loops < limit {
				t.Logf("ratchet tightening opportunity: %s ruleLoops %d -> %d", pf.name, limit, loops)
			}
		}
	})

	t.Run("FileBloatGuard", func(t *testing.T) {
		const maxCompiledPlansLines = 2920
		for _, pf := range goFiles {
			if pf.name == "http_compiled_plans.go" {
				lines := strings.Count(pf.src, "\n") + 1
				if lines > maxCompiledPlansLines {
					t.Errorf("http_compiled_plans.go has %d lines (max %d); split or sink generic plans into Minirehs",
						lines, maxCompiledPlansLines)
				}
			}
		}
		goMod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(goMod), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "replace ") || strings.HasPrefix(trimmed, "replace\t") || trimmed == "replace" || trimmed == "replace (" || strings.HasPrefix(trimmed, "replace(") {
				t.Errorf("go.mod:%d: forbidden replace directive in repository go.mod: %s", i+1, trimmed)
			}
		}
	})

	t.Run("SelfCheck", func(t *testing.T) {
		if len(goFiles) < 100 {
			t.Fatalf("expected >= 100 non-test Go files in secvec, scanned only %d", len(goFiles))
		}
		selfSrc, err := os.ReadFile(filepath.Join(dir, "arch_gate_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, "arch_gate_test.go", selfSrc, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow") {
					t.Errorf("arch_gate_test.go:%d: TestArchGate must never call t.%s",
						fset.Position(call.Pos()).Line, sel.Sel.Name)
				}
			}
			return true
		})
	})
}

func isSecVecZeroToleranceFile(name string) bool {
	if strings.HasPrefix(name, "rules_") ||
		strings.HasPrefix(name, "projection_") ||
		strings.HasPrefix(name, "http_rank_") ||
		strings.HasPrefix(name, "http_projection_") {
		return true
	}
	switch name {
	case "http_compiled_plans.go",
		"http_behavior.go",
		"http_arena_dispatch.go",
		"http_regions.go",
		"http_region_keys.go",
		"http_retained.go",
		"http_outstanding_rank.go",
		"http_value_projection.go",
		"sparse_active_v042.go":
		return true
	}
	return false
}

func isSecVecCompileTimeFunc(name string) bool {
	if name == "init" || name == "scalarLaunches" || name == "scalarPredicates" {
		return true
	}
	for _, pfx := range []string{"compile", "Compile", "build", "Build", "register", "Register"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func unwrapSecVecParen(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isBannedStringBytesOp(fun ast.Expr) bool {
	sel, ok := unwrapSecVecParen(fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := unwrapSecVecParen(sel.X).(*ast.Ident)
	if !ok || (pkg.Name != "strings" && pkg.Name != "bytes") {
		return false
	}
	switch sel.Sel.Name {
	case "Contains", "Index", "Count", "ToLower", "ToUpper", "Split", "HasPrefix", "HasSuffix", "EqualFold":
		return true
	}
	return false
}

func isLiteralStringSliceRange(expr ast.Expr) bool {
	cl, ok := unwrapSecVecParen(expr).(*ast.CompositeLit)
	if !ok {
		return false
	}
	at, ok := unwrapSecVecParen(cl.Type).(*ast.ArrayType)
	if !ok {
		return false
	}
	elt, ok := unwrapSecVecParen(at.Elt).(*ast.Ident)
	return ok && elt.Name == "string"
}

func literalBytePatternCount(arg ast.Expr) (int, bool) {
	cl, ok := unwrapSecVecParen(arg).(*ast.CompositeLit)
	if !ok {
		return 0, false
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "Patterns" {
			continue
		}
		if pl, ok := unwrapSecVecParen(kv.Value).(*ast.CompositeLit); ok {
			return len(pl.Elts), true
		}
	}
	return 0, false
}

func secVecRecvName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	expr := fl.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}
