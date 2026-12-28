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
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "visit" {
							if id, ok := sel.X.(*ast.Ident); ok && id.Name == "w" {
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
				sel, ok := call.Fun.(*ast.SelectorExpr)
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

	t.Run("ZeroRuntimeContainsAndRegexp", func(t *testing.T) {
		// Monotonic ratchet: only these legacy files may import "regexp" until Knife 3 retires them.
		legacyRegexpAllow := map[string]bool{
			"http_metadata.go":          true,
			"payload_caption.go":        true,
			"payload_passive_format.go": true,
			"payload_plain_document.go": true,
			"scalar_fold_plan.go":       true,
		}
		// Monotonic ratchet for runtime strings/bytes search/fold/split ops on Knife-3 legacy files.
		// All rules_*.go and HTTP hot-path core files have an unconditional ceiling of 0.
		legacyStrOpsRatchet := map[string]int{
			"calibration.go":                3,
			"chain.go":                      8,
			"compiled_rules.go":             1,
			"deser_classical.go":            64,
			"ghostbits.go":                  17,
			"http_business_domain.go":       11,
			"http_charset.go":               1,
			"http_computation.go":           1,
			"http_cookie_assignment.go":     2,
			"http_deobfuscate.go":           16,
			"http_flow.go":                  29,
			"http_framing.go":               2,
			"http_json.go":                  1,
			"http_media_plan.go":            2,
			"http_metadata.go":              12,
			"http_multipart.go":             8,
			"http_multipart_plan.go":        1,
			"http_obfuscated_param.go":      21,
			"http_origin_message.go":        4,
			"http_orm_sql_verify.go":        16,
			"http_policy_report.go":         1,
			"http_protocols.go":             48,
			"http_published.go":             5,
			"http_rpc.go":                   1,
			"http_screen.go":                13,
			"http_start_plan.go":            1,
			"http_structural.go":            1,
			"http_target.go":                4,
			"http_timing.go":                3,
			"http_wire_integrity.go":        9,
			"island_lamps_v042.go":          1,
			"morpheme_learner.go":           2,
			"payload_callback.go":           2,
			"payload_document_reference.go": 8,
			"payload_representation.go":     2,
			"transport_views.go":            1,
			"transport_wire.go":             29,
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
		// Exact ratchet ceiling for pre-existing runtime `for ... range [...]string{...}`
		// loops in cold rules_*.go files; all HTTP hot-path core files and all other
		// rules_*.go files must stay strictly at 0.
		legacyRuleLoopRatchet := map[string]int{
			"rules_browser_binding.go":     2,
			"rules_browser_document.go":    1,
			"rules_destination.go":         3,
			"rules_directive.go":           3,
			"rules_header_transition.go":   1,
			"rules_hpp_record.go":          3,
			"rules_launch_network.go":      1,
			"rules_navigation_route.go":    2,
			"rules_nosql_scalar.go":        1,
			"rules_resource_path.go":       3,
			"rules_server_script.go":       1,
			"rules_structured_argument.go": 1,
			"rules_upload_artifact.go":     5,
		}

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

func isBannedStringBytesOp(fun ast.Expr) bool {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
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
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	at, ok := cl.Type.(*ast.ArrayType)
	if !ok {
		return false
	}
	elt, ok := at.Elt.(*ast.Ident)
	return ok && elt.Name == "string"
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
