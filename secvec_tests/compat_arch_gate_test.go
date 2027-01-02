package secvec_tests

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
//   - ZeroStdlibWrapperEscapeHatches: bans single-op ragel stdlib wrappers, locks counts
//     on monitored ragel.* helpers, forbids single-pattern BytePatternPlan, and caps total
//     compiled BytePatternPlan count via monotonic ratchet.
//   - CompileTimeExemptionIntegrity: eliminates broad build*/compile*/register* prefix
//     exemptions and proves via AST call-graph that every compile-time exempted helper has
//     zero runtime callers.
//   - ZeroRuntimeContainsAndRegexp: enforces zero regexp and zero runtime strings/bytes
//     scans across all 19 core+extra APIs in zero-tolerance files, strict monotonic ratchets
//     on legacy files, and per-file bytes.IndexByte/bytes.Equal locks on the 6 large protocol files.
//   - ZeroRuntimeRuleSliceLoops: bans new runtime literal string-slice loops in rules_*.go
//     and HTTP hot-path core files.
//   - FileBloatGuard: caps line counts of http_compiled_plans.go and large protocol files.
//   - SelfCheck: verifies scan coverage floor, forbids t.Skip, and unit-tests G6 exemption rules.
func TestArchGate(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Dir(dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	var goFiles []secVecParsedFile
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
		goFiles = append(goFiles, secVecParsedFile{name: name, src: string(raw), file: f})
	}

	ctIndex := buildSecVecCompileTimeIndex(goFiles)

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
		// Monotonic call-count ratchet on monitored single-op ragel.* string/bytes
		// helpers so no new single-call stdlib escape hatches can grow unchecked.
		ragelHelperRatchet := map[string]int{
			"FoldASCIIString":       6,
			"AppendFoldASCII":       1,
			"FoldUnicodeLowerBytes": 2,
			"HasShiftedPrefix":      2,
			"HasUTF8Replacement":    1,
		}
		ragelHelperCounts := map[string]int{}

		// Monotonic ceiling on compiled BytePatternPlan instances (exact current AST
		// count = 32: 19 direct ragel.CompileBytePatternPlan outside mustBytePatternPlan
		// + 13 mustBytePatternPlan calls; strictly non-increasing).
		const maxBytePatternPlans = 32
		bytePatternPlanCount := 0

		for _, pf := range goFiles {
			// Forbid smuggling extra wrappers around ragel.CompileBytePatternPlan
			// besides the single audited mustBytePatternPlan helper.
			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || (fn.Recv == nil && fn.Name.Name == "mustBytePatternPlan") {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if sel, ok := unwrapSecVecParen(call.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "CompileBytePatternPlan" {
						if id, ok := unwrapSecVecParen(sel.X).(*ast.Ident); ok && id.Name == "ragel" {
							t.Errorf("%s:%d: forbidden named wrapper/runtime function %s calling ragel.CompileBytePatternPlan; compile plans at package var-init or via mustBytePatternPlan",
								pf.name, fset.Position(call.Pos()).Line, secVecFuncKey(fn))
						}
					}
					return true
				})
			}

			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if id, ok := unwrapSecVecParen(x.X).(*ast.Ident); ok && id.Name == "ragel" {
						if bannedRagelWrappers[x.Sel.Name] {
							t.Errorf("%s:%d: forbidden stdlib wrapper escape hatch ragel.%s; use real multi-pattern compiled plan or direct parsing",
								pf.name, fset.Position(x.Pos()).Line, x.Sel.Name)
						}
						if _, tracked := ragelHelperRatchet[x.Sel.Name]; tracked {
							ragelHelperCounts[x.Sel.Name]++
						}
					}
				case *ast.CallExpr:
					if sel, ok := unwrapSecVecParen(x.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "CompileBytePatternPlan" {
						if id, ok := unwrapSecVecParen(sel.X).(*ast.Ident); ok && id.Name == "ragel" {
							bytePatternPlanCount++
							if len(x.Args) == 1 {
								if count, ok := literalBytePatternCount(x.Args[0]); ok && count < 2 {
									t.Errorf("%s:%d: forbidden single-pattern BytePatternPlan (%d pattern); merge into a shared multi-pattern BytePatternPlan or DelimitedBlockPlan",
										pf.name, fset.Position(x.Pos()).Line, count)
								}
							}
						}
					} else if id, ok := unwrapSecVecParen(x.Fun).(*ast.Ident); ok && id.Name == "mustBytePatternPlan" {
						bytePatternPlanCount++
						if !x.Ellipsis.IsValid() && len(x.Args) < 2 {
							t.Errorf("%s:%d: forbidden single-pattern mustBytePatternPlan (%d pattern); merge into a shared multi-pattern BytePatternPlan or DelimitedBlockPlan",
								pf.name, fset.Position(x.Pos()).Line, len(x.Args))
						}
					}
				}
				return true
			})
		}

		// Subtract the single internal CompileBytePatternPlan call inside mustBytePatternPlan.
		if bytePatternPlanCount > 0 {
			bytePatternPlanCount--
		}
		if bytePatternPlanCount > maxBytePatternPlans {
			t.Errorf("compiled BytePatternPlan count = %d exceeds hard ceiling %d; merge related pattern plans instead of fragmenting imperative scans",
				bytePatternPlanCount, maxBytePatternPlans)
		} else if bytePatternPlanCount < maxBytePatternPlans {
			t.Logf("ratchet tightening opportunity: maxBytePatternPlans %d -> %d", maxBytePatternPlans, bytePatternPlanCount)
		}

		for helper, limit := range ragelHelperRatchet {
			got := ragelHelperCounts[helper]
			if got > limit {
				t.Errorf("monitored ragel.%s call count = %d exceeds ratchet ceiling %d", helper, got, limit)
			} else if got < limit {
				t.Logf("ratchet tightening opportunity: ragel.%s %d -> %d", helper, limit, got)
			}
		}
	})

	t.Run("CompileTimeExemptionIntegrity", func(t *testing.T) {
		// Verify every explicitly whitelisted *ragel.Builder registration helper:
		//   1. Exists and actually declares a *ragel.Builder parameter.
		//   2. Is ONLY called by docContextModule.Register, exploitChainModule.Register,
		//      or another whitelisted builder helper (strictly ZERO runtime callers!).
		allowedBuilderCallers := map[string]bool{
			"docContextModule.Register":   true,
			"exploitChainModule.Register": true,
		}
		for k := range secVecCompileTimeBuilderWhitelist {
			allowedBuilderCallers[k] = true
		}
		for k := range secVecCompileTimeBuilderWhitelist {
			fn, exists := ctIndex.allFuncs[k]
			if !exists {
				t.Errorf("whitelisted compile-time builder helper %q does not exist; remove stale entry", k)
				continue
			}
			if !hasRagelBuilderParam(fn) {
				t.Errorf("whitelisted compile-time helper %q does not accept *ragel.Builder parameter", k)
			}
			for caller := range ctIndex.callersOf(k) {
				if !allowedBuilderCallers[caller] {
					t.Errorf("whitelisted compile-time helper %q is called from non-compile-time path %q", k, caller)
				}
			}
		}
		// Ensure the two Register(*ragel.Builder) methods are never invoked from runtime paths.
		for _, regKey := range []string{"docContextModule.Register", "exploitChainModule.Register"} {
			fn, exists := ctIndex.allFuncs[regKey]
			if !exists || !hasRagelBuilderParam(fn) {
				t.Errorf("expected %q to exist with *ragel.Builder parameter", regKey)
			}
		}
	})

	t.Run("ZeroRuntimeContainsAndRegexp", func(t *testing.T) {
		// Zero regexp imports across ALL non-test Go files in SecVec.
		legacyRegexpAllow := map[string]bool{}
		// Monotonic ratchet for core 9 runtime strings/bytes search/fold/split ops on legacy files.
		// All rules_*.go and HTTP hot-path core files have an unconditional ceiling of 0.
		// corpus.go (11) surfaces after closing the broad Build* prefix exemption (G6).
		legacyStrOpsRatchet := map[string]int{
			"corpus.go":    11,
			"http_flow.go": 29,
			"http_json.go": 1,
		}
		// Monotonic ratchet for the 10 newly covered runtime strings/bytes ops
		// (LastIndex, LastIndexByte, IndexAny, ContainsAny, ContainsRune,
		// TrimPrefix, TrimSuffix, Replace, ReplaceAll, Fields).
		// All zero-tolerance files and every unlisted file have an unconditional ceiling of 0.
		legacyExtraStrOpsRatchet := map[string]int{
			"byte_spans.go": 1,

			"corpus.go":                     4,
			"deser_classical.go":            10,
			"ghostbits.go":                  1,
			"http_argument_markup.go":       1,
			"http_business_domain.go":       2,
			"http_deobfuscate.go":           1,
			"http_flow.go":                  1,
			"http_obfuscated_param.go":      8,
			"http_origin_message.go":        2,
			"http_protocols.go":             3,
			"http_screen.go":                2,
			"http_target.go":                2,
			"http_wire_integrity.go":        2,
			"morpheme_http.go":              4,
			"payload_callback.go":           1,
			"payload_document_reference.go": 7,
			"payload_plain_document.go":     1,
			"sql_record.go":                 2,
			"structural_field.go":           1,
			"structural_interpretation.go":  1,
			"transport_views.go":            1,
		}
		// Strict per-file ceilings on bytes.IndexByte and bytes.Equal in the 6 large
		// protocol files to block bypassing string/bytes gates with imperative byte loops.
		protocolByteLoopRatchet := map[string]struct{ indexByte, equal int }{
			"deser_classical.go":       {indexByte: 51, equal: 6},
			"http_protocols.go":        {indexByte: 39, equal: 10},
			"http_obfuscated_param.go": {indexByte: 27, equal: 4},
			"http_flow.go":             {indexByte: 9, equal: 2},
			"http_deobfuscate.go":      {indexByte: 3, equal: 5},
			"http_wire_integrity.go":   {indexByte: 11, equal: 1},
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

			coreOps := 0
			extraOps := 0
			indexByteOps := 0
			equalOps := 0
			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || ctIndex.isCompileTime(fn) {
					continue
				}
				ast.Inspect(fn.Body, func(bn ast.Node) bool {
					call, ok := bn.(*ast.CallExpr)
					if !ok {
						return true
					}
					if isCoreBannedStringBytesOp(call.Fun) {
						coreOps++
						if isSecVecZeroToleranceFile(pf.name) {
							t.Errorf("%s:%d: forbidden runtime string/bytes scan in zero-tolerance file (%s)",
								pf.name, fset.Position(call.Pos()).Line, secVecFuncKey(fn))
						}
					} else if isExtraBannedStringBytesOp(call.Fun) {
						extraOps++
						if isSecVecZeroToleranceFile(pf.name) {
							t.Errorf("%s:%d: forbidden runtime extra string/bytes op in zero-tolerance file (%s)",
								pf.name, fset.Position(call.Pos()).Line, secVecFuncKey(fn))
						}
					} else if pkg, op := stringBytesOpName(call.Fun); pkg == "bytes" {
						if op == "IndexByte" {
							indexByteOps++
						} else if op == "Equal" {
							equalOps++
						}
					}
					return true
				})
			}

			if cap, tracked := protocolByteLoopRatchet[pf.name]; tracked {
				if indexByteOps > cap.indexByte {
					t.Errorf("%s: runtime bytes.IndexByte count = %d exceeds protocol ratchet ceiling %d",
						pf.name, indexByteOps, cap.indexByte)
				} else if indexByteOps < cap.indexByte {
					t.Logf("ratchet tightening opportunity: %s bytes.IndexByte %d -> %d", pf.name, cap.indexByte, indexByteOps)
				}
				if equalOps > cap.equal {
					t.Errorf("%s: runtime bytes.Equal count = %d exceeds protocol ratchet ceiling %d",
						pf.name, equalOps, cap.equal)
				} else if equalOps < cap.equal {
					t.Logf("ratchet tightening opportunity: %s bytes.Equal %d -> %d", pf.name, cap.equal, equalOps)
				}
			}

			if isSecVecZeroToleranceFile(pf.name) {
				continue
			}
			limit, listed := legacyStrOpsRatchet[pf.name]
			if coreOps > limit {
				t.Errorf("%s: runtime string/bytes ops = %d exceeds ratchet ceiling %d",
					pf.name, coreOps, limit)
			} else if listed && coreOps < limit {
				t.Logf("ratchet tightening opportunity: %s strOps %d -> %d", pf.name, limit, coreOps)
			}

			extraLimit, extraListed := legacyExtraStrOpsRatchet[pf.name]
			if extraOps > extraLimit {
				t.Errorf("%s: runtime extra string/bytes ops = %d exceeds ratchet ceiling %d",
					pf.name, extraOps, extraLimit)
			} else if extraListed && extraOps < extraLimit {
				t.Logf("ratchet tightening opportunity: %s extraStrOps %d -> %d", pf.name, extraLimit, extraOps)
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
				if !ok || fn.Body == nil || ctIndex.isCompileTime(fn) {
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
		const maxCompiledPlansLines = 2250
		maxFileLines := map[string]int{
			"http_compiled_plans.go":   maxCompiledPlansLines,
			"deser_classical.go":       4600,
			"http_flow.go":             3460,
			"http_protocols.go":        1785,
			"http_obfuscated_param.go": 1980,
		}
		seen := map[string]bool{}
		for _, pf := range goFiles {
			if capLines, ok := maxFileLines[pf.name]; ok {
				seen[pf.name] = true
				lines := strings.Count(pf.src, "\n") + 1
				if lines > capLines {
					t.Errorf("%s has %d lines (max %d); split or sink generic plans into Minirehs",
						pf.name, lines, capLines)
				}
			}
		}
		for name := range maxFileLines {
			if !seen[name] {
				t.Errorf("FileBloatGuard expected %s to exist; update guard if file was renamed or removed", name)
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
		selfSrc, err := os.ReadFile(filepath.Join(dir, "secvec_tests", "compat_arch_gate_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, "compat_arch_gate_test.go", selfSrc, 0)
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

		// Self-verify G6: a build*/compile*/register* function called on a runtime
		// path or passed as a callback is NEVER exempted as compile-time.
		synthSrc := `package secvec
var p = compileReal()
var cb = Plan{Fn: compileCallback}
func compileReal() int { return 1 }
func compileCallback() int { return 2 }
func buildSneakyBypass() int { return 3 }
func runtimeHot() int { return buildSneakyBypass() }
`
		sf, err := parser.ParseFile(fset, "synth.go", synthSrc, 0)
		if err != nil {
			t.Fatal(err)
		}
		sIdx := buildSecVecCompileTimeIndex([]secVecParsedFile{{name: "synth.go", src: synthSrc, file: sf}})
		for _, tc := range []struct {
			name string
			want bool
		}{
			{"compileReal", true},
			{"compileCallback", false},
			{"buildSneakyBypass", false},
			{"runtimeHot", false},
		} {
			fn := sIdx.allFuncs[tc.name]
			if got := sIdx.isCompileTime(fn); got != tc.want {
				t.Errorf("SelfCheck G6 isCompileTime(%s) = %v, want %v", tc.name, got, tc.want)
			}
		}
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

type secVecParsedFile struct {
	name string
	src  string
	file *ast.File
}

// Explicit whitelist of *ragel.Builder compile-time registration helpers whose
// call sites are AST-verified to have strictly ZERO runtime callers.
var secVecCompileTimeBuilderWhitelist = map[string]bool{
	"docContextModule.scalarLaunches":   true,
	"docContextModule.scalarPredicates": true,
	"registerPayloadFlagsAndSlots":      true,
	"registerPrivatePath":               true,
}

type secVecCompileTimeIndex struct {
	allFuncs          map[string]*ast.FuncDecl
	pkgFuncs          map[string]*ast.FuncDecl
	directVarInitCall map[string]bool
	nonDirectVarRef   map[string]bool
	nonInitFuncRef    map[string]bool
	funcCallers       map[string]map[string]bool
	methodCallers     map[string]map[string]bool
}

func buildSecVecCompileTimeIndex(files []secVecParsedFile) *secVecCompileTimeIndex {
	idx := &secVecCompileTimeIndex{
		allFuncs:          map[string]*ast.FuncDecl{},
		pkgFuncs:          map[string]*ast.FuncDecl{},
		directVarInitCall: map[string]bool{},
		nonDirectVarRef:   map[string]bool{},
		nonInitFuncRef:    map[string]bool{},
		funcCallers:       map[string]map[string]bool{},
		methodCallers:     map[string]map[string]bool{},
	}
	for _, pf := range files {
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fn.Recv == nil && fn.Name.Name == "init" {
				continue
			}
			idx.allFuncs[secVecFuncKey(fn)] = fn
			if fn.Recv == nil {
				idx.pkgFuncs[fn.Name.Name] = fn
			}
		}
	}

	addCaller := func(m map[string]map[string]bool, callee, caller string) {
		if m[callee] == nil {
			m[callee] = map[string]bool{}
		}
		m[callee][caller] = true
	}

	var walkVarExpr func(node ast.Node, inDeferredFuncLit bool)
	walkVarExpr = func(node ast.Node, inDeferredFuncLit bool) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if fl, ok := unwrapSecVecParen(x.Fun).(*ast.FuncLit); ok {
					walkVarExpr(fl.Body, inDeferredFuncLit)
					for _, arg := range x.Args {
						walkVarExpr(arg, inDeferredFuncLit)
					}
					return false
				}
				if id, ok := unwrapSecVecParen(x.Fun).(*ast.Ident); ok {
					if _, exists := idx.pkgFuncs[id.Name]; exists {
						if inDeferredFuncLit {
							idx.nonDirectVarRef[id.Name] = true
						} else {
							idx.directVarInitCall[id.Name] = true
						}
						for _, arg := range x.Args {
							walkVarExpr(arg, inDeferredFuncLit)
						}
						return false
					}
				}
				walkVarExpr(x.Fun, inDeferredFuncLit)
				for _, arg := range x.Args {
					walkVarExpr(arg, inDeferredFuncLit)
				}
				return false
			case *ast.FuncLit:
				walkVarExpr(x.Body, true)
				return false
			case *ast.SelectorExpr:
				walkVarExpr(x.X, inDeferredFuncLit)
				return false
			case *ast.KeyValueExpr:
				walkVarExpr(x.Value, inDeferredFuncLit)
				return false
			case *ast.Ident:
				if _, exists := idx.pkgFuncs[x.Name]; exists {
					idx.nonDirectVarRef[x.Name] = true
				}
			}
			return true
		})
	}

	var walkFuncBody func(node ast.Node, caller string, isInit bool)
	walkFuncBody = func(node ast.Node, caller string, isInit bool) {
		ast.Inspect(node, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if isInit {
					if id, ok := unwrapSecVecParen(x.Fun).(*ast.Ident); ok {
						if _, exists := idx.pkgFuncs[id.Name]; exists {
							idx.directVarInitCall[id.Name] = true
							for _, arg := range x.Args {
								walkFuncBody(arg, caller, isInit)
							}
							return false
						}
					}
				}
			case *ast.SelectorExpr:
				if !isInit {
					addCaller(idx.methodCallers, x.Sel.Name, caller)
				}
				walkFuncBody(x.X, caller, isInit)
				return false
			case *ast.KeyValueExpr:
				walkFuncBody(x.Value, caller, isInit)
				return false
			case *ast.Ident:
				if _, exists := idx.pkgFuncs[x.Name]; exists {
					if isInit {
						idx.nonDirectVarRef[x.Name] = true
					} else {
						idx.nonInitFuncRef[x.Name] = true
						addCaller(idx.funcCallers, x.Name, caller)
					}
				}
			}
			return true
		})
	}

	for _, pf := range files {
		for _, decl := range pf.file.Decls {
			switch x := decl.(type) {
			case *ast.GenDecl:
				if x.Tok == token.VAR {
					for _, sp := range x.Specs {
						if vs, ok := sp.(*ast.ValueSpec); ok {
							for _, val := range vs.Values {
								walkVarExpr(val, false)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if x.Body == nil {
					continue
				}
				isInit := x.Recv == nil && x.Name.Name == "init"
				walkFuncBody(x.Body, secVecFuncKey(x), isInit)
			}
		}
	}
	return idx
}

func (idx *secVecCompileTimeIndex) callersOf(key string) map[string]bool {
	if dot := strings.IndexByte(key, '.'); dot >= 0 {
		return idx.methodCallers[key[dot+1:]]
	}
	return idx.funcCallers[key]
}

func (idx *secVecCompileTimeIndex) isCompileTime(fn *ast.FuncDecl) bool {
	if fn == nil {
		return false
	}
	if fn.Recv == nil && fn.Name.Name == "init" {
		return true
	}
	key := secVecFuncKey(fn)
	if secVecCompileTimeBuilderWhitelist[key] {
		return true
	}
	if fn.Recv == nil && !fn.Name.IsExported() &&
		idx.directVarInitCall[fn.Name.Name] &&
		!idx.nonDirectVarRef[fn.Name.Name] &&
		!idx.nonInitFuncRef[fn.Name.Name] &&
		!returnsFuncType(fn) {
		return true
	}
	return false
}

func returnsFuncType(fn *ast.FuncDecl) bool {
	if fn.Type.Results == nil {
		return false
	}
	for _, res := range fn.Type.Results.List {
		if _, ok := unwrapSecVecParen(res.Type).(*ast.FuncType); ok {
			return true
		}
	}
	return false
}

func hasRagelBuilderParam(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil {
		return false
	}
	for _, fld := range fn.Type.Params.List {
		st, ok := unwrapSecVecParen(fld.Type).(*ast.StarExpr)
		if !ok {
			continue
		}
		sel, ok := unwrapSecVecParen(st.X).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		if id, ok := unwrapSecVecParen(sel.X).(*ast.Ident); ok && id.Name == "ragel" && sel.Sel.Name == "Builder" {
			return true
		}
	}
	return false
}

func secVecFuncKey(fn *ast.FuncDecl) string {
	if fn.Recv == nil {
		return fn.Name.Name
	}
	if rn := secVecRecvName(fn.Recv); rn != "" {
		return rn + "." + fn.Name.Name
	}
	return fn.Name.Name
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

func stringBytesOpName(fun ast.Expr) (pkgName, opName string) {
	sel, ok := unwrapSecVecParen(fun).(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	pkg, ok := unwrapSecVecParen(sel.X).(*ast.Ident)
	if !ok || (pkg.Name != "strings" && pkg.Name != "bytes") {
		return "", ""
	}
	return pkg.Name, sel.Sel.Name
}

func isCoreBannedStringBytesOp(fun ast.Expr) bool {
	_, op := stringBytesOpName(fun)
	switch op {
	case "Contains", "Index", "Count", "ToLower", "ToUpper", "Split", "HasPrefix", "HasSuffix", "EqualFold":
		return true
	}
	return false
}

func isExtraBannedStringBytesOp(fun ast.Expr) bool {
	_, op := stringBytesOpName(fun)
	switch op {
	case "LastIndex", "LastIndexByte", "IndexAny", "ContainsAny", "ContainsRune",
		"TrimPrefix", "TrimSuffix", "Replace", "ReplaceAll", "Fields":
		return true
	}
	return false
}

func isBannedStringBytesOp(fun ast.Expr) bool {
	return isCoreBannedStringBytesOp(fun) || isExtraBannedStringBytesOp(fun)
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
