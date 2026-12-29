package secvec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestZeroImperativeStringRescans enforces at AST level that the hot payload/document
// embedding pipeline uses one merged declarative Ragel ScanStream walk with zero
// "bytes" imports, zero imperative strings rescan calls, and zero secondary ScanStream helpers.
func TestZeroImperativeStringRescans(t *testing.T) {
	files := []string{
		"payload_embed.go",
		"payload_field_decode.go",
		"field_projections.go", "destination_plan.go",
		"field_literals.go", "field_binding.go",
		"http_field_plan.go", "http_admission.go", "http_admission_text.go", "http_cookie_apply.go", "http_form_plan.go",
		"island_words.go",
		"island_symbols.go",
		"payload_primitives.go",
		"payload_scalar_proof.go",
		"payload_scalar_literals.go",
		"http_behavior.go",
		"http_arena_dispatch.go",
		"morpheme_field.go",
		"morpheme_detection.go",
		"document.go",
		"segmenter.go",
		"canonical.go",
		"compiled_rules.go", "http_reference_column.go", "plans/accept.go",
		"fact_actions.go", "fact_sections.go", "projection_demands.go",
		"vector_math.go", "fact_plan.go", "fact_input.go", "fact_terminal.go", "fact_project.go", "fact_cookie.go", "fact_session.go", "fact_prediction.go", "fact_scalar.go", "fact_column.go", "scalar_retention.go",
	}
	files = append(files, declarationSources(t)...)
	ruleFiles, err := filepath.Glob("rules_*.go")
	if err != nil {
		t.Fatalf("glob rules_*.go failed: %v", err)
	}
	files = append(files, ruleFiles...)

	bannedStringsFuncs := map[string]bool{
		"Contains":      true,
		"ContainsAny":   true,
		"ContainsRune":  true,
		"HasPrefix":     true,
		"HasSuffix":     true,
		"Index":         true,
		"IndexAny":      true,
		"IndexByte":     true,
		"IndexFunc":     true,
		"LastIndex":     true,
		"LastIndexAny":  true,
		"LastIndexByte": true,
		"LastIndexFunc": true,
		"Count":         true,
		"Trim":          true,
		"TrimLeft":      true,
		"TrimRight":     true,
		"TrimSpace":     true,
		"TrimPrefix":    true,
		"TrimSuffix":    true,
	}
	bannedHelpers := map[string]bool{
		"hasPrefixFold":                 true,
		"hasSuffixFold":                 true,
		"indexFoldASCII":                true,
		"hasFoldLiteral":                true,
		"lowerView":                     true,
		"scanTextRuleFlags":             true,
		"scanHTTPWireFlags":             true,
		"interiorTLDConfusion":          true,
		"navigationHostView":            true,
		"remoteFileInclusionProofClean": true,
		"decodePunycodeLabel":           true,
	}

	fset := token.NewFileSet()
	for _, fname := range files {
		f, err := parser.ParseFile(fset, fname, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", fname, err)
		}
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "bytes" {
				t.Errorf("%s: forbidden import \"bytes\" in single-walk pipeline", fname)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			pos := fset.Position(call.Pos())
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				if bannedHelpers[fn.Name] {
					t.Errorf("%s:%d: forbidden imperative helper call %s()", fname, pos.Line, fn.Name)
				}
			case *ast.SelectorExpr:
				if bannedHelpers[fn.Sel.Name] {
					t.Errorf("%s:%d: forbidden imperative helper call %s()", fname, pos.Line, fn.Sel.Name)
				}
				if pkg, ok := fn.X.(*ast.Ident); ok && pkg.Name == "strings" && bannedStringsFuncs[fn.Sel.Name] {
					t.Errorf("%s:%d: forbidden rescan call strings.%s()", fname, pos.Line, fn.Sel.Name)
				}
			}
			return true
		})
	}

	eng := getRulesEngine()
	if mods := eng.prog.Modules(); len(mods) != 6 {
		t.Fatalf("expected 6 merged Ragel modules, got %d (%v)", len(mods), mods)
	}
	if nProd := eng.prog.NumProductDFAs(); nProd < 1 {
		t.Fatalf("expected >= 1 compiled ProductDFA, got %d", nProd)
	}
	if info := eng.prog.Info(); info.NumAlwaysOn != 0 {
		t.Fatalf("expected 0 always-on Teddy patterns, got %d", info.NumAlwaysOn)
	}
}

// Field-side rules receive facts. Reintroducing a local scan or fallback
// substring matcher here would undo the work sharing between consumers.
func TestCompiledFieldPlansDoNotRescan(t *testing.T) {
	fset := token.NewFileSet()
	for _, name := range []string{"field_literals.go", "scalar_record_plan.go", "http_scalar_plan.go", "http_scalar_flow.go", "http_scalar_observer.go", "http_field_plan.go", "http_admission.go", "http_admission_text.go", "plans/cookie/plan.go", "http_cookie_apply.go", "internal/fieldplan/field_schema.go", "internal/fieldplan/http_parameter_schema.go", "http_form_plan.go", "field_projections.go", "field_binding.go", "field_name_plan.go", "http_fast_ascii.go", "destination_plan.go", "island_words.go"} {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, node := range f.Decls {
			fn, ok := node.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.ForStmt, *ast.RangeStmt:
					if rng, ok := v.(*ast.RangeStmt); ok && name == "http_admission_text.go" && fn.Name.Name == "compileAdmissionText" {
						if call, ok := rng.X.(*ast.CallExpr); ok && len(call.Args) == 0 {
							if ref, ok := call.Fun.(*ast.SelectorExpr); ok && ref.Sel.Name == "PrototypeLiterals" {
								if pkg, ok := ref.X.(*ast.Ident); ok && pkg.Name == "fieldplan" {
									break
								}
							}
						}
						if table, ok := rng.X.(*ast.Ident); ok && table.Name == "values" {
							break
						}
					}
					if rng, ok := v.(*ast.RangeStmt); ok && name == "http_form_plan.go" && fn.Name.Name == "compileFormFields" {
						if table, ok := rng.X.(*ast.Ident); ok && table.Name == "segmentByte" {
							break
						} // compile-time byte classes
					}
					pairCursor := name == "http_cookie_apply.go" && fn.Name.Name == "consumeCookiePairs" || name == "http_form_plan.go" && fn.Name.Name == "extractPairs"
					if loop, ok := v.(*ast.ForStmt); ok && pairCursor {
						if call, ok := loop.Cond.(*ast.CallExpr); ok {
							if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Next" {
								break // typed pair cursor, not a loop over input bytes
							}
						}
					}
					if name != "field_projections.go" || fn.Name.Name != "release" {
						t.Errorf("%s: put byte parsing in the compiled field plan", fset.Position(n.Pos()))
					}
				case *ast.CallExpr:
					var callee string
					switch c := v.Fun.(type) {
					case *ast.Ident:
						callee = c.Name
					case *ast.SelectorExpr:
						callee = c.Sel.Name
					}
					switch callee {
					case "hasToken", "otHas", "otIndexAt", "seekToken", "fastSeekFoldedVerified", "fastSeekLowerNeedle", "fastSeekTokenAnyFold", "ScanStream", "ScanRegion":
						t.Errorf("%s: %s cannot rescan a projected field", fset.Position(n.Pos()), callee)
					}
				}
				return true
			})
		}
	}
}

// Position queries on subspans must not grow local byte walkers again.
func TestLiteralQueryOwnership(t *testing.T) {
	fset := token.NewFileSet()
	for _, path := range []string{"byte_spans.go", "http_deobfuscate.go", "http_screen.go", "http_orm_sql_verify.go", "deser_classical.go", "http_cookie_assignment.go", "http_protocols.go", "field_binding.go", "sparse_active_v042.go", "http_behavior.go"} {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			switch fn.Name.Name {
			case "classicalKeyMayChangeView", "fastClassicalKeyMayChangeView", "hasBeanOrBracketPrototypePath", "hasPrototypePollutionPath", "isPolymorphicTypeKeyName", "containsAnyFold", "indexFoldASCII", "indexFoldBytes", "firstByteSpan", "foldedPairStart", "fastSeekFoldedVerified", "containsScalarFold":
				t.Errorf("%s: retired literal walker %s", fset.Position(fn.Pos()), fn.Name.Name)
			case "fastSeekLowerNeedle", "fastSeekTokenAnyFold", "containsMIMEFoldASCII", "bindingOf", "binding", "hasNameToken":
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch n.(type) {
					case *ast.ForStmt, *ast.RangeStmt:
						t.Errorf("%s: use the declared literal plan", fset.Position(n.Pos()))
					}
					return true
				})
			}
		}
	}
}
