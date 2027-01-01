//go:build secvec_accuracy_wip

package secvec_tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// Field-name spelling, the line marker and the role share the header
// grammar. A second name switch in the dissection path would bypass the
// same identity used for trusted names and malformed fields.
func TestHTTPHeaderRoleDispatch(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "http_flow.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{"requestHead.OpenHeader": 0, "requestHead.CloseCookie": 0, "responseHead.SplitHeader": 0}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "dissectHTTP" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch x := call.Fun.(type) {
			case *ast.SelectorExpr:
				id, ok := x.X.(*ast.Ident)
				if !ok {
					return true
				}
				callName := id.Name + "." + x.Sel.Name
				if _, known := seen[callName]; known {
					seen[callName]++
				}
				if callName == "requestHead.SplitHeader" {
					t.Errorf("%s: cookie and physical header must use the same cursor", fset.Position(call.Pos()))
				}
				switch id.Name {
				case "httpHeaderLines", "requestHeaderTokens", "responseHeaderTokens", "requestHTTPPlan", "responseHTTPPlan":
					t.Errorf("%s: use the header frame that owns the wire offset", fset.Position(call.Pos()))
				case "requestHeaderPlan", "responseHeaderPlan":
					if x.Sel.Name == "Prefix" || x.Sel.Name == "Split" {
						t.Errorf("%s: reuse the compiled key identity", fset.Position(call.Pos()))
					}
				}
			case *ast.Ident:
				if x.Name == "hasRawTEAnomaly" {
					t.Errorf("%s: consume the transfer-control projection", fset.Position(call.Pos()))
				}
				if x.Name == "string" && len(call.Args) == 1 {
					if key, ok := call.Args[0].(*ast.Ident); ok && key.Name == "kLow" {
						t.Errorf("%s: use the compiled role for header dispatch", fset.Position(call.Pos()))
					}
				}
			}
			return true
		})
	}
	for name, n := range seen {
		if n != 1 {
			t.Errorf("%s has %d framing sites, want one", name, n)
		}
	}
}

// Consumers of committed fields may not reconstruct the transport.
func TestHTTPCommittedFieldTransport(t *testing.T) {
	files := token.NewFileSet()
	for path, names := range map[string][]string{
		"field_reference_plan.go":       {"redirectSchemeEnd", "qualifiedRedirectHost", "cleanRedirectHost", "bareScore"},
		"rules_uri_ssrf.go":             {"authorityScores", "scoreHostNumbers", "scoreObfuscatedNumericHost", "redirectInput", "useLeadingAuthority", "project", "consume", "OnEOF"},
		"http_wire_integrity.go":        {"parseFlexibleIPv4"},
		"http_field_plan.go":            {"cookieListField", "cookieLabel", "isStrictCleanEmailAddr", "isFastZeroSignalIdentifier", "referencePage", "webPrefix"},
		"rules_launch_assembly.go":      {"commandAssembly"},
		"rules_launch_setting.go":       {"originalLaunch"},
		"rules_launch_spelling.go":      {"escapedNativeProgram"},
		"field_path_labels.go":          {"filenamePath", "hasUploadDirSegment"},
		"rules_upload_artifact.go":      {"extensionClasses", "hasTailExecExt", "hasTailPrimaryScriptExt", "tailSafeExtDot"},
		"payload_embed.go":              {"cleanNumberLiteral", "isStrictCleanNumericScalar"},
		"morpheme_detection.go":         {"captureIslands"},
		"morpheme_field.go":             {"observeScalarTransfer", "mixedToken"},
		"rules_object_template.go":      {"deserLitPreGate"},
		"payload_scalar_proof.go":       {"scalarHead", "scalarProduct", "scalarCue", "canObjectTemplatePreMask"},
		"field_literals.go":             {"objectBoundary", "marshalToken", "escapedSeparator"},
		"island_lamps_v042.go":          {"checkJSONDuplicateKeysAndDepthL2"},
		"http_obfuscated_param.go":      {"matchDirectCore", "matchMarkup", "matchKnownDatabaseSyntax", "matchShellOperands", "matchPeeledCore", "inspectParameterFacts"},
		"http_screen.go":                {"context"},
		"http_html_example.go":          {"verifiedHTMLExample"},
		"http_structure.go":             {"verifiedCaption"},
		"http_structured_doc_verify.go": {"verifiedInertXMLDocument", "verifiedInertCodeConfigSnippet"},
		"http_template_verify.go":       {"verifiedDeclarativeTemplate"},
		"http_orm_sql_field.go":         {"verifiedORMQuery"},
		"http_admission_text.go":        {"tagField", "cookieRecordField", "projectAdmission", "labelRoles", "telemetryField"},
		"plans/browser.go":              {"BrandList", "ClientBrands"},
		"http_compiled_plans.go":        {"outIsCleanClientHintBrandList"},
	} {
		f, err := parser.ParseFile(files, filepath.Join("..", path), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && (fn.Name.Name == "readView" || fn.Name.Name == "readField") && (path == "morpheme_detection.go" || path == "morpheme_field.go") {
				t.Errorf("%s: retired island reader %s", files.Position(fn.Pos()), fn.Name.Name)
			}
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "isStrictCleanClientHintBrandList" {
				t.Errorf("%s: retired client brand parser", files.Position(fn.Pos()))
			}
		}
		for _, name := range names {
			found := false
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name.Name != name {
					continue
				}
				found = true
				if path == "morpheme_detection.go" || path == "morpheme_field.go" {
					// Match the declared fact type and reject a second input channel.
					want := "TerminalTokenFacts"
					if name == "captureIslands" {
						want = "RegionProducts"
					}
					hasFacts := false
					for _, param := range fn.Type.Params.List {
						if sel, ok := param.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == want {
							hasFacts = true
						}
						ast.Inspect(param.Type, func(n ast.Node) bool {
							if x, ok := n.(*ast.Ident); ok {
								switch x.Name {
								case "string", "byte", "uint8", "RegionScope", "Scratch", "RegionOutput":
									t.Errorf("%s: island consumer accepts source access through %s", files.Position(x.Pos()), x.Name)
								}
							}
							return true
						})
					}
					if !hasFacts {
						t.Errorf("%s: %s must receive %s", files.Position(fn.Pos()), name, want)
					}
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if path == "payload_scalar_proof.go" || path == "field_reference_plan.go" || path == "rules_uri_ssrf.go" || path == "http_wire_integrity.go" || path == "http_field_plan.go" || path == "payload_embed.go" || path == "rules_upload_artifact.go" || path == "field_path_labels.go" {
						switch n.(type) {
						case *ast.ForStmt, *ast.RangeStmt:
							t.Errorf("%s: field grammars belong to Minirehs", files.Position(n.Pos()))
						}
					}
					if path == "island_lamps_v042.go" {
						switch n.(type) {
						case *ast.IndexExpr, *ast.ForStmt, *ast.RangeStmt:
							t.Errorf("%s: consume scoped key facts without scanning input", files.Position(n.Pos()))
						}
					}
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					var id string
					switch c := call.Fun.(type) {
					case *ast.Ident:
						id = c.Name
					case *ast.SelectorExpr:
						id = c.Sel.Name
					}
					switch path {
					case "rules_uri_ssrf.go", "field_reference_plan.go", "http_wire_integrity.go", "rules_upload_artifact.go", "payload_embed.go", "http_field_plan.go", "rules_object_template.go", "field_literals.go", "payload_scalar_proof.go":
						switch id {
						case "findByte", "findLastByte", "IndexByte", "LastIndexByte", "seekToken", "hasToken", "hasYsoserialFast", "hasDotMarshalLoadFast", "sliceHasPrefixASCII", "sliceHasSuffixASCII", "sliceEqualASCII":
							t.Errorf("%s: %s must use the compiled field dictionary", files.Position(n.Pos()), name)
						}
					}
					if path == "morpheme_detection.go" || path == "morpheme_field.go" {
						switch id {
						case "readView", "readField", "ReduceField", "FeedProjected", "FeedChunk", "InsertTransportBoundary", "Reset", "Finish", "ScanStream", "ScanRegion", "Raw", "RawBytes", "Bytes", "Scope", "NormBytes", "B64Bytes":
							t.Errorf("%s: field reduction belongs to Minirehs", files.Position(n.Pos()))
						}
					}
					if path == "http_obfuscated_param.go" {
						switch id {
						case "peekPeelCues", "peelBucket", "peelHit":
							t.Errorf("%s: %s must consume committed dictionary facts", files.Position(n.Pos()), name)
						case "IndexByte", "IndexAny", "Contains", "containsAnyFold", "containsMIMEFoldASCII":
							if len(call.Args) > 0 {
								if base, ok := call.Args[0].(*ast.Ident); ok && (base.Name == "b" || base.Name == "p") {
									t.Errorf("%s: repeated whole-view %s in %s", files.Position(n.Pos()), id, name)
								}
							}
						}
					}
					if path == "rules_launch_spelling.go" {
						switch id {
						case "findByte", "findLastByte", "takeOperand", "seekToken":
							t.Errorf("%s: consume the committed marker and word spans", files.Position(n.Pos()))
						}
					}
					switch id {
					case "FeedChunk", "Decode", "unhex", "singlePercentDecodeUTF8", "singlePercentDecodeKeepNul", "unescapeJSONFieldView", "decodeJSONField", "decodeSingleLayerPercentPreC99", "percentDecodePreserveCase":
						t.Errorf("%s: %s must use the committed field spelling", files.Position(n.Pos()), id)
					}
					return true
				})
			}
			if !found {
				t.Errorf("missing tracked field consumer %s in %s", name, path)
			}
		}
	}
}

// Expression policy consumes the declared local grammar. The field
// and component entries must not perform a second lexical pass.
func TestScriptConsumerUsesOneProjection(t *testing.T) {
	files := token.NewFileSet()
	paths := map[string]map[string]string{
		"rules_browser_script.go":    {"read": "Feed", "browserExpression": "read", "browserScriptCandidate": "", "browserFieldCandidate": ""},
		"rules_browser_component.go": {"componentHTML": "EvalComponentBytes"},
	}
	for path, entries := range paths {
		f, err := parser.ParseFile(files, filepath.Join("..", path), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := fn.Name.Name
			if name == "browserExprPreGate" || name == "isBrowserExprKeyword" {
				t.Errorf("unexpected additional gate %s", name)
			}
			call, active := entries[name]
			if !active {
				continue
			}
			delete(entries, name)
			visits := 0
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ForStmt, *ast.RangeStmt:
					t.Errorf("%s: %s must consume field facts", files.Position(n.Pos()), name)
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == call {
						visits++
					}
				}
				return true
			})
			if call != "" && visits != 1 {
				t.Errorf("%s: expected one %s call, got %d", name, call, visits)
			}
		}
		if len(entries) != 0 {
			t.Errorf("unverified consumers in %s: %v", path, entries)
		}
	}
}
