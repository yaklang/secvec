package secvec_tests

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func recvTypeIdentName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	t := recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// Check production variants, even ones omitted by local build tags.
// This is a tombstone list for deleted declarations. The separate
// fact-only build and decision contract police ownership of new code.
func checkRetiredFieldSource(name string, src []byte) error {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	if f.Name.Name != "secvec" {
		return nil
	}
	if strings.HasPrefix(filepath.Base(name), "http_") {
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				switch id.Name {
				case "summarizePreScannedSegment", "projectScannedSegment":
					err = fmt.Errorf("HTTP lanes cannot invoke a document projection via %s", id.Name)
				}
			}
			return err == nil
		})
		if err != nil {
			return err
		}
	}
	for _, d := range f.Decls {
		switch v := d.(type) {
		case *ast.FuncDecl:
			switch v.Name.Name {
			case "receiveField", "observeOutput", "admitSparseLayoutOutput", "admitSharedLayoutOutput", "projectRegionRank":
				ast.Inspect(v, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok {
						switch id.Name {
						case "rawSlices", "Scratch", "NormBytes", "ScanStream", "scanStream":
							err = fmt.Errorf("post-push output consumer %s depends on retired input %s", v.Name.Name, id.Name)
						}
					}
					return err == nil
				})
				if err != nil {
					return err
				}
			case "mayCaptureDestination", "knownPercentLayer", "needsTailLimit", "fieldCannotOverflowStats", "excludesFilename", "finishedRole", "requiredRank", "resolveMorphology", "rankObserved", "projectWord", "commitProjected", "admitWord", "wordNeedsStructure", "wordNeedsTransfer", "admitReference", "commitSparseOutput", "projectPublicReference", "admitRegion", "admit", "fieldRole", "recordAnomalousField", "registerField", "traceActivity", "commitZeroSignalValue", "commitZeroSignalDetail", "bindScalarProjection", "rankFieldPrefix", "commitPinnedProjection":
				ast.Inspect(v, func(n ast.Node) bool {
					id, ok := n.(*ast.Ident)
					if ok {
						switch id.Name {
						case "rawSlices", "Scratch", "scalarCandidates", "projectLivePrefix", "projectScannedToken", "scanStream", "ScanStream", "NormBytes", "embed":
							err = fmt.Errorf("input capability %s in committed projection %s", id.Name, v.Name.Name)
						}
					}
					return err == nil
				})
				if err != nil {
					return err
				}
			case "consume":
				if v.Recv == nil || recvTypeIdentName(v.Recv) == "HTTPRegionWorkspace" {
					return fmt.Errorf("retired field operation %s", v.Name.Name)
				}
			case "argumentBehavior", "argumentVote", "projectLivePrefix", "evalOpenRedirFromScratch", "isWellFormedMultipartPayloadBlock", "isCleanPublicDOCTYPE", "isUnsignedTrailingDotJWTTrack", "isJSXOrActionsDoubleBracesTrack", "isBenignRelativeDocOrCodePathTrack", "hasTrailingBareShellCmdTrack", "countHighUTF8Bytes", "webReferer", "trySkipPostC99ZeroSignal", "trySkipSharedPostC99ZeroSignalRun", "markerCandidate", "packedRPCPadding", "isolatedTerminator", "finishFieldSubscriptions", "traceLane", "captureLane", "projectScannedWord", "projectRawWord", "projectScannedToken", "projectTextMorphology", "urlRegisterActive", "projectScannedObserver", "projectSparseObserver", "skipZeroSignalValueStats", "launchReceiverIs", "inlineOperand", "processAPI", "beginTool", "endpointTool", "dnsRecordType", "shellOption", "shellHead", "acceptOption", "acceptOperation", "accessFile",
				"streamConfiguration", "processDestination", "processAddress", "transferProbe", "zipTestCommand", "mailLogCommand", "remoteDocumentConversion",
				"commandFile", "stagedFile", "nativePath", "nativeName", "variableName",
				"decimalWord", "shellOperation", "shellSetting", "simpleKeyPath", "stagedNativeFile",
				"outstandingRank", "corroborateMorphology", "inspectSparseLayout", "inspectSharedLayout",
				"canSkipPostC99Obfuscation", "skipBehaviorObfuscation", "commitSparsePrefix", "prepareSparsePrefix",
				"trySkipPreC99ZeroSignal", "tryVerifyPreC99PureASCIIZeroSignal", "isStrictCleanStandardHeaderPreC99":
				return fmt.Errorf("retired field operation %s", v.Name.Name)
			}
		case *ast.GenDecl:
			for _, sp := range v.Specs {
				if t, ok := sp.(*ast.TypeSpec); ok && (t.Name.Name == "inlineCall" || t.Name.Name == "callOperand") {
					return fmt.Errorf("retired field state %s", t.Name.Name)
				}
			}
		}
	}
	base := filepath.Base(name)
	if base == "http_rank_argument.go" || base == "http_value_projection.go" || base == "projection_demands.go" || base == "http_rank_screen.go" || base == "projection_relations.go" || base == "http_rank_relations.go" || base == "http_rank_complete.go" || base == "projection_vector.go" || base == "projection_witness.go" || base == "projection_chains.go" || base == "projection_genre.go" || base == "projection_primitives.go" || base == "projection_statistics.go" || base == "http_rank_observed.go" || base == "http_rank_morphology.go" || base == "http_reference_projection.go" || base == "http_reference_column.go" || base == "http_field_receipt.go" || base == "http_layout_projection.go" || strings.HasPrefix(base, "structural") || strings.HasPrefix(base, "http_semantic_") || base == "payload_interpretation.go" {
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				switch id.Name {
				case "Scratch", "rawSlices", "embed", "NormBytes", "B64Bytes", "TrackSyntax", "SuffixView", "ScanStream", "SetSyntax":
					err = fmt.Errorf("structural consumer depends on %s", id.Name)
				}
			}
			return err == nil
		})
	}
	if base == "http_rank_argument.go" || base == "http_value_projection.go" || base == "projection_demands.go" || base == "http_rank_screen.go" || base == "projection_relations.go" || base == "http_rank_relations.go" || base == "http_rank_complete.go" || base == "projection_vector.go" || base == "projection_witness.go" || base == "projection_chains.go" || base == "projection_genre.go" || base == "projection_primitives.go" {
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				switch id.Name {
				case "byte", "string", "uint8", "unsafe", "embedWorkspace", "payloadRulesEngine", "ReadAt", "ProjectLiterals", "ContainsAny", "CompileFoldedLiteral":
					err = fmt.Errorf("primitive projection can read or recognize a spelling through %s", id.Name)
				}
			}
			return err == nil
		})
	}
	if base == "http_cookie_apply.go" {
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			switch id.Name {
			case "completeLaunchBytes", "launchState":
				err = fmt.Errorf("cookie admission retains legacy launch parser %s", id.Name)
			}
			return err == nil
		})
		if err != nil {
			return err
		}
	}
	if strings.HasPrefix(filepath.Base(name), "fact_") {
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			switch id.Name {
			case "launchState", "completeLaunchBytes", "TokenUnit", "TokenPath", "CallGrammar", "NativeProgram", "ProgramClass", "HTTPRegionWorkspace":
				err = fmt.Errorf("fact consumer obtained a spelling or detector dependency %s", id.Name)
			}
			return err == nil
		})
	}
	return err
}

func TestRetiredFieldSource(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, path := range files {
		name := filepath.Base(path)
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = checkRetiredFieldSource(name, src); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if strings.HasPrefix(name, "fact_") {
			seen++
		}
	}
	if seen == 0 {
		t.Fatal("no fact production sources examined")
	}
	for _, s := range []string{"func projectLivePrefix(){}", "func f(){_ = summarizePreScannedSegment}", "func f(){p.projectScannedSegment()}"} {
		if checkRetiredFieldSource("http_rank_regression.go", []byte("package secvec\n"+s)) == nil {
			t.Errorf("HTTP projection admitted %s", s)
		}
	}
	for _, sample := range []string{"func project(s *ragel.Scratch){}", "func project(){ _=w.embed.sc }", "func project(){ sc.TrackSyntax(0) }"} {
		if checkRetiredFieldSource("structural_regression.go", []byte("package secvec\n"+sample)) == nil {
			t.Fatal("unsealed grammar projection")
		}
	}
	for _, sample := range []string{"func project(s []byte){}", "func project(in *embedWorkspace){}", "func project(e *payloadRulesEngine){}", "func project(s string){}"} {
		if checkRetiredFieldSource("projection_primitives.go", []byte("package secvec\n"+sample)) == nil {
			t.Errorf("primitive projection admitted %s", sample)
		}
	}
	for _, sample := range []string{
		"func captureLane() {}",
		"func registerField() { _=f.rawSlices }",
		"func projectScannedObserver() {}",
		"func projectSparseObserver() {}",
		"func commitZeroSignalValue() { _=w.frame.batch.rawSlices[i] }",
		"func rankFieldPrefix(s *ragel.Scratch){}",
		"func commitPinnedProjection(){ w.projectLivePrefix() }",
		"type inlineCall struct{}",
		"type callOperand = other",
		"func (r *R) processAPI(){}",
		"var f = fieldplan.TokenUnit",
		"func f(){r := launchState{}; _=r}",
		"func (x *HTTPRegionWorkspace) f(){}",
		"func consume() {}",
		"func outstandingRank() {}",
		"func corroborateMorphology() {}",
		"func receiveField() { _ = w.frame.batch.rawSlices }",
		"func observeOutput(s *ragel.Scratch) {}",
	} {
		if checkRetiredFieldSource("fact_bad.go", []byte("//go:build ignore\n\npackage secvec\n"+sample)) == nil {
			t.Fatal("missed forbidden dependency", sample)
		}
	}
	for _, sample := range []string{
		"func f(){ _ = completeLaunchBytes(nil) }",
		"func f(){ var s launchState; _ = s }",
	} {
		if checkRetiredFieldSource("http_cookie_apply.go", []byte("package secvec\n"+sample)) == nil {
			t.Fatal("http_cookie_apply.go admitted legacy dependency", sample)
		}
	}
}
