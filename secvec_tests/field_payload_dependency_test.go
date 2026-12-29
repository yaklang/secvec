//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// This checks direct calls and local function references, including
// closures. Method bodies on the new result consumers are roots themselves.
// This deliberately does not try to infer dynamic interface targets.
func payloadDependencies(fset *token.FileSet, files []*ast.File) error {
	pending := []string{"AnalyzeDocument", "AnalyzeDocumentTopN", "AnalyzeDocumentChecked", "AnalyzeDocumentWithProjection", "EmbedPayload", "EmbedPayload2x", "EmbedPayload4x", "EmbedPayloadInto", "EmbedPayloadWithProfile", "EmbedPayloadString", "EmbedPayload2xString", "EmbedPayload4xString", "EmbedPayloadBatch", "EmbedPayload2xBatch", "EmbedPayload2xBatchWithProfile"}
	declarations := make(map[string]ast.Node)
	for _, file := range files {
		for _, d := range file.Decls {
			switch x := d.(type) {
			case *ast.FuncDecl:
				name := x.Name.Name
				switch name {
				case "collectSelectedWitness", "collectSegmentWitness", "projectScannedSegment":
					return fmt.Errorf("%s: retired raw witness or projection %s", fset.Position(x.Pos()), name)
				}
				if x.Recv != nil {
					typ := x.Recv.List[0].Type
					if ptr, ok := typ.(*ast.StarExpr); ok {
						typ = ptr.X
					}
					id, ok := typ.(*ast.Ident)
					if !ok {
						continue
					}
					if id.Name == "payloadProjection" && (name == "embed" || name == "batch" || name == "analyzeDocument" || name == "analyzeDocumentCore" || name == "analyzeSegments") {
						return fmt.Errorf("%s: retired payload constructor", fset.Position(x.Pos()))
					}
					switch id.Name {
					case "EdgeGuard":
						if name != "InspectPayloadAt" {
							continue
						}
						name = id.Name + "." + name
						pending = append(pending, name)
					case "detectionColumn", "segmentWitness", "payloadColumn", "payloadActions", "vectorFrame", "documentProjection", "parameterResult", "parameterColumn", "parameterColumns", "assignmentPool":
						name = id.Name + "." + name
						pending = append(pending, name)
					default:
						continue
					}
				}
				declarations[name] = x
			case *ast.GenDecl:
				if x.Tok != token.VAR {
					continue
				}
				for _, v := range x.Specs {
					value := v.(*ast.ValueSpec)
					for _, n := range value.Names {
						declarations[n.Name] = v
					}
				}
			}
		}
	}
	var failure error
	seen := make(map[string]bool)
	for len(pending) > 0 && failure == nil {
		name := pending[0]
		pending = pending[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		node := declarations[name]
		if node == nil {
			return fmt.Errorf("lost projection entry %s", name)
		}
		submissions := 0
		ast.Inspect(node, func(n ast.Node) bool {
			if failure != nil {
				return false
			}
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if fn, ok := node.(*ast.FuncDecl); ok && id == fn.Name {
				return true
			}
			if name == "EdgeGuard.InspectPayloadAt" {
				switch id.Name {
				case "projectDocument":
					submissions++
				case "analyzeDocumentInternal", "AnalyzeDocumentChecked", "AnalyzeDocumentTopN", "AnalyzeDocumentWithProjection":
					failure = fmt.Errorf("edge report starts a second analysis via %s", id.Name)
					return false
				}
			}
			switch id.Name {
			case "inspectMaskedClassical", "inspectGhostBitsWithStats", "classicalView", "NormBytes", "getRulesEngine", "embedWorkspace", "payloadRulesEngine", "payloadProjection",
				"ScanStream", "ScanStreamBatch", "ScanStreamRegions", "RescanViews", "projectScannedSegment",
				"evaluatePreScannedSegmentVector", "evaluateSegmentVector", "summarizePreScannedSegment",
				"readTerminal", "splitSegmentsInto", "focusSegment", "analyzeDocumentCore", "evalStreamedSegment", "isHighDensityEscapeSlice", "AnalyzeDocument", "sampleLargeDocument", "tightenParagraphOrRecordBounds", "tightenNeedleBounds",
				"embedPayload2xBatch", "embedBatchWorkspace", "Upgrade2xWithWire", "newPayloadStream", "payloadStreamUsing",
				"readView", "reduceRegion":
				failure = fmt.Errorf("%s: %s reaches %s", fset.Position(id.Pos()), name, id.Name)
				return false
			}
			if declarations[id.Name] != nil && !seen[id.Name] {
				pending = append(pending, id.Name)
			}
			return true
		})
		if name == "EdgeGuard.InspectPayloadAt" && submissions != 1 && failure == nil {
			return fmt.Errorf("edge decision projected %d times", submissions)
		}
	}
	return failure
}

func TestPayloadColumnsUseCommittedFacts(t *testing.T) {
	fset := token.NewFileSet()
	names, err := filepath.Glob("../*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, path := range names {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	if err := payloadDependencies(fset, files); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		"func projectScannedSegment(){}", "func collectSegmentWitness(){}", "func collectSelectedWitness(){}",
		"func (w *segmentWitness) resolve(){x()};func x(){inspectMaskedClassical()}",
		"func (c *detectionColumn) capture(){ x.NormBytes() }",
	} {
		f, e := parser.ParseFile(fset, "column.go", "package secvec;"+body, parser.SkipObjectResolution)
		if e != nil {
			t.Fatal(e)
		}
		if payloadDependencies(fset, []*ast.File{f}) == nil {
			t.Fatalf("uncommitted payload source admitted: %s", body)
		}
	}
	injectedReport, err := parser.ParseFile(fset, "report.go", "package secvec\nfunc AnalyzeDocument(){foo()}\nfunc foo(){readTerminal()}", parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if e := payloadDependencies(fset, append(files, injectedReport)); e == nil || !strings.Contains(e.Error(), "readTerminal") {
		t.Fatalf("report reentry escaped check: %v", e)
	}
	injected, err := parser.ParseFile(fset, "reentry.go", "package secvec\nfunc EmbedPayload(){indirect()}\nfunc indirect(){getRulesEngine()}", parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if e := payloadDependencies(fset, append(files, injected)); e == nil || !strings.Contains(e.Error(), "getRulesEngine") {
		t.Fatalf("indirect reentry escaped check: %v", e)
	}
}
