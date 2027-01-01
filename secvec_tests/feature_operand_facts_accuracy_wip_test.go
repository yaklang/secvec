//go:build secvec_accuracy_wip

package secvec_tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// Reject re-entry via helpers as well as a direct invocation at the caller.
func TestRetiredSpanReaders(t *testing.T) {
	for _, file := range []string{"payload_relation.go", "payload_content.go", "http_values.go", "http_behavior.go", "http_screen.go", "http_compiled_plans.go", "http_regions.go", "rules_script_element.go", "vecplan/link.go", "vecplan/operand.go", "projector/operand.go"} {
		set := token.NewFileSet()
		f, e := parser.ParseFile(set, "../"+file, nil, parser.SkipObjectResolution)
		if e != nil {
			t.Fatal(e)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				switch id.Name {
				case "SpanRelationQuery", "SpanRelLinkedCall", "SpanRelDigitEqBound", "SpanRelScriptTail", "SpanRelLinkCallEnd", "SpanRelReportKeyTail", "SpanRelOperandPlacement", "SpanRelDelimitedExact",
					"locateOperand", "locateOperandSpec", "locateOperandOutput", "captionPrefix", "captionSuffix", "tagNeighbors", "reportQueryState":
					t.Errorf("%s retired reader %s", set.Position(id.Pos()), id.Name)
				}
			}
			return true
		})
	}
}
