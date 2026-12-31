package secvec_tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestDetachedOperandFacts(t *testing.T) {
	b := ragel.NewBuilder()
	id := b.Chain("item", 0, ragel.Step(ragel.Alt(b.Lit("|blue|"), b.Lit(";blue;"), b.Lit("& More "))))
	vecplan.DeclareOperandWindow(b, id)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, q := range []*ragel.Program{p, p.PureGoView()} {
		w, err := q.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		scan := func(s string, tr ragel.TrackKind) (vecplan.OperandFacts, bool) {
			input := []byte(s)
			_, e := q.ScanStream(input, 0, ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 4096, CollectMorphology: true, CollectChainPositions: true}, w)
			if e != nil {
				t.Fatal(e)
			}
			facts, ok := vecplan.CaptureOperand(w.Actions(), tr, id, &w.Stats, w.Coordinates())
			clear(input)
			clear(w.NormBytes())
			return facts, ok
		}
		for _, c := range []struct {
			name, input string
			t           ragel.TrackKind
			want        projector.LabelPlacement
		}{
			{"words", "red|blue|green", 0, projector.WordList},
			{"short", "red|blue|xl", 0, projector.NoPlacement},
			{"long", "red|blue|green|white", 0, projector.WordList},
			{"aligned", "red%7Cblue%7Cgreen", 1, projector.WordList},
			{"mixed", "red%7Cblue|green", 1, projector.NoPlacement},
			{"tag", "{\"color\":\"red;blue;green;white\"}", 0, projector.TagList},
			{"tag delimiter", "{\"color\":\"red;blue;green|white\"}", 0, projector.NoPlacement},
			{"title", "Waterside Travel & More | Weekend", 0, projector.Caption},
			{"incomplete title", "Waterside Travel & More | X", 0, projector.NoPlacement},
		} {
			v, ok := scan(c.input, c.t)
			if !ok {
				t.Fatalf("%s missing context", c.name)
			}
			if _, active := scan("unrelated", 0); active {
				t.Fatal("unmatched field published a context")
			}
			if got := projector.OperandPosition(v, false); got != c.want {
				t.Errorf("%s got %v want %v", c.name, got, c.want)
			}
		}
	}
}

// Reject re-entry via helpers as well as a direct invocation at the caller.
func TestRetiredSpanReaders(t *testing.T) {
	// Inspect the entire production surface. A reader cannot escape this
	// check because its old file was retired, split or renamed.
	var files []string
	for _, dir := range []string{".", "plans", "vecplan", "projector"} {
		root := filepath.Join("..", dir)
		if err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if dir == "." && file != root {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go") {
				files = append(files, file)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(files) == 0 {
		t.Fatal("empty production audit")
	}
	for _, file := range files {
		set := token.NewFileSet()
		f, e := parser.ParseFile(set, file, nil, parser.SkipObjectResolution)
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
