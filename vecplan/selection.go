package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Outputs in SelectionForms order. The two text plans use identical
// classifiers and bracket semantics.
const (
	SelectionPlain = 1 << iota
	SelectionLayout
	SelectionLocal
)

const (
	SelectionBlocked ragel.Class = 1 << iota
	SelectionPrivate
)

func compileSelectionText(includePrototype bool) *ragel.TextPlan {
	s := ragel.TextSpec{Forms: selectionForms, Brackets: "{}"}
	add := func(class ragel.Class, word string) {
		s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: word, Match: ragel.WordContains, Class: class, FoldASCII: true})
	}
	for _, word := range []string{"--", "{{", "...."} {
		add(SelectionBlocked, word)
	}
	add(SelectionPrivate, "__")
	if includePrototype {
		for _, l := range fieldplan.PrototypeLiterals() {
			add(SelectionBlocked, l.Text)
		}
	}
	p, err := ragel.CompileTextPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}

var (
	selectionFull      = compileSelectionText(true)
	selectionProjected = compileSelectionText(false)
)

// SelectionText returns the immutable grammar. If the field already
// supplies a complete prototype projection, omit that dictionary here.
func SelectionText(hasProjection bool) *ragel.TextPlan {
	if hasProjection {
		return selectionProjected
	}
	return selectionFull
}

// SelectionFacts holds the final values needed by the feature projection.
// The reader and its spelling are not retained.
type SelectionFacts struct {
	Forms                            uint64
	Classes                          ragel.Class
	Depth, MinDepth, MaxDepth, Opens int
}

// CommittedSelection snapshots a successfully completed text reader.
func CommittedSelection(r *ragel.TextReader) SelectionFacts {
	return SelectionFacts{Forms: r.Forms, Classes: r.Classes, Depth: r.Depth, MinDepth: r.MinDepth, MaxDepth: r.MaxDepth, Opens: r.Opens}
}
