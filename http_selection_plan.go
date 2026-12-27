package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	selectionPlain = 1 << iota
	selectionLayout
	selectionLocal
	selectionRead
)

// An HTTP field and a standalone diagnostic have different alphabets.
// Both forms and their vetoes consume the same bytes. The grammar does
// not turn a complete document into an admission or suppression decision.
const (
	selectionStart = `[ \t\r\n]*(?:\{|(?i:query|mutation|subscription|fragment))`
	selectionItem  = `[a-zA-Z0-9_ \t\r\n!,():@{}-]|\$[a-zA-Z_]|\.\.\.`
	layoutEscape   = `\\[nrt]|\\"\\"`
)

var selectionForms = fieldplan.CompileWireForms(
	selectionStart+`(?:`+selectionItem+`)*`,
	selectionStart+`(?:`+selectionItem+`|`+layoutEscape+`)*`,
	`(?:query[ {\n]|fragment )[a-zA-Z0-9_ \t\r\n,{}]*`,
)

const (
	selectionBlocked ragel.Class = 1 << iota
	selectionPrivate
)

func compileSelectionText(includePrototype bool) *ragel.TextPlan {
	s := ragel.TextSpec{Forms: selectionForms, Brackets: "{}"}
	add := func(class ragel.Class, word string) {
		s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: word, Match: ragel.WordContains, Class: class, FoldASCII: true})
	}
	for _, word := range []string{"--", "{{", "...."} {
		add(selectionBlocked, word)
	}
	add(selectionPrivate, "__")
	if includePrototype {
		for _, l := range fieldplan.PrototypeLiterals() {
			add(selectionBlocked, l.Text)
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

func selectionSyntax(plan *ragel.TextPlan, b []byte, prototype bool) uint8 {
	r := plan.Start(nil)
	if r.Feed(b, true, nil) != 0 {
		return 0
	}
	return committedSelection(&r, prototype)
}
func committedSelection(r *ragel.TextReader, prototype bool) uint8 {
	forms := uint8(r.Forms)
	if prototype || r.Classes&selectionBlocked != 0 {
		forms &^= selectionPlain | selectionLayout
	}
	if r.Classes&selectionPrivate != 0 || r.MinDepth < 0 || r.Depth != 0 || r.MaxDepth > 8 || r.Opens < 1 || r.Opens > 48 {
		forms &^= selectionLocal
	}
	return forms
}

func (v *fieldProjections) selectionFacts(view []byte, sc *ragel.Scratch, tr ragel.TrackKind) uint8 {
	slot := &v.selection[tr]
	if *slot&selectionRead == 0 {
		f := trackLiterals(sc, tr, len(view))
		p := selectionFull
		if f.known {
			p = selectionProjected
		}
		*slot = selectionRead | selectionSyntax(p, view, f.known && f.bits&(1<<fieldplan.FactPrototype) != 0)
	}
	return *slot
}

func checkStaticGraphQLL2(view []byte) bool {
	return len(view) >= 12 && len(view) <= 4096 && selectionSyntax(selectionProjected, view, false)&selectionLocal != 0
}
