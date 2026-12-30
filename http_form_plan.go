package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"

	"github.com/yaklang/secvec/vecplan"
)

var (
	formFields       = compileFormFields(false)
	screenFormFields = compileFormFields(true)
)

func compileFormFields(screen bool) *ragel.FormPlan {
	spec := ragel.FormSpec{Names: vecplan.FormNames(), Root: '/'}
	for c, f := range segmentByte {
		spec.ValueFlags[c] = uint16(f)
	}
	if screen {
		spec.Objects = fieldplan.ObjectAssignments()
		spec.MaxDepth = morpheme.MaxExprStackDepth
		spec.MaxPartBytes = morpheme.MaxVerifySpanBytes
	}
	p, err := ragel.CompileFormPlan(spec)
	if err != nil {
		panic(err)
	}
	p = p.WithKeySpelling(vecplan.NameSpelling())
	if !screen {
		p, err = p.WithValueForms(fieldplan.FormCount, vecplan.CountValueForms())
		if err != nil {
			panic(err)
		}
	}
	return p
}

// select

// Each collection owns one cursor and one ordering ledger. Projected
// values never borrow quotes, separators or state from a neighbour.

// reqSliceString returns a zero-alloc substring of baseStr when sub is backed by base
// (enabled only when len(base) <= 4096 so large bodies are never pinned in memory).
// A transformed entity without a wire alias owns a local coordinate space.
func requestOffset(base, sub []byte) (int, bool) {
	off := cap(base) - cap(sub)
	if off >= 0 && len(sub) > 0 && off <= len(base)-len(sub) && &base[off] == &sub[0] {
		return off, true
	}
	return 0, false
}

func reqSliceString(base []byte, baseStr string, sub []byte) string {
	if len(sub) == 0 {
		return ""
	}
	if len(baseStr) == len(base) {
		if off, ok := requestOffset(base, sub); ok {
			return baseStr[off : off+len(sub)]
		}
	}
	return string(sub)
}
