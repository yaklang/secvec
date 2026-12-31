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
