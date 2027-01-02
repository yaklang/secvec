package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

const foldedExpression = "＄｛｛８＋３｝｝"

func TestMorphemeBoundInterpolationWitness(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, s := range []string{
		"<#assign value='8+3'?eval>${value}",
		"<#assign view='Palette'?new()>${view('blue')}",
		"{% set task = 'blue' %}{{ task.execute() }}",
	} {
		workspace.ReduceField([]byte(s), morpheme.ModePayload, morpheme.FieldRequest{})
		d := secvec.IslandInterpolation.Assess(workspace)
		if !d.Recovered || d.Family != secvec.ClassSSTI || !d.Contextual || d.RawStart != 0 || int(d.RawEnd) != len(s) {
			t.Errorf("lost use of %q: %+v", s, d)
		}
	}
}
