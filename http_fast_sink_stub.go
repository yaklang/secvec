//go:build !minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

type fastFieldHook struct{}

func (*fastFieldHook) canDelayLiveSketch() bool { return false }

func (*fastFieldHook) skipOverBudget(ragel.FlowIdentity, *ragel.FieldFacts, ragel.FlowOutput) bool {
	return false
}
