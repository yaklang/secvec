//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func argumentBasis(q vecplan.ArgumentRelations, field *ragel.FieldSyntax, readTarget bool, kind HTTPBehavior, location ParamLocation) HTTPBehaviorBasis {
	if location == LocCookie || field != nil && (field.MapLimited || field.Changes != 0 && field.ErrorAt > 0) {
		return HTTPBasisUnknown
	}
	switch kind {
	case HTTPBehaviorSQL:
		var stats ragel.SQLSyntax
		if field != nil && field.Summary != nil {
			stats = field.Summary.SQL
		}
		if q.Predicate(stats) {
			return HTTPBasisArgument
		}
	case HTTPBehaviorCommand:
		if readTarget && q.LinkedRead() || q.PathReader() {
			return HTTPBasisArgument
		}
	}
	return HTTPBasisUnknown
}

// OperandExecution retains the independent structural signals even when
// the field does not qualify as a closed single-line operation.
type OperandExecution struct {
	Kind                              HTTPBehavior
	Complete, Launch, Script, Dynamic bool
}

// ProjectOperandExecution applies just the selected operation grammar.
// An unrequested grammar or incomplete token stream is never a negative proof.
func ProjectOperandExecution(s *ragel.OperandSummary, grammar HTTPBehavior) (e OperandExecution) {
	if s == nil || !s.Complete() {
		return
	}
	switch grammar {
	case HTTPBehaviorCommand:
		command, launch := vecplan.ExecutionOperand(s)
		e.Launch = launch
		e.Complete = s.Syntax.Newlines == 0
		if command && e.Complete {
			e.Kind = HTTPBehaviorCommand
		}
	case HTTPBehaviorServerScript:
		e.Complete = true
		_, e.Dynamic, e.Script = vecplan.ServerOperands(s)
		if (e.Dynamic || e.Script) && s.Syntax.Newlines == 0 {
			e.Kind = HTTPBehaviorServerScript
		}
	}
	return
}
