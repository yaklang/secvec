package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"

	"github.com/yaklang/secvec/internal/fieldplan"
)

// Admit a possible length-prefixed object on one transport track.
// The statistical scan supplies this hint without fetching the input.
func countedShape(t ragel.TrackTrimStats, mask [4]uint64) bool {
	const punctuation = 1<<':' | 1<<';' | 1<<'"'
	return (t.FirstByte == 'a' || t.FirstByte == 'O' || t.FirstByte == 'o') && t.LastByte == '}' && mask[0]&punctuation == punctuation
}

func countedMap(v morpheme.CountedValue) bool {
	return v.Text == nil && (v.Tag == 'a' && v.TypeName == nil || v.Tag == 'O' && v.TypeName != nil && v.TypeName.Is("stdClass"))
}

// An ordinary value carrier establishes the format only. Keep quoted
// operations contextual and require the role and the entire operand in
// the same pair. No inference about the consumer or execution is made.
func countedDecision(w *morpheme.Workspace, n int) islandDecision {
	c, ok := w.CompleteCountedRecord()
	if !ok || !countedMap(c.Root) {
		return islandDecision{}
	}
	pairs := c.Pairs()
	found := false
	allIntKeys := c.Root.Tag == 'a' && len(pairs) >= 2
	allShellOps := allIntKeys
	for _, p := range pairs {
		if p.Key.Tag == 'i' {
			if p.Value.Tag != 's' || p.Value.Text == nil {
				allShellOps = false
				continue
			}
			buf, size := p.Value.Text.ScalarBytes()
			if !(p.Value.Text.IsName() && fieldplan.TokenUnit(buf[:size]).HasAny(fieldplan.UnitOperation)) {
				allShellOps = false
			}
			continue
		}
		allIntKeys, allShellOps = false, false
		if p.Key.Tag != 's' {
			return islandDecision{}
		}
		if p.Value.Text == nil {
			if !countedMap(p.Value) {
				return islandDecision{}
			}
			continue
		}
		if p.Value.Tag != 's' {
			return islandDecision{}
		}
		name := p.Key.Text
		buf, size := p.Value.Text.ScalarBytes()
		if name.Is("cmd") || name.Is("command") || name.Is("exec") || name.Is("execute") || name.Is("shell") || name.Is("spawn") {
			if p.Value.Text.IsName() && fieldplan.TokenUnit(buf[:size]).HasAny(fieldplan.UnitOperation) {
				found = true
			}
		} else if size >= 10 && buf[0] == '{' && buf[size-1] == '}' {
			if sp := structuredArgument(buf[:size]); sp.family == ClassCMDi {
				found = true
			}
		}
	}
	if !found && !allShellOps {
		return islandDecision{}
	}
	return islandDecision{family: ClassDeserialization, end: uint32(n), decoded: w.DerivedChanged(), recover: true, contextual: true, structural: true}
}
