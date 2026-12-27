package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Classify the grammatical role of a verified argument group. These
// roles are features only. Neither a vocabulary hit nor the control
// punctuation surrounding an unknown program supplies a verdict.
type dispatchRole uint8

const (
	noDispatch dispatchRole = iota
	controlledInvocation
	directInvocation // an interpreter with its own switch and a complete operation
	indirectInvocation
	redirectedInvocation
	attachedInvocation
)

func nativeModifier(a *morpheme.ArgumentWord, name string) bool {
	return a.Kind == morpheme.WordModifier && a.Op == morpheme.OpDiv && !a.HasSuffix() && a.IsFold(name)
}

// Interpret only a closed substitution at a scalar boundary, with a
// complete inner operation. A configuration reference, unbound program
// name or display fragment is insufficient.
func attachedOperation(a []morpheme.ArgumentWord) bool {
	if len(a) < 4 || a[1].Kind != morpheme.WordExpansionOpen || a[len(a)-1].Kind != morpheme.WordExpansionClose ||
		a[2].Kind != morpheme.WordSymbol || a[2].EscapedGap {
		return false
	}
	if a[0].Kind != morpheme.WordOctets && a[0].Kind != morpheme.WordNumber {
		return false
	}
	if len(a) == 4 {
		return fieldplan.TokenUnit(a[2].NameBytes()).HasAny(fieldplan.UnitOperation)
	}
	if len(a) != 5 || a[3].Kind != morpheme.WordModifier || a[3].HasSuffix() || a[3].Op != morpheme.OpSub || a[3].EscapedGap {
		return false
	}
	switch {
	case a[2].Is("hostname"):
		return a[3].Is("a") || a[3].Is("A") || a[3].Is("d") || a[3].Is("f") || a[3].Is("i") || a[3].Is("I") || a[3].Is("s")
	case a[2].Is("uname"):
		return a[3].Is("a") || a[3].Is("m") || a[3].Is("n") || a[3].Is("o") || a[3].Is("p") || a[3].Is("r") || a[3].Is("s") || a[3].Is("v")
	case a[2].Is("id"):
		return a[3].Is("u") || a[3].Is("g") || a[3].Is("G")
	}
	return false
}

// A closed scalar may own a whole control clause. Keep the address,
// connector and application together. A field pair, a flag by itself
// or an unterminated bitwise expression has no such binding.
func controlledScalar(a []morpheme.ArgumentWord) bool {
	if len(a) != 4 || a[0].Kind != morpheme.WordOctets ||
		a[1].Kind != morpheme.WordBoundary || a[2].Kind != morpheme.WordSymbol {
		return false
	}
	switch a[1].Op {
	case morpheme.OpAnd, morpheme.OpOr:
		// A display operation must own a complete simple operand.
		return (a[2].Is("echo") || a[2].Is("printf")) &&
			(a[3].Kind == morpheme.WordSymbol || a[3].Kind == morpheme.WordNumber)
	case morpheme.OpBitAnd:
		// A single ampersand alone also joins ordinary keys. Require
		// a matching terminal and a complete no-argument operation.
		return a[3].Kind == morpheme.WordBoundary && a[3].Op == a[1].Op &&
			fieldplan.TokenUnit(a[2].NameBytes()).HasAny(fieldplan.UnitOperation)
	}
	return false
}

func applicationRole(l *morpheme.ArgumentList) dispatchRole {
	a := l.Words()
	n := len(a)
	if n < 2 {
		return noDispatch
	}
	if attachedOperation(a) {
		return attachedInvocation
	}
	head := &a[0]
	if (head.Kind == morpheme.WordSymbol || head.Kind == morpheme.WordQualified && head.SuffixIs("exe")) && head.IsFold("cmd") {
		// Only the dispatcher's own switches can enable interpretation
		// of a quoted word reference. An unrelated variable or value
		// in a neighbouring command cannot provide the operation.
		if n == 4 && a[1].Kind == morpheme.WordModifier && a[1].Op == morpheme.OpDiv && a[1].IsFold("v") && a[1].SuffixIs("on") &&
			nativeModifier(&a[2], "c") && a[3].Kind == morpheme.WordQuoted && l.Final.WordIs(0, "set") {
			if v := l.Final.ReferencedValue(); len(v) > 0 && nativeStatus(v) {
				return indirectInvocation
			}
		}
		if n < 3 || !nativeModifier(&a[1], "c") || a[2].Kind != morpheme.WordSymbol {
			return noDispatch
		}
		if n == 3 && nativeStatus(a[2].NameBytes()) {
			return directInvocation
		}
		if n == 8 && fieldplan.NativeProgram(a[2].NameBytes()) == "schtasks" && nativeModifier(&a[3], "create") {
			var name, receiver bool
			for i := 4; i < n; i += 2 {
				switch {
				case nativeModifier(&a[i], "tn") && a[i+1].Kind == morpheme.WordSymbol:
					name = true
				case nativeModifier(&a[i], "tr") && a[i+1].Kind == morpheme.WordQualified && a[i+1].SuffixIs("exe"):
					receiver = true
				}
			}
			if name && receiver {
				return directInvocation
			}
		}
		return noDispatch
	}
	for i := range a {
		if a[i].EscapedGap {
			return noDispatch
		}
	}
	// Bind the quoted statement to the program that consumes it.
	// A switch on a different program, a bare expression or a literal
	// with an unfinished statement cannot supply this role.
	if n == 3 && !l.Interrupted && head.Kind == morpheme.WordSymbol &&
		a[1].Kind == morpheme.WordModifier && a[1].Op == morpheme.OpSub && !a[1].HasSuffix() &&
		a[2].Kind == morpheme.WordQuoted && fieldplan.ProgramClass(head.NameBytes()) == "php" && a[1].Is("r") &&
		l.Final.Punct(l.Final.Len()-1) == ';' {
		if count, join := l.Final.PrefixedCalls(); count > 0 &&
			(l.Final.WordIs(0, "echo") || l.Final.WordIs(0, "print") && join != ',') {
			return directInvocation
		}
	}
	// A terminal annotation can corroborate a complete display
	// operation. A fragment attached to a label or a directive without
	// an operand does not supply an operation. Preserve case here.
	if n == 3 && !l.Interrupted && a[2].Kind == morpheme.WordAnnotation &&
		head.Kind == morpheme.WordSymbol && (head.Is("echo") || head.Is("printf")) &&
		(a[1].Kind == morpheme.WordSymbol || a[1].Kind == morpheme.WordNumber) {
		return controlledInvocation
	}
	if controlledScalar(a) {
		return controlledInvocation
	}
	if n == 4 && head.Kind == morpheme.WordSymbol && (head.Is("echo") || head.Is("printf")) &&
		a[1].Kind == morpheme.WordSymbol && a[2].Op == morpheme.OpGt && a[3].Kind == morpheme.WordPath {
		return redirectedInvocation
	}
	// Both sides of an infix control edge belong to this field.
	i := 0
	if head.Kind == morpheme.WordSymbol || head.Kind == morpheme.WordNumber || head.Kind == morpheme.WordOctets {
		i++
	}
	if i+2 > n || a[i].Kind != morpheme.WordBoundary || a[i+1].Kind != morpheme.WordSymbol {
		return noDispatch
	}
	switch a[i].Op {
	case morpheme.OpSemi, morpheme.OpAnd, morpheme.OpOr, morpheme.OpPipe:
	default:
		return noDispatch
	}
	cmd, rest := &a[i+1], a[i+2:]
	switch len(rest) {
	case 0:
		// A symbol followed by a delimiter and a second symbol
		// is also an ordinary pair of field labels.
		if (i == 0 || head.Kind == morpheme.WordNumber || head.Kind == morpheme.WordOctets) && fieldplan.TokenUnit(cmd.NameBytes()).HasAny(fieldplan.UnitOperation) {
			return controlledInvocation
		}
	case 1:
		if rest[0].Kind == morpheme.WordPath && (cmd.Is("cat") || cmd.Is("head") || cmd.Is("tail")) {
			return controlledInvocation
		}
	case 2:
		if (cmd.Is("nc") || cmd.Is("ncat") || cmd.Is("netcat")) && (rest[0].Kind == morpheme.WordSymbol || rest[0].Kind == morpheme.WordQualified) &&
			rest[1].Kind == morpheme.WordNumber && rest[1].Number > 0 && rest[1].Number <= 65535 {
			return controlledInvocation
		}
	}
	return noDispatch
}

// The dispatch head uses the same content coordinates as other
// roles but has independent coefficients. It cannot change a scalar,
// member, query or markup decision.
func dispatchFeatures(w *morpheme.Workspace, mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	if l := w.EffectiveArguments(); l != nil {
		v[0] = 1
		if role := applicationRole(l); role != noDispatch {
			v[1] = 1
			v[1+int(role)] = 1
		}
	}
	return x
}

func (trace *familyTrace) dispatchDecision(w *morpheme.Workspace) (d islandDecision) {
	if l := w.EffectiveArguments(); l != nil && applicationRole(l) != noDispatch {
		v := w.ProjectContentCoreVector()
		x := dispatchFeatures(w, &v)
		if label, p := trace.inferProjected(&x, dispatchWeights[:]); label == ClassCMDi && p > .5 {
			a := l.Words()
			end := a[len(a)-1].RawEnd
			if a[len(a)-1].Kind == morpheme.WordAnnotation {
				// The suffix is contextual. Localize only the invocation.
				end = a[len(a)-2].RawEnd
			}
			return islandDecision{start: a[0].RawStart, end: end, decoded: l.View != morpheme.ViewRaw,
				recover: true, contextual: true, family: label, strength: p}
		}
	}
	return d
}
