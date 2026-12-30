package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// Delimiter admission can be lossy. Only CompleteInterpolation can
// supply the enclosed expression and the active spelling of each term.
func interpolationShape(st *ragel.StreamStats) bool {
	if st.HasFences || st.BytesTotal > maxProofBytes || st.NullBytes != 0 {
		return false
	}
	test := func(m [4]uint64, t ragel.TrackTrimStats) bool {
		const braces = 1<<('{'-64) | 1<<('}'-64)
		const angles = 1<<'<' | 1<<'>'
		switch t.FirstByte {
		case '{', '$', '#', '%':
			return m[1]&braces == braces && t.LastByte == '}' && m[0]&(1<<':') == 0
		case '<':
			return (t.LastByte == '>' || t.LastByte == '}' && m[1]&braces == braces && m[0]&(1<<'$') != 0) &&
				m[0]&angles == angles && (m[0]&(1<<'#'|1<<'%') != 0 || st.HighBytes+st.NormHighBytes >= 3)
		}
		return false
	}
	return test(st.RawByteMask, st.RawTrim) || st.HasDecoded && test(st.NormByteMask, st.NormTrim) ||
		(st.RawTrim.FirstByte == 0xef || st.NormTrim.FirstByte == 0xef) && st.HighBytes+st.NormHighBytes >= 6
}

// The interpolation head pools only the semantics of a single bound
// expression. It does not learn delimiter spellings, service words,
// carrier type, absolute offsets or hashes of identifiers.
func expressionFeatures(p morpheme.Interpolation) (x [islandDims]float32) {
	apply := p.Calls > 0 || p.Indexes > 0 || p.Filters > 0
	compute := p.Infix > 0 && p.Numbers > 1
	for i, on := range [...]bool{
		apply || compute, apply, compute,
		p.Calls > 1, p.Members > 1, p.Names > 1, p.Indexes > 0,
		p.Literals > 0, p.Numbers > 0, p.Members > 0,
		p.Members > 0 && apply, p.Literals > 0 && apply,
		len(p.Body) == 1, p.Members == 1 && !apply,
	} {
		if on {
			x[i] = 1
		}
	}
	return x
}

func isExecutionFilterSink(w *morpheme.Workspace, a morpheme.Atom) bool {
	return w.IdentifierIs(a, "eval") || w.IdentifierIs(a, "interpret") ||
		w.IdentifierIs(a, "system") || w.IdentifierIs(a, "exec") ||
		w.IdentifierIs(a, "passthru") || w.IdentifierIs(a, "shell_exec") ||
		w.IdentifierIs(a, "popen") || w.IdentifierIs(a, "proc_open") ||
		w.IdentifierIs(a, "phpinfo") || w.IdentifierIs(a, "assert")
}

func isHigherOrderCallbackFilter(w *morpheme.Workspace, a morpheme.Atom) bool {
	return w.IdentifierIs(a, "sort") || w.IdentifierIs(a, "filter") ||
		w.IdentifierIs(a, "map") || w.IdentifierIs(a, "reduce")
}

func isExecutionCallbackLiteral(w *morpheme.Workspace, lit morpheme.Atom) bool {
	if lit.Kind != morpheme.AtomStringLiteralCandidate {
		return false
	}
	// Check exact unquoted callback function literal via QuotedWords / CompleteSymbolicField
	_, _, words, ok := w.CompleteSymbolicField()
	if ok {
		for i := range words {
			if words[i].RawStart == lit.RawStart && words[i].IsName() {
				buf, n := words[i].ScalarBytes()
				switch string(buf[:n]) {
				case "system", "exec", "passthru", "shell_exec", "popen", "proc_open", "assert", "call_user_func", "phpinfo":
					return true
				}
			}
		}
	}
	return false
}

// The learned head only distinguishes expression shapes. A normal
// template helper, field projection or formatting filter requires
// independent context. Width changes in the argument alone do not count.
func activeInterpolation(w *morpheme.Workspace, p morpheme.Interpolation) bool {
	if p.Filters > 0 {
		last := p.Body[len(p.Body)-1]
		if p.Calls == 0 && p.Literals >= 1 && p.Filters == 1 && isExecutionFilterSink(w, last) {
			return true
		}
		// Higher-order collection combinator passing an execution callable name: ['...']|sort('system')
		if p.Filters == 1 && p.Calls == 1 && p.Literals >= 2 && len(p.Body) >= 5 &&
			last.Roles&morpheme.RoleParenClose != 0 &&
			p.Body[len(p.Body)-3].Roles&morpheme.RoleParenOpen != 0 &&
			isHigherOrderCallbackFilter(w, p.Body[len(p.Body)-4]) &&
			isExecutionCallbackLiteral(w, p.Body[len(p.Body)-2]) {
			return true
		}
		return false
	}
	if p.FoldedFrame || p.FoldedName && (p.Members != 0 || p.Indexes != 0 || p.Calls > 1) {
		return p.Calls > 0 || p.Indexes > 0 && p.Literals > 0 || p.Infix > 0 && p.Numbers > 1
	}
	// A plain script statement has its own language and no output
	// binding. Do not let chained method calls alone label it here.
	return !p.Statement && p.Calls > 1 && p.Members > 0 && p.Literals > 0
}

// A literal must flow through a dynamic operator, not just a display
// formatter. Only trust the exact def-use edge from this field. Project
// the active expression, but preserve both ends of the proof.
func boundInterpolation(w *morpheme.Workspace) (morpheme.Interpolation, bool) {
	p, use, ok := w.CompleteBoundInterpolation()
	if !ok || len(p.Body) == 0 || p.Body[0].Kind != morpheme.AtomStringLiteralCandidate ||
		p.Body[0].ViewEnd-p.Body[0].ViewStart <= 2 {
		return morpheme.Interpolation{}, false
	}
	switch p.Form {
	case morpheme.AssignedAngleExpression:
		if !w.IdentifierIs(p.Head, "assign") || p.Filters != 1 {
			return morpheme.Interpolation{}, false
		}
		compute := len(p.Body) == 3 && activeInterpolation(w, p)
		construct := len(p.Body) == 5 && w.IdentifierIs(p.Body[2], "new") && p.Calls == 1 &&
			use.Calls == 1 && use.Literals == 1 && use.Members == 0 && use.Body[1].Roles&morpheme.RoleParenOpen != 0
		if !compute && !construct {
			return morpheme.Interpolation{}, false
		}
		p.RawEnd = use.RawEnd
		return p, true
	case morpheme.AssignedBraceExpression:
		if !w.IdentifierIs(p.Head, "set") || len(p.Body) != 1 || use.Calls != 1 || use.Members != 1 ||
			len(use.Body) != 5 || use.Body[1].Op != morpheme.OpDot || !w.IdentifierIs(use.Body[2], "execute") {
			return morpheme.Interpolation{}, false
		}
		// Require one verified literal name. No further percent
		// sequences can hide in its quoted contents.
		_, _, words, exact := w.CompleteSymbolicField()
		if !exact || len(words) != 1 || !words[0].IsName() || words[0].RawStart != p.Body[0].RawStart {
			return morpheme.Interpolation{}, false
		}
		use.RawStart = p.RawStart
		return use, true
	}
	return morpheme.Interpolation{}, false
}

func (trace *familyTrace) interpolationDecision(w *morpheme.Workspace) islandDecision {
	p, ok := w.CompleteInterpolation()
	bound := !ok
	if bound {
		p, ok = boundInterpolation(w)
		if !ok {
			if cp, cok := w.CompleteCoupledInterpolation(); cok {
				if cp.Filters > 0 {
					ok = activeInterpolation(w, cp)
				} else {
					ok = true
				}
				p = cp
				bound = false
			}
		}
	} else {
		ok = activeInterpolation(w, p)
	}
	if !ok {
		return islandDecision{}
	}
	return trace.projectInterpolation(p, bound && p.Form == morpheme.DoubleBraceExpression)
}

func (trace *familyTrace) projectInterpolation(p morpheme.Interpolation, percent bool) islandDecision {
	x := expressionFeatures(p)
	label, score := trace.inferProjected(&x, interpolationWeights[:])
	if label != ClassSSTI || score <= .5 {
		return islandDecision{}
	}
	return islandDecision{start: p.RawStart, end: p.RawEnd, decoded: p.View != morpheme.ViewRaw, contextual: true, structural: true, recover: true,
		percentLiteral: percent, family: label, strength: score}
}

// Demand at least one full syntax window of fill on both sides. This
// keeps normal identifiers and short text around a template ineligible.
const marginWindow = 64

// Positions are from the original field, independent of the segment
// which happened to contain the opening or closing delimiter.
func (s *payloadStream) marginInterpolation(trace *familyTrace) islandDecision {
	start, end, width, ok := s.margins.Window(len(s.raw))
	if !ok || end-start > marginWindow {
		return islandDecision{}
	}
	w := s.ws.islands.read(s.raw[start:end], morpheme.ModePayload)
	p, ok := w.IsolatedInterpolation(width)
	if !ok || start+int(p.RawStart) < marginWindow || len(s.raw)-start-int(p.RawEnd) < marginWindow || p.View != morpheme.ViewRaw || p.Statement || p.Infix == 0 || p.Numbers < 2 || p.Names != 0 || p.Calls != 0 || p.Literals != 0 || p.Filters != 0 {
		return islandDecision{}
	}
	d := trace.projectInterpolation(p, false)
	if !d.recover {
		return islandDecision{}
	}
	d.start += uint32(start)
	d.end += uint32(start)
	return d
}

// This contributor consumes only a sealed field and has no HTTP dependency.
func (trace *familyTrace) applicationDecision(w *morpheme.Workspace) islandDecision {
	p, ok := w.CompleteMemberApplication()
	if !ok {
		return islandDecision{}
	}
	method, key, ok := p.AppliedMember()
	if !ok {
		return islandDecision{}
	}
	switch p.Form {
	case morpheme.PrefixedApplication:
		if !w.IdentifierIs(p.Head, "new") {
			return islandDecision{}
		}
		evaluate := !key.IsIdentifierLike() && (w.IdentifierIs(method, "evaluate") || w.IdentifierIs(method, "eval"))
		launch := (w.IdentifierIs(method, "exec") || w.IdentifierIs(method, "execute")) &&
			(w.IdentifierIs(key, "executable") || w.IdentifierIs(key, "command"))
		if !evaluate && !launch {
			return islandDecision{}
		}
	case morpheme.SequenceApplication:
		if !w.IdentifierIs(method, "execute") {
			return islandDecision{}
		}
	default:
		return islandDecision{}
	}
	return trace.projectInterpolation(p, false)
}
