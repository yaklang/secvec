//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// These high bits are private to reduceArgument. SQL and standalone
// script fragments use different reducers. No additional per-track space
// is needed for an interpreter option or a function boundary.
const (
	argumentOptionShift  = 16
	commandBoundaryShift = 32
	commandBlock         = 1 << 40
	upperLaunchOption    = 1 << 41
	hasLaunchPrefix      = 1 << 42
)

func launchPrefix(t ragel.SyntaxToken) bool {
	return t.EqualFold("time") || t.EqualFold("nice") || t.EqualFold("env") ||
		t.EqualFold("exec") || t.EqualFold("nohup") || t.EqualFold("setsid") ||
		t.EqualFold("sudo") || t.EqualFold("doas")
}

// A complete, short launch can corroborate a positive request decision.
// Only a terminal LF or CRLF may follow the last argument. No additional
// line, process options, quoted text or unrecognized wrapper is admitted.
func (a *argumentState) launch() bool {
	n := int(a[argCount])
	if n < 4 || n > 7 || a.gap(0) || a[argFacts]&upperLaunchOption != 0 {
		return false
	}
	if a.at(n-1) == '\n' {
		n--
		if a.at(n-1) == '\r' && !a.gap(n) {
			n--
		}
	}
	i := 0
	if a[argFacts]&hasLaunchPrefix != 0 && a.gap(1) {
		i++
	}
	if n != i+4 || a.at(i) != argInterpreter || a.at(i+1) != '-' ||
		!a.gap(i+1) || a.gap(i+2) || !a.gap(i+3) ||
		a[argFacts]&(1<<(argumentOptionShift+i+2)) == 0 {
		return false
	}
	switch a.at(i + 3) {
	case argStatus, argList, argSystemQuery:
		return true
	}
	return false
}

func completeLaunch(sc *ragel.Scratch, f httpParamRef, m *httpFieldMeta) bool {
	if m.argument != ragel.SyntaxTokens || len(f.value) > 128 || sc.Stats.BytesTotal != len(f.value) || sc.Stats.HasFences ||
		m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.truncated || m.noTrack ||
		m.invalidEscapes != 0 || m.residual || m.literal || m.component != httpValueOnly ||
		!(f.loc == LocQuery || f.loc == LocBody && (m.container == httpForm || m.container == httpJSON)) {
		return false
	}
	summary, reg := argumentTrack(sc, f, m)
	if summary == nil || reg == nil || summary.Bytes != uint64(summary.Processed) || uint64(summary.Tokens) != reg[argCount] {
		return false
	}
	return (*argumentState)(reg).launch()
}

func completeLaunchOutput(acts ragel.ActionFacts, st *ragel.StreamStats, loc ParamLocation, valueLen int, m *httpFieldMeta) bool {
	if m.argument != ragel.SyntaxTokens || valueLen > 128 || st.BytesTotal != valueLen || st.HasFences ||
		m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.truncated || m.noTrack ||
		m.invalidEscapes != 0 || m.residual || m.literal || m.component != httpValueOnly ||
		!(loc == LocQuery || loc == LocBody && (m.container == httpForm || m.container == httpJSON)) {
		return false
	}
	enc := argumentEncoding(loc, m)
	var obs ragel.ReductionFacts
	if enc == ragel.FieldIdentity {
		obs = acts.Reduction(ragel.TrackRaw)
	} else {
		obs = acts.FieldReduction()
		cov := obs.Coverage()
		if !cov.Mapped || cov.Encoding != enc || cov.Limited || cov.Runs > ragel.MaxSyntaxEdits ||
			cov.ErrorAt != -1 || cov.From != 0 || int(cov.To) != valueLen {
			return false
		}
		var tmp ragel.SyntaxSummary
		if obs.Summary.Read(&tmp) == nil {
			return false
		}
		if loc == LocCookie && (cov.Changes == 0 || int(cov.Changes) != int(st.Freq['%']) || int(tmp.Processed)+2*int(cov.Changes) != valueLen) {
			return false
		}
	}
	var summary ragel.SyntaxSummary
	var reg ragel.TokenRegisters
	if obs.Summary.Read(&summary) == nil || obs.Registers.Read(&reg) == nil ||
		summary.Bytes != uint64(summary.Processed) || uint64(summary.Tokens) != reg[argCount] {
		return false
	}
	return (*argumentState)(&reg).launch()
}

// The interpreter, command option, quoting pair and operation must
// belong to one argument. Ignore arbitrary variable names and prose.
func (a *argumentState) commandString(i int) bool {
	n := int(a[argCount])
	if n > 16 || n < i+5 || a.at(i) != '-' || !a.gap(i) || a.gap(i+1) ||
		a[argFacts]&(1<<(argumentOptionShift+i+1)) == 0 {
		return false
	}
	q := a.at(i + 2)
	if !a.gap(i+2) || q != '"' && q != '\'' || a.at(n-1) != q {
		return false
	}
	switch a.at(i + 3) {
	case argStatus, argList, argSystemQuery:
		return n == i+5
	case argOutput:
		if n == i+5 {
			return false
		}
		for j := i + 4; j < n-1; j++ {
			if !a.gap(j) || a.at(j) < argName {
				return false
			}
		}
		return true
	}
	return false
}

const (
	needFunctionBody byte = iota + 1
	needFunctionWord
	inFunction
	afterStatement
	afterFunction
	inRedirect
	needCommand
	needFunctionCommand
	needOperand
	inOperation
	operationEnd
	commandProof
)

// A function header by itself is weak evidence. Look for an independent
// operation beyond a terminated body, possibly after redirection. Once
// the grammar fails, later tokens cannot revive an unrelated header.
func (a *argumentState) commandBoundary(c byte, gap bool) {
	s := byte(a[argFacts] >> commandBoundaryShift)
	if s == 0 && a[argCount] != 1 {
		return
	}
	// Once a separate operation has terminated, accept either a
	// closing delimiter or the beginning of another operation.
	if s == operationEnd && c != '}' {
		s = needCommand
	}
	var next byte
	switch s {
	case 0:
		if c == ')' && !gap {
			next = needFunctionBody
		}
	case needFunctionBody:
		if c == '{' && gap {
			next = needFunctionWord
		}
	case needFunctionWord:
		if gap && (argumentName(c) || c == ':') {
			next = inFunction
		}
	case inFunction:
		if c == ';' {
			next = afterStatement
		} else if c >= argName || c == '-' || c == '/' {
			next = inFunction
		}
	case afterStatement:
		if c == '}' {
			next = afterFunction
		} else if gap && argumentName(c) {
			next = inFunction
		}
	case afterFunction:
		switch c {
		case '<', '>':
			next = inRedirect
		case ';':
			next = needCommand
		case '{':
			if gap {
				next = needFunctionCommand
			}
		}
	case inRedirect:
		switch c {
		case '{':
			if gap {
				next = needFunctionCommand
			}
		case ';':
			next = needCommand
		case '/', '.', '-', '[', ']', '(', ')', '$', '<', '>':
			next = inRedirect
		default:
			if c >= argName {
				next = inRedirect
			}
		}
	case needCommand, needFunctionCommand:
		if s == needCommand || gap {
			if s == needFunctionCommand {
				a[argFacts] |= commandBlock
			}
			switch c {
			case argList, argStatus, argSystemQuery:
				next = inOperation
			case argOutput:
				next = needOperand
			}
		}
	case needOperand:
		if gap && c >= argName {
			next = inOperation
		}
	case inOperation:
		switch c {
		case ';':
			next = operationEnd
		case '-':
			next = inOperation
		default:
			if c >= argName {
				next = inOperation
			}
		}
	case operationEnd:
		if c == '}' && a[argFacts]&commandBlock != 0 {
			next = commandProof
		}
	}
	a[argFacts] = a[argFacts]&^(255<<commandBoundaryShift) | uint64(next)<<commandBoundaryShift
}

func (a *argumentState) postFunctionCommand() bool {
	state := byte(a[argFacts] >> commandBoundaryShift)
	if a[argFacts]&commandBlock != 0 {
		return state == commandProof
	}
	return state == operationEnd || state == inOperation && a.tail(0) >= argName
}

// Beyond the head, the rolling suffix still preserves a continuous
// sequence through token 24. Accept only a complete file argument with
// a literal absolute path, never an interpolated or truncated operand.
func (a *argumentState) serverImport(n int) bool {
	if n < 17 || n > 24 || n%2 == 0 || a.at(2) != argServer || !a.gap(3) || a.at(3) != argInclude ||
		a.at(4) != '(' || a.at(6) != '/' || a.tail(2) != ';' || a.tail(3) != ')' ||
		a.tail(4) != a.at(5) || a.at(5) != '\'' && a.at(5) != '"' || a.tail(6) != '.' ||
		!argumentName(a.tail(5)) || !argumentName(a.tail(7)) {
		return false
	}
	for i := 7; i < n-8; i += 2 {
		if !argumentName(a.at(i)) || a.at(i+1) != '/' {
			return false
		}
	}
	return a[argGaps]>>6&((1<<(n-10))-1) == 0
}
