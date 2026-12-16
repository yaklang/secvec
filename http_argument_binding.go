//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Follow a fragmented name through at most two assignments and one
// indirect call on the same track. Only token coordinates are retained.
const (
	bindStart = iota + 1
	bindDollar
	bindVariable
	bindOperator
	bindTerm
	bindWord
	bindQuote
	bindReference
	bindSeparator
	bindArgument
	bindValue
	bindSemi
	bindClose
	bindEnd
	bindDone
	bindFailed
	bindLiteral
	bindLiteralEnd
	bindVariableArgument
	bindComputed
	bindComputedWord
	bindComputedQuote
	bindComputedMore
	bindSubscript
	bindIndex
	bindIndexMore
)

// The prefix excludes path and long import productions. Preserve the
// first eight tokens, short-form gaps and all markup/call coordinates.
// Use the spare bits for four variable and seven expression spans.
// A field decoder forks these with the rest of the prefix registers.
const bindingShift = 43
const bindingLimit = 7

func reduceWebArgument(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
	a := (*argumentState)(reg)
	c := argumentClass(t)
	gap := uint64(t.Start()) != a[argEnd]
	state := a[argFacts] >> bindingShift
	if state == 0 {
		a.reduce(t, c)
		if a[argCount] != 4 || a.at(0) != '<' || a[argGaps]&7 != 0 {
			return
		}
		if a.at(1) == '<' && a.at(2) == '/' && !gap && t.WordID() != 0 && !t.EqualFold("script") {
			a[argParent] = t.WordID()
			a[argFacts] |= wrappedStart << bindingShift
			return
		}
		if a.at(1) != '?' || a.at(2) != argServer || !(gap && (c == '$' || c == '@') || c == '\r' || c == '\n') {
			return
		}
		state = bindStart
	} else if state >= wrappedStart {
		a.reduce(t, c)
		next := wrappedStep(state, c, gap, t.WordID() == a[argParent], t.EqualFold("script"))
		if next == 0 || next == wrappedDone {
			a[argParent] = 0
		}
		a[argFacts] = a[argFacts]&((1<<bindingShift)-1) | next<<bindingShift
		return
	} else {
		names, words, gaps := a[argParent], a[argHead+1], a[argGaps]
		a.reduce(t, c)
		a[argParent], a[argHead+1] = names, words
		// The short server grammar still consults the final gap.
		a[argGaps] = gaps&^0xffff | a[argGaps]&0xffff
	}
	next := a.bindingStep(state, t, c, gap)
	a[argFacts] = a[argFacts]&((1<<bindingShift)-1) | next<<bindingShift
}

// Ten bits of start and five of length. Zero denotes a reference.
func bindingSpan(t ragel.SyntaxToken) uint64 {
	n := t.End() - t.Start()
	if !t.ASCIIIdentifier() || n == 0 || n > 16 || t.Start() >= 1024 {
		return 0
	}
	return uint64(t.Start()<<5 | n)
}

func (a *argumentState) bindingStep(state uint64, t ragel.SyntaxToken, c byte, gap bool) uint64 {
	phase, n, first := state&31, state>>5&15, state>>9&15
	second, quote := state>>13&1, byte('"')
	if state&(1<<14) != 0 {
		quote = '\''
	}
	next := func(phase uint64) uint64 {
		x := phase | n<<5 | first<<9 | second<<13
		if quote == '\'' {
			x |= 1 << 14
		}
		return x
	}
	// A complete comment can separate statements, a callee from its
	// open parenthesis or its first argument. Never splice identifiers.
	const slash, body, star = 1 << 15, 2 << 15, 3 << 15
	switch state & star {
	case slash:
		if c == '*' && !gap {
			return state&^star | body
		}
		return bindFailed
	case body, star:
		if state&star == star && c == '/' && !gap {
			return state &^ star
		}
		if c == '*' {
			return state | star
		}
		return state&^star | body
	}
	if c == '/' && (phase == bindStart || phase == bindArgument || phase == bindOperator) {
		return state | slash
	}
	if (c == '\n' || c == '\r') && (phase == bindStart || phase == bindClose || phase == bindDone || phase == bindSubscript) {
		return state
	}
	switch phase {
	case bindStart, bindDollar:
		if c == '@' && phase == bindStart {
			return next(bindDollar)
		}
		if c == '$' {
			return next(bindVariable)
		}
	case bindVariable:
		if name := bindingSpan(t); !gap && name != 0 {
			slot := uint64(0)
			if first > 0 {
				slot = 1 + second
			}
			a[argParent] |= name << (16 * slot)
			return next(bindOperator)
		}
	case bindOperator:
		if c == '(' && first > 0 {
			return next(bindArgument)
		}
		if c == '=' && second == 0 {
			if first != 0 {
				second = 1
			}
			return next(bindTerm)
		}
	case bindTerm:
		if n == bindingLimit {
			break
		}
		if c == '\'' || c == '"' {
			quote = c
			return next(bindWord)
		}
		if c == '$' && second == 1 && a[argParent]>>48 == 0 {
			return next(bindReference)
		}
	case bindReference:
		if name := bindingSpan(t); !gap && name != 0 {
			a[argParent] |= name << 48
			n++
			return next(bindSeparator)
		}
	case bindWord:
		if span := bindingSpan(t); !gap && span != 0 {
			if n < 4 {
				a[argHead+1] |= span << (n * 15)
			} else {
				a[argGaps] |= span << (16 + (n-4)*15)
			}
			n++
			return next(bindQuote)
		}
	case bindQuote:
		if !gap && c == quote {
			return next(bindSeparator)
		}
	case bindSeparator:
		if c == '.' {
			return next(bindTerm)
		}
		if c == ';' {
			if first == 0 {
				first = n
			}
			return next(bindStart)
		}
	case bindArgument:
		switch c {
		case '$':
			return next(bindVariableArgument)
		case '\'', '"':
			quote = c
			return next(bindLiteral)
		case argNumber:
			return next(bindValue)
		}
	case bindLiteral:
		if !gap && t.ASCIIIdentifier() {
			return next(bindLiteralEnd)
		}
	case bindLiteralEnd:
		if !gap && c == quote {
			return next(bindValue)
		}
	case bindVariableArgument:
		if !gap && t.ASCIIIdentifier() {
			return next(bindValue)
		}
		if !gap && c == '{' {
			return next(bindComputed)
		}
	case bindComputed:
		if c == '\'' || c == '"' {
			quote = c
			return next(bindComputedWord)
		}
	case bindComputedWord:
		if !gap && t.ASCIIIdentifier() {
			return next(bindComputedQuote)
		}
	case bindComputedQuote:
		if !gap && c == quote {
			return next(bindComputedMore)
		}
	case bindComputedMore:
		if c == '.' {
			return next(bindComputed)
		}
		if c == '}' {
			return next(bindSubscript)
		}
	case bindSubscript:
		if c == '[' {
			return next(bindIndex)
		}
	case bindIndex:
		if t.ASCIIIdentifier() {
			return next(bindIndexMore)
		}
	case bindIndexMore:
		if c == '-' {
			return next(bindIndex)
		}
		if c == ']' {
			return next(bindValue)
		}
	case bindValue:
		if c == ')' {
			return next(bindSemi)
		}
	case bindSemi:
		if c == ';' {
			return next(bindClose)
		}
	case bindClose:
		if c == '?' {
			return next(bindEnd)
		}
	case bindEnd:
		if !gap && c == '>' {
			return next(bindDone)
		}
	}
	return bindFailed
}

func (a *argumentState) boundCallable(raw string, field *ragel.FieldSyntax, dst *[16]byte) int {
	state := a[argFacts] >> bindingShift
	if state&31 != bindDone {
		return 0
	}
	span := func(x uint64) string {
		start := uint32(x&0x7fff) >> 5
		return sourceWord(raw, field, start, start+uint32(x&31))
	}
	name := func(x uint64) string {
		s := span(x)
		if len(s) > 0 && (s[0] == '_' || isASCIIAlphaByte(s[0])) {
			return s
		}
		return ""
	}
	names := a[argParent]
	left, right := name(names), name(names>>16)
	if left == "" || right == "" {
		return 0
	}
	n, first := int(state>>5&15), int(state>>9&15)
	if state>>13&1 == 0 {
		if left != right {
			return 0
		}
	} else {
		call := name(names >> 32)
		switch {
		case names>>48 != 0:
			if n < 3 || name(names>>48) != left || call != right {
				return 0
			}
		case call == left && right != left:
			// An independent second assignment cannot redefine the callee.
			n = first
		default:
			return 0
		}
	}
	if n < 2 || n > bindingLimit {
		return 0
	}
	// Resolve only bounded, contiguous identifiers. Never re-tokenize the
	// expression or treat a fingerprint as exact source equality.
	var prior [16]byte
	size, old := 0, 0
	for i := 0; i < n; i++ {
		if i == first {
			prior, old = *dst, size
			size = 0
		}
		word := a[argHead+1] >> (15 * i)
		if i >= 4 {
			word = a[argGaps] >> (16 + 15*(i-4))
		}
		if word&0x7fff == 0 {
			if old == 0 || size+old > len(dst) {
				return 0
			}
			size += copy(dst[size:], prior[:old])
		} else {
			s := span(word)
			if s == "" || size+len(s) > len(dst) {
				return 0
			}
			size += copy(dst[size:], s)
		}
	}
	return size
}

func (a *argumentState) boundServerCall(raw string, field *ragel.FieldSyntax) bool {
	var name [16]byte
	n := a.boundCallable(raw, field, &name)
	if n == 0 {
		return false
	}
	for _, s := range [...]string{"system", "exec", "passthru", "shell_exec", "assert", "popen", "proc_open"} {
		if httpEqualFold(name[:n], s) {
			return true
		}
	}
	return false
}
