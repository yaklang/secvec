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
const (
	bindingShift = 43
	bindingLimit = 7

	bindLen1Shift     = 16
	bindLeftLenShift  = 21
	bindRightLenShift = 26
	bindPreLenShift   = 31
	bindLenMask       = 0x1f

	bindLexMode        uint64 = 1 << 36
	bindLexBad         uint64 = 1 << 37
	bindConcatOverflow uint64 = 1 << 38
	bindHasRef         uint64 = 1 << 39
	bindRightEqLeft    uint64 = 1 << 40
	bindCallEqLeft     uint64 = 1 << 41
	bindCallEqRight    uint64 = 1 << 42
	bindLexReady       uint64 = 1 << 63

	bindLexFactsMask uint64 = (uint64(1) << 43) - (uint64(1) << 16)
)

func reduceWebArgument(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
	(*argumentState)(reg).reduceWeb(t, nil, false, false)
}

func reduceWebArgumentLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, raw []byte, unedited bool) {
	(*argumentState)(reg).reduceWeb(t, raw, unedited, true)
}

func packRegBytes16(lo, hi uint64, b []byte) (uint64, uint64) {
	for i := 0; i < len(b) && i < 16; i++ {
		if i < 8 {
			lo = (lo &^ (uint64(0xff) << (8 * i))) | uint64(b[i])<<(8*i)
		} else {
			hi = (hi &^ (uint64(0xff) << (8 * (i - 8)))) | uint64(b[i])<<(8*(i-8))
		}
	}
	return lo, hi
}

func regBytes16At(lo, hi uint64, i int) byte {
	if i < 8 {
		return byte(lo >> (8 * i))
	}
	return byte(hi >> (8 * (i - 8)))
}

func setRegBytes16At(lo, hi *uint64, i int, b byte) {
	if i < 8 {
		*lo = (*lo &^ (uint64(0xff) << (8 * i))) | uint64(b)<<(8*i)
	} else {
		*hi = (*hi &^ (uint64(0xff) << (8 * (i - 8)))) | uint64(b)<<(8*(i-8))
	}
}

func eqRegBytes16(lo, hi uint64, n int, b []byte) bool {
	if n == 0 || n != len(b) {
		return false
	}
	for i := 0; i < n; i++ {
		if regBytes16At(lo, hi, i) != b[i] {
			return false
		}
	}
	return true
}

func reverseRegBytes16(lo, hi *uint64, from, to int) {
	for from < to {
		a := regBytes16At(*lo, *hi, from)
		b := regBytes16At(*lo, *hi, to)
		setRegBytes16At(lo, hi, from, b)
		setRegBytes16At(lo, hi, to, a)
		from++
		to--
	}
}

func (a *argumentState) reduceWeb(t ragel.SyntaxToken, raw []byte, unedited, hasRaw bool) {
	c := argumentClass(t)
	gap := uint64(t.Start()) != a[argEnd]
	state := (a[argFacts] &^ bindLexReady) >> bindingShift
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
		if hasRaw {
			a[argFirstCall], a[argSecondCall] = 0, 0
			a[argCallee], a[argStyleCall] = 0, 0
			a[argParent], a[argHead+1] = 0, 0
			a[argFacts] = (a[argFacts] &^ (bindLexFactsMask | bindLexReady)) | bindLexMode
		}
	} else if state >= wrappedStart {
		a.reduce(t, c)
		next := wrappedStep(state, c, gap, t.WordID() == a[argParent], t.EqualFold("script"))
		if next == 0 || next == wrappedDone {
			a[argParent] = 0
		}
		a[argFacts] = a[argFacts]&((1<<bindingShift)-1) | next<<bindingShift
		return
	} else {
		lexMode := hasRaw && a[argFacts]&bindLexMode != 0
		if lexMode && state != bindFailed {
			names, words, gaps := a[argParent], a[argHead+1], a[argGaps]
			fc, sc, cal, sty := a[argFirstCall], a[argSecondCall], a[argCallee], a[argStyleCall]
			lexBits := a[argFacts] & (bindLexFactsMask | bindLexReady)
			a.reduce(t, c)
			a[argParent], a[argHead+1], a[argGaps] = names, words, gaps&^0xffff|a[argGaps]&0xffff
			a[argFirstCall], a[argSecondCall], a[argCallee], a[argStyleCall] = fc, sc, cal, sty
			a[argFacts] = (a[argFacts] &^ (bindLexFactsMask | bindLexReady)) | lexBits
		} else {
			names, words, gaps := a[argParent], a[argHead+1], a[argGaps]
			a.reduce(t, c)
			if !lexMode {
				a[argParent], a[argHead+1] = names, words
				// The short server grammar still consults the final gap.
				a[argGaps] = gaps&^0xffff | a[argGaps]&0xffff
			}
		}
	}
	next := a.bindingStepLex(state, t, c, gap, raw, unedited, hasRaw && a[argFacts]&bindLexMode != 0)
	if next == bindFailed && a[argFacts]&bindLexMode != 0 {
		a[argFacts] &^= bindLexMode | bindLexReady
	}
	a[argFacts] = (a[argFacts] &^ (^(uint64(1)<<bindingShift - 1) &^ bindLexReady)) | next<<bindingShift
}

func validBindingIdent(raw []byte, unedited bool) bool {
	return unedited && len(raw) > 0 && len(raw) <= 16 && (raw[0] == '_' || isASCIIAlphaByte(raw[0]))
}

func (a *argumentState) bindingStepLex(state uint64, t ragel.SyntaxToken, c byte, gap bool, raw []byte, unedited, lexMode bool) uint64 {
	if !lexMode {
		return a.bindingStep(state, t, c, gap)
	}
	prevPhase := state & 31
	inComment := state&(3<<15) != 0
	next := a.bindingStep(state, t, c, gap)
	nextPhase := next & 31
	if nextPhase == bindFailed || inComment || c == '/' && (prevPhase == bindStart || prevPhase == bindArgument || prevPhase == bindOperator) {
		return next
	}
	first := state >> 9 & 15
	second := state >> 13 & 1
	facts := a[argFacts]
	len1 := int((facts >> bindLen1Shift) & bindLenMask)
	leftLen := int((facts >> bindLeftLenShift) & bindLenMask)
	rightLen := int((facts >> bindRightLenShift) & bindLenMask)
	preLen := int((facts >> bindPreLenShift) & bindLenMask)

	switch {
	case prevPhase == bindVariable && nextPhase == bindOperator:
		if !validBindingIdent(raw, unedited) {
			facts |= bindLexBad
			break
		}
		if first == 0 {
			a[argCallee], a[argStyleCall] = packRegBytes16(0, 0, raw)
			leftLen = len(raw)
		} else if second == 0 {
			if eqRegBytes16(a[argCallee], a[argStyleCall], leftLen, raw) {
				facts |= bindRightEqLeft
			}
			a[argHead+1], a[argParent] = packRegBytes16(0, 0, raw)
			rightLen = len(raw)
		} else {
			if eqRegBytes16(a[argCallee], a[argStyleCall], leftLen, raw) {
				facts |= bindCallEqLeft
			}
			if eqRegBytes16(a[argHead+1], a[argParent], rightLen, raw) {
				facts |= bindCallEqRight
			}
		}
	case prevPhase == bindWord && nextPhase == bindQuote:
		if !unedited || len(raw) == 0 || len(raw) > 16 {
			if second == 0 || facts&bindHasRef != 0 {
				facts |= bindLexBad
			} else {
				facts |= bindConcatOverflow
			}
			break
		}
		if second == 0 || facts&bindHasRef != 0 {
			if len1+len(raw) > 16 {
				facts |= bindLexBad
				break
			}
			for i := 0; i < len(raw); i++ {
				setRegBytes16At(&a[argFirstCall], &a[argSecondCall], len1+i, raw[i])
			}
			len1 += len(raw)
		} else {
			if len1+preLen+len(raw) > 16 {
				facts |= bindConcatOverflow
				break
			}
			for i := 0; i < len(raw); i++ {
				setRegBytes16At(&a[argFirstCall], &a[argSecondCall], len1+preLen+i, raw[i])
			}
			preLen += len(raw)
		}
	case prevPhase == bindReference && nextPhase == bindSeparator:
		if !validBindingIdent(raw, unedited) || !eqRegBytes16(a[argCallee], a[argStyleCall], leftLen, raw) || facts&bindConcatOverflow != 0 || len1+preLen > 16 {
			facts |= bindLexBad
			break
		}
		if preLen > 0 {
			reverseRegBytes16(&a[argFirstCall], &a[argSecondCall], 0, len1-1)
			reverseRegBytes16(&a[argFirstCall], &a[argSecondCall], len1, len1+preLen-1)
			reverseRegBytes16(&a[argFirstCall], &a[argSecondCall], 0, len1+preLen-1)
			len1 += preLen
			preLen = 0
		}
		facts |= bindHasRef
	case nextPhase == bindDone:
		n := int(next >> 5 & 15)
		ok := facts&bindLexBad == 0 && len1 > 0 && n >= 2 && n <= bindingLimit
		if ok {
			if second == 0 {
				ok = facts&bindRightEqLeft != 0
			} else if facts&bindHasRef != 0 {
				ok = n >= 3 && facts&bindConcatOverflow == 0 && facts&bindCallEqRight != 0
			} else {
				ok = facts&bindCallEqLeft != 0 && facts&bindRightEqLeft == 0
			}
		}
		if ok {
			facts |= bindLexReady
		} else {
			facts &^= bindLexReady
		}
	}
	facts &^= (bindLenMask << bindLen1Shift) | (bindLenMask << bindLeftLenShift) | (bindLenMask << bindRightLenShift) | (bindLenMask << bindPreLenShift)
	facts |= uint64(len1&bindLenMask) << bindLen1Shift
	facts |= uint64(leftLen&bindLenMask) << bindLeftLenShift
	facts |= uint64(rightLen&bindLenMask) << bindRightLenShift
	facts |= uint64(preLen&bindLenMask) << bindPreLenShift
	a[argFacts] = facts
	return next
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

func (a *argumentState) mayBindServerCall() bool {
	if a[argFacts]&bindLexMode != 0 {
		return (a[argFacts]>>bindingShift)&31 == bindDone && a[argFacts]&bindLexReady != 0
	}
	state := a[argFacts] >> bindingShift
	if state&31 != bindDone {
		return false
	}
	n := int(state >> 5 & 15)
	if n < 2 || n > bindingLimit {
		return false
	}
	names := a[argParent]
	lLen, rLen := names&31, (names>>16)&31
	if lLen == 0 || lLen > 16 || rLen == 0 || rLen > 16 {
		return false
	}
	if state>>13&1 == 0 {
		return lLen == rLen
	}
	if names>>48 != 0 {
		return n >= 3 && (names>>48)&31 == lLen && ((names>>32)&31) == rLen
	}
	return (names>>32)&31 == lLen && rLen != 0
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

var serverCallTargets = [...]string{"system", "exec", "passthru", "shell_exec", "assert", "popen", "proc_open"}

func (a *argumentState) boundCallableBytes(dst *[16]byte) int {
	if a[argFacts]&(bindLexMode|bindLexReady) != (bindLexMode|bindLexReady) || ((a[argFacts]>>bindingShift)&31) != bindDone {
		return 0
	}
	n := int((a[argFacts] >> bindLen1Shift) & bindLenMask)
	if n <= 0 || n > len(dst) {
		return 0
	}
	for i := 0; i < n; i++ {
		dst[i] = regBytes16At(a[argFirstCall], a[argSecondCall], i)
	}
	return n
}

func (a *argumentState) boundServerCallFacts() bool {
	var name [16]byte
	n := a.boundCallableBytes(&name)
	if n == 0 {
		return false
	}
	for _, s := range serverCallTargets {
		if httpEqualFold(name[:n], s) {
			return true
		}
	}
	return false
}
