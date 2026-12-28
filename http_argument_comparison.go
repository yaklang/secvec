//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// This reducer owns bits 24..47 on SQL tracks only. It recognizes a
// computed comparison even when an enclosing quote belongs to the
// application. Neither operand, nor any reconstructed text, is stored.
const (
	sqlConstructShift        = 24
	sqlConstructMask  uint64 = 0xffffff << sqlConstructShift
)

const (
	codeName byte = iota + 1
	codeOpen
	codeNumber
	codeClose
	codeAfter
	codeConcat
	codeRight
	codeOuter
	codeArgument
	codeDelimiter
	codeBound
	codeDash
	codeTerminal
)

// The conjunction must complete the numeric prefix, optionally closing
// its quote, groups or source alias. Never search a free-form statement
// or a document for a pair of disconnected expressions.
func (a *argumentState) numericBoundary() bool {
	n := int(a[argCount])
	if n == 0 || n >= 16 || a.at(0) != argNumber || a.gap(0) {
		return false
	}
	i := 1
	if a.at(i) == '\'' || a.at(i) == '"' {
		i++
	}
	for a.at(i) == ')' {
		i++
	}
	if a.at(i) == argAs && argumentName(a.at(i+1)) && a.gap(i+1) {
		i += 2
	}
	if a.at(i) == argFilter && a.at(i+1) == argNumber && a.at(i+2) == '=' && a.at(i+3) == argNumber {
		i += 4
	}
	return i == n
}

func codeConstructor(t ragel.SyntaxToken) bool {
	return t.EqualFold("char") || t.EqualFold("chr") || t.EqualFold("nchar")
}

// Require a chain of scalar constructors on the left and another
// constructor nested under at least two completed calls on the right.
// The only expression operator inside an argument list is concatenation.
func (a *argumentState) bindConstructedOperand(t ragel.SyntaxToken, c byte, gap bool) {
	a.bindConstructedOperandLex(t, c, gap, nil, false, false)
}

func (a *argumentState) bindConstructedOperandLex(t ragel.SyntaxToken, c byte, gap bool, raw []byte, unedited, hasRaw bool) {
	bits := a[argFacts] >> sqlConstructShift
	phase, count, depth := byte(bits), byte(bits>>8), byte(bits>>16)
	next := byte(0)
	switch phase {
	default:
		next, count, depth = a.xmlStepLex(t, c, gap, phase, count, depth, unedited, hasRaw)
	case 0:
		if gap && a.numericBoundary() {
			next = codeName
		}
	case codeName:
		if codeConstructor(t) && (depth == 0 || depth >= 2) {
			next = codeOpen
		} else if depth == 0 && count == 0 && gap {
			next, count = a.xmlOwnerLex(t, raw, unedited, hasRaw)
		}
	case codeOpen:
		if c == '(' {
			next = codeNumber
		}
	case codeNumber:
		if c == argNumber && t.End()-t.Start() <= 7 {
			next = codeClose
		}
	case codeClose:
		if c == ')' {
			if depth == 0 {
				count++
				next = codeAfter
			} else {
				count = 0 // a nested constructor has been closed
				next = codeDelimiter
			}
		}
	case codeAfter:
		if c == '|' {
			next = codeConcat
		} else if c == '=' && count >= 3 {
			next = codeRight
		}
	case codeConcat:
		if c == '|' && !gap {
			next = codeName
		}
	case codeRight:
		if t.ASCIIName() && !codeConstructor(t) {
			next = codeOuter
		}
	case codeOuter:
		if c == '(' && depth < 8 {
			depth++
			next = codeArgument
		}
	case codeArgument:
		switch {
		case codeConstructor(t):
			if depth >= 2 {
				next = codeOpen
			}
		case c == argNumber || t.EqualFold("null"):
			next = codeDelimiter
		case t.ASCIIName():
			next = codeOuter
		}
	case codeDelimiter:
		switch c {
		case ',':
			next = codeArgument
		case '|':
			next = codeConcat
		case ')':
			depth--
			if depth != 0 {
				next = codeDelimiter
			} else if count == 0 {
				next = codeBound
			}
		}
	case codeBound:
		if c == argBool || c == ')' || c == '#' || c == ';' {
			next = codeTerminal
		} else if c == '-' {
			next = codeDash
		}
	case codeDash:
		if c == '-' && !gap {
			next = codeTerminal
		}
	case codeTerminal, xmlTerminal:
		return
	}
	a[argFacts] &^= sqlConstructMask
	if next != 0 {
		a[argFacts] |= (uint64(next) | uint64(count)<<8 | uint64(depth)<<16) << sqlConstructShift
	}
}

func (a *argumentState) constructedOperandBound() bool {
	phase := byte(a[argFacts] >> sqlConstructShift)
	return phase == codeBound || phase == codeTerminal
}

func (a *argumentState) constructedComparison(s *ragel.SyntaxSummary) bool {
	return a.constructedOperandBound() && s.Processed <= 512 && !s.SQL.Status.Incomplete() && !s.Status.Incomplete()
}
