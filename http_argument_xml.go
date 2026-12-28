//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// One expression may construct a path argument for an XML function
// from a scalar subquery. Require a numeric predicate boundary, two
// flanking byte literals and a comparison inside that projection.
// Reuse the SQL operand state and the markup coordinates. These
// grammars never run on the same track.
const (
	xmlOpen byte = codeTerminal + 1 + iota
	xmlDocument
	xmlSeparator
	xmlJoin
	xmlJoinOpen
	xmlLeft
	xmlLeftEnd
	xmlProjection
	xmlScalar
	xmlFunction
	xmlNumber
	xmlEquals
	xmlCompared
	xmlComma
	xmlArgument
	xmlDelimiter
	xmlGroupEnd
	xmlRightStart
	xmlRight
	xmlJoinEnd
	xmlLast
	xmlReplacement
	xmlClose
	xmlBound
	xmlDash
	xmlTerminal
)
const (
	xmlUpdate byte = 1 << iota
	xmlExtra
	xmlLexChecked
	xmlOwnerLexOK
	xmlHexBad
)

// The compact token dictionary supports at most ten letters. Validate
// the longer owner against the original byte interval at projection.
func (a *argumentState) xmlOwner(t ragel.SyntaxToken) (byte, byte) {
	return a.xmlOwnerLex(t, nil, false, false)
}

func (a *argumentState) xmlOwnerLex(t ragel.SyntaxToken, raw []byte, unedited, hasRaw bool) (byte, byte) {
	var flags byte
	if t.EqualFold("updatexml") {
		flags = xmlUpdate
	} else if !t.ASCIIName() || t.End()-t.Start() != uint32(len("extractvalue")) {
		return 0, 0
	}
	if hasRaw {
		flags |= xmlLexChecked
		if unedited && (t.EqualFold("updatexml") || len(raw) == len("extractvalue") && httpEqualFold(raw, "extractvalue")) {
			flags |= xmlOwnerLexOK
		}
	}
	a[argStyleCall] = uint64(t.Start())<<32 | uint64(t.End())
	return xmlOpen, flags
}

func (a *argumentState) xmlStep(t ragel.SyntaxToken, c byte, gap bool, phase, flags, depth byte) (byte, byte, byte) {
	return a.xmlStepLex(t, c, gap, phase, flags, depth, false, false)
}

func (a *argumentState) xmlStepLex(t ragel.SyntaxToken, c byte, gap bool, phase, flags, depth byte, unedited, hasRaw bool) (byte, byte, byte) {
	next := byte(0)
	pos := uint64(t.Start())<<32 | uint64(t.End())
	switch phase {
	case xmlOpen:
		if c == '(' {
			next = xmlDocument
		}
	case xmlDocument, xmlReplacement:
		if t.Number() {
			next = phase + 1
		}
	case xmlSeparator:
		if c == ',' {
			next = xmlJoin
		}
	case xmlJoin:
		if t.EqualFold("concat") {
			next = xmlJoinOpen
		}
	case xmlJoinOpen:
		if c == '(' {
			next = xmlLeft
		}
	case xmlLeft:
		switch {
		case c == '(' && a[argFirstCall] != 0:
			next = xmlProjection
		case t.ASCIIIdentifier() && !t.ASCIIName() && !t.Number() && flags&xmlExtra == 0:
			if a[argFirstCall] == 0 {
				a[argFirstCall] = pos
			} else {
				flags |= xmlExtra
				a[argCallee] = pos
			}
			if hasRaw && !(unedited && t.EvenHexLiteral()) {
				flags |= xmlHexBad
			}
			next = xmlLeftEnd
		}
	case xmlLeftEnd:
		if c == ',' {
			next = xmlLeft
		}
	case xmlProjection:
		if c == argSelect {
			next = xmlScalar
		}
	case xmlScalar:
		// A single scalar call must own both the numeric comparison
		// and at least one subsequent argument. Groups cannot lend
		// an operand to a sibling call or a separate projection.
		if c == '(' && depth < 8 {
			depth++
			next = xmlScalar
		} else if t.ASCIIName() && (c == argName || c == argIf || c == argDrive) {
			next = xmlFunction
		}
	case xmlFunction:
		if c == '(' {
			next = xmlNumber
		}
	case xmlNumber, xmlCompared, xmlArgument:
		if t.Number() {
			next = phase + 1
		}
	case xmlEquals:
		if c == '=' {
			next = xmlCompared
		}
	case xmlComma:
		if c == ',' {
			next = xmlArgument
		}
	case xmlDelimiter:
		if c == ',' {
			next = xmlArgument
		} else if c == ')' {
			next = xmlGroupEnd
		}
	case xmlGroupEnd:
		if c == ')' {
			if depth == 0 {
				next = xmlRightStart
			} else {
				depth--
				next = xmlGroupEnd
			}
		}
	case xmlRightStart:
		if c == ',' {
			next = xmlRight
		}
	case xmlRight:
		if t.ASCIIIdentifier() && !t.ASCIIName() && !t.Number() {
			a[argSecondCall] = pos
			if hasRaw && !(unedited && t.EvenHexLiteral()) {
				flags |= xmlHexBad
			}
			next = xmlJoinEnd
		}
	case xmlJoinEnd:
		if c == ')' {
			next = xmlLast
		}
	case xmlLast:
		if flags&xmlUpdate == 0 && c == ')' {
			next = xmlBound
		}
		if flags&xmlUpdate != 0 && c == ',' {
			next = xmlReplacement
		}
	case xmlClose:
		if c == ')' {
			next = xmlBound
		}
	case xmlBound:
		switch c {
		case argBool, ')', '#', ';':
			next = xmlTerminal
		case '-':
			next = xmlDash
		}
	case xmlDash:
		if c == '-' && !gap {
			next = xmlTerminal
		}
	}
	return next, flags, depth
}

func (a *argumentState) mayBindXMLProjection(s *ragel.SyntaxSummary) bool {
	phase := byte(a[argFacts] >> sqlConstructShift)
	return (phase == xmlBound || phase == xmlTerminal) &&
		a[argFacts]&argControl == 0 && s.Processed <= 512 &&
		!s.Status.Incomplete() && !s.SQL.Status.Incomplete() &&
		uint32(a[argStyleCall]) > uint32(a[argStyleCall]>>32)
}

func (a *argumentState) xmlProjectionBound(s *ragel.SyntaxSummary, f *ragel.FieldSyntax, raw string) bool {
	phase := byte(a[argFacts] >> sqlConstructShift)
	if phase != xmlBound && phase != xmlTerminal || a[argFacts]&argControl != 0 || s.Processed > 512 || s.Status.Incomplete() || s.SQL.Status.Incomplete() {
		return false
	}
	word := func(pos uint64) string { return sourceWord(raw, f, uint32(pos>>32), uint32(pos)) }
	call := word(a[argStyleCall])
	if !httpEqualFold([]byte(call), "updatexml") && !httpEqualFold([]byte(call), "extractvalue") {
		return false
	}
	for i, at := range [...]uint64{a[argFirstCall], a[argSecondCall], a[argCallee]} {
		if i == 2 && byte(a[argFacts]>>(sqlConstructShift+8))&xmlExtra == 0 {
			break
		}
		v := word(at)
		if len(v) < 4 || len(v)%2 != 0 || v[0] != '0' || v[1]|32 != 'x' {
			return false
		}
		for i := 2; i < len(v); i++ {
			if !isHexChar(v[i]) {
				return false
			}
		}
	}
	return true
}

func (a *argumentState) xmlProjectionBoundFacts(s *ragel.SyntaxSummary) bool {
	if !a.mayBindXMLProjection(s) {
		return false
	}
	flags := byte(a[argFacts] >> (sqlConstructShift + 8))
	return flags&(xmlLexChecked|xmlOwnerLexOK|xmlHexBad) == xmlLexChecked|xmlOwnerLexOK
}
