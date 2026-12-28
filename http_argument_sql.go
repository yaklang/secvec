//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// SQL and script reducers are mutually exclusive. Keep the ordinary
// token sequence unchanged, including all comment punctuation. For a
// numeric head, also test whether two successive query operators were
// divided by complete block comments. No input replay or concatenation.
const (
	sqlNoJoin byte = iota
	sqlSetStart
	sqlSetWord
	sqlProjectionStart
	sqlProjectionWord
	sqlListStart
	sqlItem
	sqlAfterItem
	sqlClosing
	sqlDone
)

func reduceSQLArgument(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
	(*argumentState)(reg).reduceSQL(t, nil, false, false)
}

func reduceSQLArgumentLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, raw []byte, unedited bool) {
	(*argumentState)(reg).reduceSQL(t, raw, unedited, true)
}

func (a *argumentState) reduceSQL(t ragel.SyntaxToken, raw []byte, unedited, hasRaw bool) {
	c := argumentClass(t)
	n := a[argCount]
	gap := uint64(t.Start()) > a[argEnd]
	if n == 0 {
		if c == argNumber {
			a[argFacts] |= uint64(sqlSetStart) << 48
		} else if c == argSelect && !gap {
			a[argFacts] |= uint64(computeFunction) << computationShift
		}
	} else if state := byte(a[argFacts] >> computationShift); state != 0 {
		next := computationStep(state, c, t, gap)
		a[argFacts] = a[argFacts]&^(255<<computationShift) | uint64(next)<<computationShift
	} else if state := byte(a[argFacts] >> 48); state != sqlNoJoin {
		part := byte(a[argFacts] >> 56)
		state, part = splitQueryStep(state, part, c, t, gap)
		a[argFacts] = a[argFacts]&((1<<48)-1) | uint64(state)<<48 | uint64(part)<<56
	}
	if a[argFacts]&sqlConstructMask != 0 || c == argBool && n < 16 && byte(a[argHead]) == argNumber {
		a.bindConstructedOperandLex(t, c, gap, raw, unedited, hasRaw)
	}
	a.accept(t, c)
}

func splitQueryStep(state, part, c byte, t ragel.SyntaxToken, gap bool) (byte, byte) {
	switch state {
	case sqlSetStart, sqlProjectionStart, sqlListStart:
		if c == '+' {
			return state + 1, 0
		}
		if !gap {
			return 0, 0
		}
		state++
	}
	switch state {
	case sqlSetWord, sqlProjectionWord:
		word := "union"
		if state == sqlProjectionWord {
			word = "select"
		}
		progress, done := keywordPart(word, part, t, gap)
		if done {
			return state + 1, 0
		}
		if progress != 0 {
			return state, progress
		}
	case sqlItem:
		if c == argNumber {
			return sqlAfterItem, part
		}
	case sqlAfterItem:
		if c == ',' {
			return sqlItem, 1
		}
		if part != 0 && c == '-' {
			return sqlClosing, 0
		}
	case sqlClosing:
		if !gap && c == '-' {
			return sqlDone, 0
		}
	}
	return 0, 0
}

// A terminal marker is only meaningful after a complete observed prefix.
// Spaces between the two bytes of a delimiter invalidate the relation.
func (a *argumentState) terminalAt(i int) bool {
	n := int(a[argCount])
	if i+1 == n && a.at(i) == '#' {
		return true
	}
	if i+2 != n || a.gap(i+1) {
		return false
	}
	return a.at(i) == '-' && a.at(i+1) == '-' || a.at(i) == '/' && a.at(i+1) == '*'
}

func (a *argumentState) interruptedSQL(q *ragel.SQLSyntax) bool {
	n := int(a[argCount])
	if q.Terminators == 0 && byte(a[argFacts]>>48) == sqlDone && q.Comments >= 2 {
		return true
	}
	if n > 0 && a.at(0) == '\'' && a.interruptedQuote(q) {
		return true
	}
	// A media variable is not a destination. Require a quoted network
	// path assignment in the same database operation.
	if a.at(0) == argBackup && a.at(1) == argDatabase && argumentName(a.at(2)) && (a.at(3) == argTo || a.at(3) == argFrom) && argumentName(a.at(4)) &&
		a.at(5) == '=' && a.at(6) == '\'' && a.tail(0) == '\'' && a.at(7) == '\\' && a.at(8) == '\\' && !a.gap(7) && !a.gap(8) &&
		argumentName(a.at(9)) && !a.gap(9) && n >= 13 &&
		q.Literals == 1 && q.Comparisons == 1 && q.Comments == 0 && q.Terminators == 0 {
		return true
	}
	if n < 3 || n > 16 || q.Terminators != 0 {
		return false
	}
	if (a.at(1) == '"' || a.at(1) == '\'') && argumentName(a.at(0)) && !a.gap(1) && a.terminalAt(2) {
		return true
	}
	if q.Bindings.Mutations != 0 {
		// Both branches of this conditional must be present. A simple
		// constant expression or a standalone write cannot qualify.
		return a.at(0) == argIf && a.at(1) == '(' && a.at(2) == argNumber && a.at(3) == '=' && a.at(4) == argNumber && a.at(5) == ')' &&
			a.at(6) == argSelect && a.at(7) == argNumber && a.at(8) == argElse && a.at(9) == argMutation &&
			q.Bindings.LiteralComparisons == 1 && q.Bindings.Mutations == 1 && q.Projections == 1 && n >= 13 && a.terminalAt(n-2)
	}
	switch a.at(0) {
	case argBool:
		if !a.gap(1) {
			return false
		}
		if argumentName(a.at(1)) && a.at(2) == '=' && argumentName(a.at(3)) && a.terminalAt(4) {
			return true
		}
		// A comparison chain breaking into a second, unclosed string.
		return n == 12 && a.at(1) == argNumber && a.at(2) == '=' && a.at(3) == argNumber && a.at(4) == argBool && a.at(5) == '(' &&
			a.at(6) == '\'' && argumentName(a.at(7)) && a.at(8) == '\'' && a.at(9) == argPattern && a.at(10) == '\'' && argumentName(a.at(11)) &&
			q.Bindings.LiteralComparisons == 1 && q.BooleanLinks > 0
	case argNumber:
		return n == 7 && a.at(1) == '|' && a.at(2) == '|' && !a.gap(2) && argumentName(a.at(3)) && a.at(4) == argIs && a.at(5) == argNot && a.at(6) == argTruth &&
			q.Comparisons == 1
	case argAs:
		return n == 10 && argumentName(a.at(1)) && a.at(2) == argFilter && a.at(3) == argNumber && a.at(4) == '=' && a.at(5) == argNumber &&
			a.at(6) == argBool && a.at(7) == argNumber && a.at(8) == '=' && a.at(9) == argNumber && q.Bindings.LiteralComparisons == 2
	}
	return false
}

// Access only retained roles. For up to 24 tokens the prefix plus the
// rolling tail are a lossless description of their classes.
func (a *argumentState) roleAt(i int) byte {
	if i < 16 {
		return a.at(i)
	}
	if j := uint(a[argCount]) - 1 - uint(i); j < 8 {
		return a.tail(j)
	}
	return 0
}

// An unmatched outer quote may hide a local expression from the SQL
// parser. Require both boundaries and account for every argument.
func (a *argumentState) interruptedQuote(q *ragel.SQLSyntax) bool {
	n := int(a[argCount])
	if n > 24 || n < 12 || q.Terminators != 0 || q.Comments != 0 {
		return false
	}
	// Repeated privilege assignments with a name on each side.
	if a.at(1) == argGrant {
		i := 1
		for a.roleAt(i) == argGrant && argumentName(a.roleAt(i+1)) && a.roleAt(i+2) == argTo &&
			argumentName(a.roleAt(i+3)) && a.roleAt(i+4) == ';' {
			i += 5
		}
		return i >= 11 && n == i+2 && a.tail(1) == '-' && a.tail(0) == '-' && !a.gap(n-1)
	}
	if a.at(1) != '|' || a.at(2) != '|' || a.gap(2) || !argumentName(a.at(3)) || a.at(4) != '.' || !argumentName(a.at(5)) ||
		a.at(6) != '(' || !a.ends('|', '|', '\'') || a.gap(n-2) || a.tail(3) != ')' {
		return false
	}
	i := 7
	for i < n-4 {
		if a.roleAt(i) != '\'' || !argumentName(a.roleAt(i+1)) || a.roleAt(i+2) != '\'' {
			return false
		}
		i += 3
		if i == n-4 {
			return true
		}
		if a.roleAt(i) != ',' {
			return false
		}
		i++
	}
	return false
}
