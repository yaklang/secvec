package secvec

import "github.com/yaklang/minirehs/ragel"

// SQLTruth is the result of a direct comparison, independent of the
// detection decision. Unresolved includes unsupported dialect semantics.
type SQLTruth uint8

const (
	SQLUnresolved SQLTruth = iota
	SQLFalse
	SQLTrue
	SQLNull
)

// ConstantTruth evaluates only the selected pair, without applying any
// surrounding AND, OR, NOT or WHERE. Pass the original segment used for
// SQLRelations. Never interpret a quoted value, a column, an escape or
// a partial source mapping as a decimal.
func (e SQLRelationEvidence) ConstantTruth(raw []byte) SQLTruth {
	c := &e.Comparison
	l, op, r := e.RawLeft, e.RawOperator, e.RawRight
	if c.Left != ragel.RoleLiteral || c.Right != ragel.RoleLiteral ||
		l[0] >= l[1] || l[1] > op[0] || op[0] >= op[1] || op[1] > r[0] ||
		r[0] >= r[1] || uint64(r[1]) > uint64(len(raw)) || r[1]-l[0] > maxNumericView {
		return SQLUnresolved
	}
	a, b := raw[l[0]:l[1]], raw[r[0]:r[1]]
	if !directOperator(raw[op[0]:op[1]], c.Operator) {
		return SQLUnresolved
	}
	leftNull, rightNull := eqFoldASCII(a, "null"), eqFoldASCII(b, "null")
	if !leftNull && !unsignedDecimal(a) || !rightNull && !unsignedDecimal(b) {
		return SQLUnresolved
	}
	switch c.Operator {
	case ragel.SQLIs, ragel.SQLIsNot:
		if !rightNull {
			return SQLUnresolved
		}
		return sqlTruth(leftNull == (c.Operator == ragel.SQLIs))
	case ragel.SQLIsDistinctFrom, ragel.SQLIsNotDistinctFrom:
		same := leftNull && rightNull || !leftNull && !rightNull && compareUnsignedDecimal(a, b) == 0
		return sqlTruth(same == (c.Operator == ragel.SQLIsNotDistinctFrom))
	}
	if leftNull || rightNull {
		return SQLNull
	}
	cmp := compareUnsignedDecimal(a, b)
	switch c.Operator {
	case ragel.SQLEqual:
		return sqlTruth(cmp == 0)
	case ragel.SQLNotEqual:
		return sqlTruth(cmp != 0)
	case ragel.SQLLess:
		return sqlTruth(cmp < 0)
	case ragel.SQLLessEqual:
		return sqlTruth(cmp <= 0)
	case ragel.SQLGreater:
		return sqlTruth(cmp > 0)
	case ragel.SQLGreaterEqual:
		return sqlTruth(cmp >= 0)
	}
	return SQLUnresolved
}

// The token projection can refer to a decoded operator, a comment
// between two keywords or a wider source range. Evaluate only an
// unambiguous spelling in the supplied source.
func directOperator(raw []byte, op ragel.SQLComparator) bool {
	switch op {
	case ragel.SQLEqual:
		return string(raw) == "="
	case ragel.SQLNotEqual:
		return string(raw) == "<>" || string(raw) == "!="
	case ragel.SQLLess:
		return string(raw) == "<"
	case ragel.SQLLessEqual:
		return string(raw) == "<="
	case ragel.SQLGreater:
		return string(raw) == ">"
	case ragel.SQLGreaterEqual:
		return string(raw) == ">="
	case ragel.SQLIs, ragel.SQLIsNot, ragel.SQLIsDistinctFrom, ragel.SQLIsNotDistinctFrom:
		s := sqlScalarReader{p: raw}
		if !s.take("is") || s.take("not") != (op == ragel.SQLIsNot || op == ragel.SQLIsNotDistinctFrom) {
			return false
		}
		if op == ragel.SQLIsDistinctFrom || op == ragel.SQLIsNotDistinctFrom {
			if !s.take("distinct") || !s.take("from") {
				return false
			}
		}
		return len(s.p) == 0
	}
	return false
}

func sqlTruth(ok bool) SQLTruth {
	if ok {
		return SQLTrue
	}
	return SQLFalse
}

func unsignedDecimal(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	for _, c := range p {
		if !jsonDigit(c) {
			return false
		}
	}
	return true
}

// A leading zero does not change magnitude. Compare digit strings so
// reasoning about a long identifier never depends on machine word size.
func compareUnsignedDecimal(a, b []byte) int {
	for len(a) > 1 && a[0] == '0' {
		a = a[1:]
	}
	for len(b) > 1 && b[0] == '0' {
		b = b[1:]
	}
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	for i, c := range a {
		if c != b[i] {
			return int(c) - int(b[i])
		}
	}
	return 0
}
