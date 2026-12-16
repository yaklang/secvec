package secvec

// valueCursor consumes a recorded layout, never an arbitrary expression.
// A run consists of an optional word followed by a single separator.
// Keep the word and separator independent so that accepting a close or
// a comma can never skip an unexpected identifier.
type valueCursor struct {
	argumentLayout
	i    int
	word bool
	// A decoded projection has no declared source. It admits only
	// unqualified names and numbers, and at most one aggregation.
	projection, reduced bool
}

func (p *valueCursor) take(c byte) bool {
	x := p.at(p.i)
	if x.after != c || !p.word && len(x.text) != 0 {
		return false
	}
	p.i++
	p.word = false
	return true
}

func (p *valueCursor) ident() []byte {
	if p.word || !p.at(p.i).name() {
		return nil
	}
	start, _, _, _ := p.runs.Run(p.i)
	p.word = true
	for p.take('_') {
		if len(p.at(p.i).text) == 0 {
			return nil
		}
		p.word = true
	}
	return p.b[start:p.mark(p.i)]
}

func (p *valueCursor) number() bool {
	if p.word {
		return false
	}
	p.take('-')
	if !p.at(p.i).number() {
		return false
	}
	p.word = true
	if p.take('.') {
		if !p.at(p.i).number() {
			return false
		}
		p.word = true
	}
	return true
}

func (p *valueCursor) comma() bool {
	if !p.take(',') {
		return false
	}
	p.take(' ')
	return true
}

// A data declaration may contain a quoted atom such as a date,
// timestamp, format component or key. Do not allow escaping, paths,
// comments, quotes within quotes or operator-bearing strings.
func (p *valueCursor) atom() bool {
	if !p.take('\'') {
		return false
	}
	for {
		r := p.at(p.i)
		if len(r.text) == 0 {
			return false
		}
		p.word = true
		switch r.after {
		case ' ', '.', ':', '-', '_':
			p.take(r.after)
		default:
			return p.take('\'')
		}
	}
}

func (p *valueCursor) arguments(depth int, close byte) bool {
	for {
		if !p.value(depth) {
			return false
		}
		if p.take(close) {
			return true
		}
		if !p.comma() {
			return false
		}
	}
}

func (p *valueCursor) value(depth int) bool {
	// Each nested operation consumes a separator before descending.
	// Bound the stack independently of the 64-separator input budget.
	if depth > 4 {
		return false
	}
	r := p.at(p.i)
	if r.number() || len(r.text) == 0 && r.after == '-' {
		return p.number()
	}
	if r.after == '\'' && len(r.text) == 0 {
		return !p.projection && p.atom()
	}
	if p.take('[') {
		return !p.projection && p.arguments(depth+1, ']')
	}
	id := p.ident()
	if len(id) == 0 {
		return false
	}
	if !p.take('(') {
		return !p.take('.') || !p.projection && len(p.ident()) > 0
	}
	return p.call(id, depth)
}

func (p *valueCursor) call(id []byte, depth int) bool {
	if httpEqualFold(id, "cast") {
		if !p.value(depth+1) || !p.take(' ') || !httpEqualFold(p.ident(), "as") || !p.take(' ') {
			return false
		}
		return projectionNumberType(p.ident()) && p.take(')')
	}
	if httpEqualFold(id, "array") && p.take(')') {
		return !p.projection
	}
	if dataReduction(id) {
		if p.projection && p.reduced {
			return false
		}
		p.reduced = true
	} else if !dataTransform(id) {
		return false
	}
	return p.arguments(depth+1, ')')
}

// Closed set of data constructors, scalar transforms and aggregates.
// Every nested call, including the root operation, is checked.
func dataOperation(b []byte) bool { return dataReduction(b) || dataTransform(b) }

// A standalone measure can look like a call to an interpreter. Account
// for the whole value using the recorded runs. Without a statement
// boundary require exactly one unqualified column, never a free string,
// a second call, a nullary operation or an arbitrary function name.
func (t literalLayout) columnTransform() bool {
	op := t.identifierEnd(0)
	if op < 0 || t.at(op).after != '(' {
		return false
	}
	arg := t.identifierEnd(op + 1)
	return arg >= 0 && t.at(arg).after == ')' && arg+1 == int(t.l.Count) &&
		len(t.at(arg+1).text) == 0 && dataOperation(t.raw[:t.l.Offsets[op]])
}

func dataReduction(b []byte) bool {
	for _, op := range [...]string{"array_agg", "quantile", "percentile", "approx_quantile", "approx_percentile", "count", "min", "max", "sum", "avg"} {
		if httpEqualFold(b, op) {
			return true
		}
	}
	return false
}

func dataTransform(b []byte) bool {
	for _, op := range [...]string{
		"array", "coalesce", "nullif", "struct", "map", "array_sort", "sort_array",
		"pow", "power", "round", "ceil", "floor", "abs", "sqrt", "log", "exp", "cos", "sin", "tan",
		"length", "lower", "upper", "trim", "substr", "substring", "replace", "concat",
		"date", "timestamp", "to_date", "to_timestamp", "try_to_timestamp", "date_part", "date_trunc", "timestamp_trunc", "datetime_trunc",
		"year", "month", "hour", "minute", "second",
	} {
		if httpEqualFold(b, op) {
			return true
		}
	}
	return false
}

// Consume all runs through a single terminator. Parameter arity and
// application types are intentionally outside this structural projection.
func (t argumentLayout) closedDataCall() bool {
	p := valueCursor{argumentLayout: t}
	op := p.ident()
	return dataOperation(op) && p.take('(') && p.arguments(1, ')') && p.take(';') && p.i+1 == t.runs.Len() && len(p.at(p.i).text) == 0
}

// A projection has exactly one expression, with a known operation at
// every level. No relation, alias, wildcard, string or terminator.
func (t argumentLayout) computedProjection() bool {
	p := valueCursor{argumentLayout: t, projection: true}
	if !httpEqualFold(p.ident(), "select") || !p.take(' ') {
		return false
	}
	op := p.ident()
	return len(op) > 0 && p.take('(') && p.call(op, 0) &&
		p.i+1 == t.runs.Len() && len(p.at(p.i).text) == 0
}
