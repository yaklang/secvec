package secvec

// Consume a strict subset of RFC 9535 filters using only the punctuation
// index of this segment. No quoted strings, regexps, free calls, nested
// filters or suffixes. Whitespace is allowed only between complete tokens.
func (t literalLayout) memberFilter() bool {
	if len(t.raw) < 6 || t.raw[0] != '$' || t.raw[len(t.raw)-1] != ']' {
		return false
	}
	p := filterCursor{layout: t}
	if !p.take('$') || !p.take('[') {
		return false
	}
	p.space()
	if !p.take('?') {
		return false
	}
	p.space()
	neg := p.take('!')
	p.space()
	group := p.take('(')
	p.space()
	if p.sep() == '@' {
		if !p.member() {
			return false
		}
		p.space()
		if p.comparison() {
			if neg && !group {
				return false
			}
			p.space()
			if !p.member() {
				return false
			}
		}
	} else {
		// A measuring function must return a value for a comparison.
		// count accepts a node list, length needs a singular path.
		name := p.run().text
		count := string(name) == "count"
		if neg && !group || !count && string(name) != "length" {
			return false
		}
		p.word = true
		if !p.take('(') {
			return false
		}
		p.space()
		if !p.take('@') {
			return false
		}
		for {
			p.space()
			if !p.take('.') {
				break
			}
			if count && p.take('*') {
				p.space()
				break
			}
			if !p.run().name() {
				return false
			}
			p.word = true
		}
		if !p.take(')') {
			return false
		}
		p.space()
		if !p.comparison() {
			return false
		}
		p.space()
		n := p.run()
		if !n.number() || n.digits > 1 && n.text[0] == '0' {
			return false
		}
		p.word = true
	}
	p.space()
	if group && !p.take(')') {
		return false
	}
	p.space()
	return p.take(']') && p.i == int(t.l.Count) && len(p.run().text) == 0
}

// A run precedes each separator. A separator is visible only after the
// whole run has been accounted for. Every successful take advances one
// of at most 16 boundaries.
type filterCursor struct {
	layout literalLayout
	i      int
	word   bool
}

func (p *filterCursor) run() literalRun { return p.layout.at(p.i) }

func (p *filterCursor) sep() byte {
	x := p.run()
	if !p.word && len(x.text) != 0 {
		return 0
	}
	return x.after
}

func (p *filterCursor) take(sep byte) bool {
	if p.sep() != sep {
		return false
	}
	p.i++
	p.word = false
	return true
}

func (p *filterCursor) space() {
	for {
		switch p.sep() {
		case ' ', '\t', '\r', '\n':
			p.i++
			p.word = false
		default:
			return
		}
	}
}

func (p *filterCursor) member() bool {
	if !p.take('@') || !p.take('.') || !p.run().name() {
		return false
	}
	p.word = true
	return true
}

func (p *filterCursor) comparison() bool {
	switch p.sep() {
	case '<', '>':
		p.i++
		p.word = false
		p.take('=')
		return true
	case '=', '!':
		if next := p.layout.at(p.i + 1); len(next.text) == 0 && next.after == '=' {
			p.i += 2
			p.word = false
			return true
		}
	}
	return false
}

// selector accounts for every run in a list slice or a filtered JSON
// path. A filter may measure its own node, never an arbitrary expression.
// Both ends must belong to the same input. A wildcard, expansion or
// trailing operation by itself does not establish a data selector.
func (t literalLayout) selector() bool {
	if len(t.raw) == 0 || t.raw[0] != '$' || t.raw[len(t.raw)-1] != ']' || len(t.at(1).text) != 0 {
		return false
	}
	last := int(t.l.Count) - 1
	i := 1
	for t.at(i).after == '.' {
		i++
		if !t.at(i).name() {
			return false
		}
	}
	if t.at(i).after != '[' {
		return false
	}
	i++
	if t.at(i).after == '?' && len(t.at(i).text) == 0 {
		i++
		v := t.at(i)
		if v.after != '(' || string(v.text) != "length" && string(v.text) != "count" {
			return false
		}
		i++
		if len(t.at(i).text) != 0 || t.at(i).after != '@' {
			return false
		}
		i++
		if len(t.at(i).text) != 0 {
			return false
		}
		for t.at(i).after == '.' {
			i++
			if !t.at(i).name() {
				return false
			}
		}
		if t.at(i).after != ')' || len(t.at(i+1).text) != 0 {
			return false
		}
		i = t.comparatorEnd(i + 1)
		return i == last && t.at(i).number()
	}
	// A slice needs one or two colons and at least one integral bound.
	bounds := 0
	for j := 0; j < 3; j++ {
		a := t.at(i)
		negative := a.after == '-' && len(a.text) == 0
		if negative {
			i++
			a = t.at(i)
		}
		if negative || len(a.text) > 0 {
			if !a.number() || a.digits > 1 && a.text[0] == '0' || a.text[0] == '0' && (negative || j == 2) {
				return false
			}
			bounds++
		}
		if i == last {
			return j != 0 && bounds > 0
		}
		if a.after != ':' {
			return false
		}
		i++
	}
	return false
}

// typedCall recognizes an isolated projection of explicitly converted
// numbers. There is no free string, statement, member dispatch, argument
// expression or comment. This is evidence against a classifier-only shell
// interpretation. It never clears a SQL decision or an independent cue.
func (t literalLayout) typedCall() bool {
	i := t.identifierEnd(0)
	if i < 0 || t.at(i).after != '(' {
		return false
	}
	last := int(t.l.Count)
	for {
		i++
		x := t.at(i)
		if !httpEqualFold(x.text, "cast") || x.after != '(' {
			return false
		}
		end, _ := t.numericEnd(i + 1)
		if end < 0 || !t.at(end).number() || t.at(end).after != ' ' {
			return false
		}
		as := t.at(end + 1)
		typ := t.at(end + 2)
		if !httpEqualFold(as.text, "as") || as.after != ' ' || typ.after != ')' || !projectionNumberType(typ.text) {
			return false
		}
		i = end + 3
		sep := t.at(i)
		if len(sep.text) != 0 {
			return false
		}
		if sep.after == ')' {
			i++
			if a := t.at(i); len(a.text) == 0 && a.after == ';' {
				i++
			}
			return i == last && len(t.at(i).text) == 0
		}
		if sep.after != ',' {
			return false
		}
		if a := t.at(i + 1); a.after == ' ' && len(a.text) == 0 {
			i++
		}
	}
}

func projectionNumberType(v []byte) bool {
	for _, word := range [...]string{
		"int", "integer", "tinyint", "smallint", "bigint", "utinyint", "usmallint", "ubigint",
		"float", "double", "real", "decimal", "numeric", "decfloat", "bignumeric",
		"int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64", "float32", "float64",
	} {
		if httpEqualFold(v, word) {
			return true
		}
	}
	return false
}

// A qualified column and a numeric argument, with an optional explicit
// cast on the column. Require a complete, terminated call. No dispatch,
// free string, embedded calculation or second statement is permitted.
func (t literalLayout) columnCall() bool {
	i := t.identifierEnd(0)
	if i < 0 || t.at(i).after != '(' {
		return false
	}
	i++
	cast := t.at(i).after == '(' && httpEqualFold(t.at(i).text, "cast")
	if cast {
		i++
	}
	i = t.identifierEnd(i)
	if i < 0 || t.at(i).after != '.' {
		return false
	}
	i = t.identifierEnd(i + 1)
	if i < 0 {
		return false
	}
	if cast {
		as, typ := t.at(i+1), t.at(i+2)
		if t.at(i).after != ' ' || as.after != ' ' || !httpEqualFold(as.text, "as") || typ.after != ')' || !projectionNumberType(typ.text) || len(t.at(i+3).text) != 0 {
			return false
		}
		i += 3
	}
	if t.at(i).after != ',' {
		return false
	}
	i++
	if len(t.at(i).text) == 0 && t.at(i).after == ' ' {
		i++
	}
	end, _ := t.numericEnd(i)
	return end >= 0 && t.at(end).number() && t.at(end).after == ')' && len(t.at(end+1).text) == 0 && t.at(end+1).after == ';' && end+2 == int(t.l.Count) && len(t.at(end+2).text) == 0
}
