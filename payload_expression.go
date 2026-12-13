package secvec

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
	for _, word := range [...]string{"int", "integer", "tinyint", "smallint", "bigint", "float", "double", "real", "decimal", "numeric", "int32", "int64", "float32", "float64"} {
		if httpEqualFold(v, word) {
			return true
		}
	}
	return false
}
