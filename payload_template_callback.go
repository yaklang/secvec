package secvec

// A method name or a command name in a string is insufficient. Resolve
// the callback only in the option map of a complete request filter call.
// Consume the whole scalar, including both closing template delimiters.
func (t argumentLayout) requestFilter() []byte {
	p := valueCursor{argumentLayout: t}
	if !p.take('{') || !p.take('{') {
		return nil
	}
	p.take(' ')
	if string(p.ident()) != "app" || !p.take('.') || string(p.ident()) != "request" || !p.take('.') {
		return nil
	}
	switch string(p.ident()) {
	case "query", "request", "cookies":
	default:
		return nil
	}
	if !p.take('.') || string(p.ident()) != "filter" || !p.take('(') {
		return nil
	}
	if p.at(p.i).number() {
		p.word = true
	} else if len(p.quotedName()) == 0 {
		return nil
	}
	if !p.comma() {
		return nil
	}
	if p.at(p.i).number() {
		p.word = true
	} else if string(p.ident()) != "null" {
		return nil
	}
	// PHP's FILTER_CALLBACK (0x0400) selects a callable. The same
	// options member on a different filter can be ordinary data.
	if !p.comma() || string(p.at(p.i).text) != "1024" {
		return nil
	}
	p.word = true
	if !p.comma() || !p.take('{') || string(p.quotedName()) != "options" || !p.take(':') {
		return nil
	}
	p.take(' ')
	name := p.quotedName()
	if len(name) == 0 || !p.take('}') || !p.take(')') {
		return nil
	}
	p.take(' ')
	if !p.take('}') || !p.take('}') || p.i+1 != t.runs.Len() || len(p.at(p.i).text) != 0 {
		return nil
	}
	return name
}

func (p *valueCursor) quotedName() []byte {
	q := p.at(p.i).after
	if q != '"' && q != '\'' || !p.take(q) {
		return nil
	}
	name := p.ident()
	if !p.take(q) {
		return nil
	}
	return name
}

func executionCallback(name []byte) bool {
	return httpEqualFold(name, "system") || httpEqualFold(name, "exec") ||
		httpEqualFold(name, "shell_exec") || httpEqualFold(name, "passthru")
}
