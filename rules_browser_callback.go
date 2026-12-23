package secvec

func (p *browserCode) sameName(i, j int) bool {
	return p.kind(i) == jsIdent && p.kind(j) == jsIdent && string(p.text(i)) == string(p.text(j))
}

// One arrow expression. Do not scan through another callback, a block
// or a comma expression to find a matching name in a different scope.
func (p *browserCode) then(i int) (arg, expr, end int) {
	if p.kind(i) != '.' || !p.word(i+1, "then") || p.kind(i+2) != '(' {
		return -1, 0, 0
	}
	return p.arrowBody(i+3, int(p.t[i+2].match))
}

func (p *browserCode) arrowBody(i, end int) (arg, expr, last int) {
	arg = i
	if p.kind(i) == '(' && p.kind(i+2) == ')' {
		arg = i + 1
		i += 3
	} else {
		i++
	}
	if p.kind(arg) != jsIdent || p.kind(i) != jsArrow || i+1 >= end || p.end(i+1) != end {
		return -1, 0, 0
	}
	return arg, i + 1, end
}

func (p *browserCode) callbackSink() string {
	switch {
	case p.word(0, "fetch") && p.kind(1) == '(':
		// fetch -> response.blob() -> navigation to that same blob.
		a, k, z := p.then(int(p.t[1].match) + 1)
		if a < 0 || z != k+5 || !p.sameName(a, k) || p.kind(k+1) != '.' || !p.word(k+2, "blob") || p.kind(k+3) != '(' || p.kind(k+4) != ')' {
			return ""
		}
		b, r, end := p.then(z + 1)
		if b >= 0 && end == r+8 && p.word(r, "location") && p.kind(r+1) == '=' && p.property(r+2, "URL", "createObjectURL") && p.kind(r+5) == '(' && p.sameName(b, r+6) && p.kind(r+7) == ')' {
			return "browser_blob_navigation"
		}
	case p.property(0, "caches", "match") && p.kind(3) == '(':
		// An external request must use the cache result as its body.
		a, k, z := p.then(int(p.t[3].match) + 1)
		if a < 0 || !p.word(k, "fetch") || p.kind(k+1) != '(' || int(p.t[k+1].match) != z-1 ||
			p.kind(k+2) != jsString || !browserAuthority(p.text(k+2)) || p.kind(k+3) != ',' || p.kind(k+4) != '{' ||
			int(p.t[k+4].match) != z-2 {
			return ""
		}
		for i := k + 5; i < z-2; {
			if p.kind(i+1) != ':' {
				return ""
			}
			last := p.end(i + 2)
			if last == i+3 && (p.word(i, "body") || p.kind(i) == jsString && eqFoldASCII(p.text(i), "body")) && p.sameName(i+2, a) {
				return "browser_cache_transfer"
			}
			i = last + 1
		}
	}
	return ""
}

// A sanitizer invocation whose result was discarded is not evidence
// that the next assignment uses a cleaned string. Require an explicit
// event attribute in the allow list and the very same unmodified input.
func (p *browserCode) ignoredSanitizer() bool {
	if !p.property(0, "DOMPurify", "sanitize") || p.kind(3) != '(' || p.kind(4) != jsIdent || p.kind(5) != ',' || p.kind(6) != '{' {
		return false
	}
	z := int(p.t[3].match)
	if int(p.t[6].match) != z-1 || p.kind(z+1) != ';' || p.kind(z+2) != jsIdent || p.kind(z+3) != '.' ||
		!(p.word(z+4, "innerHTML") || p.word(z+4, "outerHTML")) || p.kind(z+5) != '=' || !p.sameName(z+6, 4) || p.end(z+6) != z+7 {
		return false
	}
	active := false
	for i := 7; i < z-1; {
		if p.kind(i+1) != ':' || eqFoldASCII(p.text(i), "IN_PLACE") {
			return false
		}
		last := p.end(i + 2)
		if eqFoldASCII(p.text(i), "ALLOWED_ATTR") && p.kind(i+2) == '[' && int(p.t[i+2].match) == last-1 {
			for j := i + 3; j < last-1; j += 2 {
				if p.kind(j) != jsString {
					return false
				}
				w := p.text(j)
				active = active || eqFoldASCII(w, "onload") || eqFoldASCII(w, "onerror") || eqFoldASCII(w, "onclick")
			}
		}
		i = last + 1
	}
	return active
}

func (p *browserCode) framePolicy() bool {
	if !p.property(0, "document", "createElement") || p.kind(3) != '(' || p.kind(4) != jsString || !eqFoldASCII(p.text(4), "iframe") ||
		p.kind(5) != ')' || p.kind(6) != '.' || !p.word(7, "setAttribute") || p.kind(8) != '(' ||
		p.kind(9) != jsString || !eqFoldASCII(p.text(9), "sandbox") || p.kind(10) != ',' || p.kind(11) != jsString || p.kind(12) != ')' {
		return false
	}
	return browserRelation(p.text(11), "allow-same-origin") && browserRelation(p.text(11), "allow-scripts")
}
