package secvec

// Receiver identity and argument ownership matter for host APIs. A
// similarly named property on a user object is not the host method.
func (p *browserCode) hostMember(i int, object, member string) bool {
	return p.kind(i) == jsIdent && string(p.text(i)) == object && p.kind(i+1) == '.' &&
		p.kind(i+2) == jsIdent && string(p.text(i+2)) == member
}

func (p *browserCode) callEndsAt(open, end int) bool {
	return p.kind(open) == '(' && int(p.t[open].match) == end-1
}

// Return a single literal property of a bounded object. Reject duplicate
// matches, spread syntax and computed keys that could replace the value.
// An unnamed lookup is only defined for a one-property object.
func (p *browserCode) literalProperty(i, end int, name string) (int, int) {
	if p.kind(i) != '{' || int(p.t[i].match) != end-1 {
		return -1, 0
	}
	a, z := -1, 0
	for j := i + 1; j < end-1; {
		if p.kind(j) != jsIdent && p.kind(j) != jsString || p.kind(j+1) != ':' ||
			p.kind(j) == jsString && (findByte(p.text(j), '\\') >= 0 || p.b[p.t[j].from] == 0x60) {
			return -1, 0
		}
		k := p.end(j + 2)
		if k <= j+2 || k >= end || k != end-1 && p.kind(k) != ',' {
			return -1, 0
		}
		if name == "" || string(p.text(j)) == name {
			if a != -1 {
				return -1, 0
			}
			a, z = j+2, k
		}
		j = k + 1
	}
	return a, z
}

// Distinguish an entire privileged module or an unfiltered evaluator
// from an ordinary wrapper that invokes one fixed application action.
func (p *browserCode) exposesCapability(a, z int) bool {
	if p.kind(a) == '{' {
		a, z = p.literalProperty(a, z, "")
		if a < 0 {
			return false
		}
	}
	if p.kind(a) == jsIdent && string(p.text(a)) == "require" && p.callEndsAt(a+1, z) && z == a+4 && p.kind(a+2) == jsString {
		switch string(p.text(a + 2)) {
		case "fs", "node:fs", "child_process", "node:child_process", "node:fs/promises", "fs/promises":
			return true
		}
	}
	if p.kind(a) == jsIdent && z == a+1 {
		switch string(p.text(a)) {
		case "eval", "require", "ipcRenderer":
			return true
		}
	}
	param, f, stop := p.arrowBody(a, z)
	return param >= 0 && p.kind(f) == jsIdent && (string(p.text(f)) == "eval" || string(p.text(f)) == "require") &&
		p.callEndsAt(f+1, stop) && stop == f+4 && p.sameName(param, f+2)
}

// Verify a local listener parameter flows directly to a shell method.
// A JavaScript function title or a string naming an IPC channel does
// not establish execution.
func (p *browserCode) listenerLaunch(i, end int) bool {
	if p.kind(i) != '(' || p.kind(i+1) != jsIdent || p.kind(i+2) != ',' || p.kind(i+3) != jsIdent ||
		p.sameName(i+1, i+3) || p.kind(i+4) != ')' || p.kind(i+5) != jsArrow {
		return false
	}
	f := i + 6
	if !(p.hostMember(f, "child_process", "exec") || p.hostMember(f, "child_process", "execSync")) ||
		!p.callEndsAt(f+3, end) || !p.sameName(i+3, f+4) {
		return false
	}
	return end == f+6 || end == f+8 && p.kind(f+5) == '.' && p.kind(f+6) == jsIdent
}

func (p *browserCode) runtimeEffect() string {
	n := p.n
	if p.kind(n-1) == ';' {
		n--
	}
	switch {
	case p.hostMember(0, "contextBridge", "exposeInMainWorld"):
		if p.callEndsAt(3, n) && p.kind(4) == jsString && len(p.text(4)) > 0 && p.kind(5) == ',' && p.exposesCapability(6, n-1) {
			return "runtime_capability_export"
		}
	case p.hostMember(0, "window", "require") || p.hostMember(0, "window", "process"):
		// A module loader alone is also normal browser code.
		if n == 11 && p.kind(3) == '=' && p.sameName(2, 4) && p.kind(5) == ';' &&
			(p.hostMember(6, "window", "process") || p.hostMember(6, "window", "require")) &&
			!p.sameName(2, 8) && p.kind(9) == '=' && p.sameName(8, 10) {
			return "runtime_capability_export"
		}
	case p.hostMember(0, "ipcMain", "on") || p.hostMember(0, "ipcMain", "handle"):
		if p.callEndsAt(3, n) && p.kind(4) == jsString && p.kind(5) == ',' && p.listenerLaunch(6, n-1) {
			return "process_invocation"
		}
	case (p.hostMember(0, "chrome", "tabs") || p.hostMember(0, "browser", "tabs")) && p.kind(3) == '.' && p.callEndsAt(5, n):
		if p.word(4, "query") {
			if p.tabsQueryUpdate(6, n-1) {
				return "browser_state_navigation"
			}
			return ""
		}
		first := 6
		if p.word(4, "update") {
			if j := p.end(first); p.kind(j) == ',' {
				first = j + 1
			}
		} else if !p.word(4, "create") {
			return ""
		}
		a, z := p.literalProperty(first, n-1, "url")
		if a >= 0 && ((p.kind(a) == jsString && browserAuthority(p.text(a)) && p.kind(a+1) == '+' &&
			z == a+5 && p.hostMember(a+2, "document", "cookie")) || p.untrustedTabURL(a, z, -1, -1)) {
			return "browser_state_navigation"
		}
	case (p.hostMember(0, "chrome", "runtime") || p.hostMember(0, "browser", "runtime")) && p.kind(3) == '.' &&
		(p.hostMember(4, "onMessageExternal", "addListener") || p.hostMember(4, "onMessage", "addListener")) && p.callEndsAt(7, n):
		if eff := p.unverifiedRuntimeListener(p.word(4, "onMessageExternal"), 8, n-1); eff != "" {
			return eff
		}
	}
	return ""
}

func (p *browserCode) untrustedTabURL(a, z, bound1, bound2 int) bool {
	if a < 0 || a >= z {
		return false
	}
	if z == a+1 && p.kind(a) == jsString {
		s := trimScalar(p.text(a))
		return len(s) > 11 && eqFoldASCII(s[:11], "javascript:")
	}
	for k := a; k < z; k++ {
		if p.kind(k) == jsString {
			return false
		}
	}
	if p.input(a, z, -1) || p.locationParameter(a, z) {
		return true
	}
	if z == a+1 && p.kind(a) == jsIdent &&
		!p.word(a, "undefined") && !p.word(a, "null") && !p.word(a, "true") && !p.word(a, "false") {
		if (bound1 >= 0 && p.sameName(a, bound1)) || (bound2 >= 0 && p.sameName(a, bound2)) {
			return false
		}
		return true
	}
	return false
}

func (p *browserCode) tabsQueryUpdate(argStart, callClose int) bool {
	j := p.end(argStart)
	if p.kind(argStart) != '{' || p.kind(j) != ',' || j+1 >= callClose {
		return false
	}
	tabsParam, body1, stop1 := p.arrowBody(j+1, callClose)
	if tabsParam < 0 || !p.sameName(body1, tabsParam) || p.kind(body1+1) != '.' ||
		!p.word(body1+2, "forEach") || !p.callEndsAt(body1+3, stop1) {
		return false
	}
	tabParam, body2, stop2 := p.arrowBody(body1+4, stop1-1)
	if tabParam < 0 || !(p.hostMember(body2, "chrome", "tabs") || p.hostMember(body2, "browser", "tabs")) ||
		p.kind(body2+3) != '.' || !p.callEndsAt(body2+5, stop2) {
		return false
	}
	first := body2 + 6
	if p.word(body2+4, "update") {
		if k := p.end(first); p.kind(k) == ',' {
			first = k + 1
		}
	} else if !p.word(body2+4, "create") {
		return false
	}
	a, z := p.literalProperty(first, stop2-1, "url")
	return p.untrustedTabURL(a, z, tabsParam, tabParam)
}

func (p *browserCode) unverifiedRuntimeListener(external bool, i, end int) string {
	fn := p.word(i, "function")
	if fn {
		i++
	}
	if p.kind(i) != '(' || p.kind(i+1) != jsIdent || p.kind(i+2) != ',' || p.kind(i+3) != jsIdent ||
		p.sameName(i+1, i+3) {
		return ""
	}
	msgParam, senderParam, respParam := i+1, i+3, -1
	closeParen := i + 4
	if p.kind(closeParen) == ',' && p.kind(closeParen+1) == jsIdent {
		respParam = closeParen + 1
		if p.sameName(respParam, msgParam) || p.sameName(respParam, senderParam) {
			return ""
		}
		closeParen += 2
	}
	if p.kind(closeParen) != ')' {
		return ""
	}
	bodyPos := closeParen + 1
	if !fn {
		if p.kind(bodyPos) != jsArrow {
			return ""
		}
		bodyPos++
	}
	var bStart, bEnd int
	if p.kind(bodyPos) == '{' {
		if int(p.t[bodyPos].match) != end-1 {
			return ""
		}
		bStart, bEnd = bodyPos+1, end-1
	} else if !fn {
		bStart, bEnd = bodyPos, end
	} else {
		return ""
	}
	for k := bStart; k+2 < bEnd; k++ {
		if p.sameName(k, senderParam) && p.kind(k+1) == '.' && (p.word(k+2, "id") || p.word(k+2, "origin")) {
			return ""
		}
	}
	if external {
		for k := bStart; k+3 < bEnd; k++ {
			if p.kind(k) == jsIdent && !p.sameName(k, senderParam) && !p.sameName(k, msgParam) &&
				p.kind(k+1) == '(' && p.sameName(k+2, msgParam) &&
				(p.kind(k+3) == ')' || p.kind(k+3) == ',' || p.kind(k+3) == '.') {
				return "unverified_external_message"
			}
		}
	}
	if respParam >= 0 {
		for k := bStart; k+3 < bEnd; k++ {
			if p.sameName(k, respParam) && p.kind(k+1) == '(' && p.kind(k+2) == '{' {
				objEnd := int(p.t[k+2].match)
				if objEnd > k+3 && objEnd < bEnd && p.kind(objEnd+1) == ')' {
					for m := k + 3; m+2 < objEnd; m++ {
						if p.kind(m+1) == ':' && p.kind(m+2) == jsIdent &&
							!p.word(m+2, "true") && !p.word(m+2, "false") && !p.word(m+2, "null") && !p.word(m+2, "undefined") &&
							!p.sameName(m+2, msgParam) && !p.sameName(m+2, senderParam) && !p.sameName(m+2, respParam) {
							return "unverified_message_response"
						}
					}
				}
			}
		}
	}
	return ""
}
