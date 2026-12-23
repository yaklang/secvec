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
		first := 6
		if p.word(4, "update") {
			if j := p.end(first); p.kind(j) == ',' {
				first = j + 1
			}
		} else if !p.word(4, "create") {
			return ""
		}
		a, z := p.literalProperty(first, n-1, "url")
		if a >= 0 && p.kind(a) == jsString && browserAuthority(p.text(a)) && p.kind(a+1) == '+' &&
			z == a+5 && p.hostMember(a+2, "document", "cookie") {
			return "browser_state_navigation"
		}
	}
	return ""
}
