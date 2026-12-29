package secvec

func immediateDelay(b []byte) bool {
	for _, c := range b {
		if c != '0' {
			return false
		}
	}
	return len(b) > 0
}

func browserSheet(b []byte) bool {
	if browserCSS(b, false) {
		return true
	}
	// One selector and one active binding. Ordinary remote
	// backgrounds, custom properties and free text have no such role.
	b = trimScalar(b)
	selector, b := takeBrowserName(b)
	b = browserSpace(b)
	return len(selector) != 0 && len(b) > 2 && b[0] == '{' && b[len(b)-1] == '}' && browserCSS(b[1:len(b)-1], true)
}

func destinationName(b []byte) bool {
	return eqFoldASCII(b, "href") || eqFoldASCII(b, "src") || hasSuffixFoldASCII(b, "url") || hasSuffixFoldASCII(b, "uri")
}

// Only descend through explicit parents. Keep attribute ownership
// local and never search past text, a closing tag or a sibling.
func browserChild(b []byte, tag string) (browserTag, []byte, bool) {
	t, tail, ok := readBrowserTag(browserSpace(b))
	return t, browserSpace(tail), ok && eqFoldASCII(t.name, tag) && !t.pendingTag
}

func nestedBrowserTag(t browserTag, tail []byte) string {
	switch {
	case eqFoldASCII(t.name, "svg") && !t.selfClosing:
		x, rest, ok := browserChild(tail, "foreignObject")
		if !ok || x.openValue || x.selfClosing {
			return ""
		}
		c, rest, ok := browserChild(rest, "iframe")
		if ok && !c.openValue && browserAuthority(c.dest) && eqFoldASCII(rest, "</iframe></foreignObject></svg>") {
			return "foreign_active_frame"
		}
	case eqFoldASCII(t.name, "table") && !t.selfClosing:
		c, rest, ok := browserChild(tail, "tr")
		if !ok || c.openValue || c.selfClosing {
			return ""
		}
		c, rest, ok = browserChild(rest, "td")
		if !ok || c.openValue || c.selfClosing {
			return ""
		}
		c, rest, ok = browserChild(rest, "form")
		if !ok || c.openValue || c.selfClosing {
			return ""
		}
		t, tail = c, rest
	case eqFoldASCII(t.name, "div") && len(t.id) > 0 && !t.selfClosing:
		c, rest, ok := browserChild(tail, "img")
		if ok && !c.openValue && destinationName(c.alias) && browserAuthority(c.dest) && eqFoldASCII(rest, "</div>") {
			return "named_dom_property"
		}
	case eqFoldASCII(t.name, "object") && browserAuthority(t.dest):
		if sliceHasPrefixASCII(t.policy, "clsid:") || eqFoldASCII(t.kind, "text/html") || eqFoldASCII(t.kind, "image/svg+xml") {
			return "active_embedded_document"
		}
	case eqFoldASCII(t.name, "meta") && eqFoldASCII(t.policy, "refresh"):
		delay, link, ok := takeOperand(t.dest, ';')
		link = browserSpace(link)
		delay = trimScalar(delay)
		if ok && immediateDelay(delay) && sliceHasPrefixASCII(link, "url=") && browserAuthority(link[4:]) {
			return "external_meta_refresh"
		}
	}
	if eqFoldASCII(t.name, "form") && !t.selfClosing && browserAuthority(t.dest) {
		if findByte(t.dest, '?') >= 0 {
			c, _, ok := browserChild(tail, "input")
			if ok && c.openValue && len(c.alias) > 0 {
				return "dangling_resource"
			}
		}
	}
	return ""
}
