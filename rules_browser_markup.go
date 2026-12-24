package secvec

// A candidate is one scalar fragment. Attribute values are always owned
// by the tag being read, and quoted delimiters never close the tag. Keep
// only spans needed by a production, not a map or a copy of the document.
type browserTag struct {
	name, id, alias, dest, rel, kind, policy, style []byte
	event                                           []byte
	openValue, selfClosing, pendingTag              bool
	disabled, autofocus, ambiguousEvent             bool
	frameIneligible                                 bool
	templateRoot, noBinding                         bool
}

func takeBrowserName(b []byte) ([]byte, []byte) {
	i := 0
	for i < len(b) && (sqlNameByte(b[i]) || b[i] == '-' || b[i] == ':') {
		i++
	}
	return b[:i], b[i:]
}

func browserSpace(b []byte) []byte {
	for len(b) > 0 && trimWSLUT[b[0]] {
		b = b[1:]
	}
	return b
}

func readBrowserTag(b []byte) (t browserTag, rest []byte, ok bool) {
	if len(b) < 3 || b[0] != '<' || !isASCIIAlphaByte(b[1]) {
		return
	}
	t.name, b = takeBrowserName(b[1:])
	for n := 0; n < 24; n++ {
		left := browserSpace(b)
		if len(left) == 0 {
			// An interrupted media tag can end after a closed
			// attribute. Do not apply any whole-tag rule to it.
			t.pendingTag = true
			return t, nil, eqFoldASCII(t.name, "video") && len(t.policy) > 0 && len(t.dest) > 0
		}
		if left[0] == '>' {
			return t, left[1:], true
		}
		if left[0] == '/' && len(left) > 1 && left[1] == '>' {
			t.selfClosing = true
			return t, left[2:], true
		}
		// HTML resumes reading attributes after an unexpected solidus.
		// Restrict this recovery to a known first event on its own tag.
		solidus := n == 0 && left[0] == '/'
		if solidus {
			left = browserSpace(left[1:])
		} else if len(left) == len(b) {
			return
		}
		k, next := takeBrowserName(left)
		event := tagEvent(t.name, k)
		if len(k) == 0 || solidus && !event {
			return
		}
		if eqFoldASCII(k, "disabled") {
			t.disabled = true
		} else if eqFoldASCII(k, "autofocus") {
			t.autofocus = true
		} else if eqFoldASCII(k, "ng-app") || eqFoldASCII(k, "data-ng-app") {
			t.noBinding = t.noBinding || t.templateRoot
			t.templateRoot = true
		} else if eqFoldASCII(k, "ng-non-bindable") || eqFoldASCII(k, "data-ng-non-bindable") {
			t.noBinding = true
		}
		b = next
		next = browserSpace(next)
		if eqFoldASCII(t.name, "iframe") && (eqFoldASCII(k, "srcdoc") || eqFoldASCII(k, "hidden") || eqFoldASCII(k, "inert")) {
			t.frameIneligible = true
		}
		if len(next) == 0 || next[0] != '=' {
			// A bare sandbox is an explicit empty permission set.
			// Keep it distinct from an absent policy.
			if eqFoldASCII(k, "sandbox") && eqFoldASCII(t.name, "iframe") {
				if t.policy != nil {
					return
				}
				t.policy = k[:0]
			}
			t.ambiguousEvent = t.ambiguousEvent || event
			continue
		}
		b = browserSpace(next[1:])
		if len(b) == 0 {
			return
		}
		var val []byte
		if b[0] == '"' || b[0] == '\'' {
			j := findByte(b[1:], b[0])
			if j < 0 {
				// Only a dangling external resource may use this fact.
				// Never treat an unterminated quote as a second tag.
				t.openValue = true
				val, b = b[1:], nil
			} else {
				val, b = b[1:j+1], b[j+2:]
			}
		} else {
			j := 0
			for j < len(b) && !trimWSLUT[b[j]] && b[j] != '>' {
				// Quotes inside an unquoted handler are data for its own
				// script lexer. They cannot start a second HTML attribute.
				if b[j] == '<' || !event && (b[j] == '"' || b[j] == '\'') {
					return
				}
				j++
			}
			if j == 0 {
				return
			}
			val, b = b[:j], b[j:]
			if event && j > 1 && val[j-1] == '/' && len(b) > 0 && b[0] == '>' {
				// Allow a trailing self-close marker on an unquoted
				// handler, but not on arbitrary resource operands.
				val = val[:j-1]
				t.selfClosing = true
			}
		}
		var prior []byte
		var destination bool
		switch {
		case event:
			t.ambiguousEvent = t.ambiguousEvent || t.event != nil
			t.event = val
		case eqFoldASCII(k, "id"):
			prior, t.id = t.id, val
		case eqFoldASCII(k, "name"):
			prior, t.alias = t.alias, val
		case eqFoldASCII(k, "rel"):
			prior, t.rel = t.rel, val
		case eqFoldASCII(k, "as") && eqFoldASCII(t.name, "link"), eqFoldASCII(k, "type") && !eqFoldASCII(t.name, "link"):
			prior, t.kind = t.kind, val
		case eqFoldASCII(k, "sandbox") && eqFoldASCII(t.name, "iframe"), eqFoldASCII(k, "allowscriptaccess"):
			prior, t.policy = t.policy, val
		case eqFoldASCII(k, "poster") && eqFoldASCII(t.name, "video"), eqFoldASCII(k, "classid") && eqFoldASCII(t.name, "object"), eqFoldASCII(k, "http-equiv") && eqFoldASCII(t.name, "meta"):
			prior, t.policy = t.policy, val
		case eqFoldASCII(k, "style"):
			prior, t.style = t.style, val
		case eqFoldASCII(t.name, "iframe") && (eqFoldASCII(k, "width") || eqFoldASCII(k, "height")):
			t.frameIneligible = t.frameIneligible || !frameExtent(val)
		case eqFoldASCII(k, "codebase") && eqFoldASCII(t.name, "object"), eqFoldASCII(k, "content") && eqFoldASCII(t.name, "meta"),
			eqFoldASCII(k, "href") && (eqFoldASCII(t.name, "base") || eqFoldASCII(t.name, "a") || eqFoldASCII(t.name, "link")),
			eqFoldASCII(k, "action") && eqFoldASCII(t.name, "form"), eqFoldASCII(k, "formaction") && eqFoldASCII(t.name, "button"),
			eqFoldASCII(k, "data") && eqFoldASCII(t.name, "object"), eqFoldASCII(k, "value") && eqFoldASCII(t.name, "input"),
			eqFoldASCII(k, "src") && (eqFoldASCII(t.name, "img") || eqFoldASCII(t.name, "iframe") || eqFoldASCII(t.name, "embed") || eqFoldASCII(t.name, "video") || eqFoldASCII(t.name, "script")):
			destination = true
			prior, t.dest = t.dest, val
		}
		if prior != nil {
			return
		}
		if t.openValue {
			return t, nil, destination
		}
	}
	return
}

// Require an authority on a browser-recognized network reference. Do
// not interpret a path or an incomplete scheme as an external resource.
func browserAuthority(b []byte) bool {
	_, ok := networkReference(b)
	return ok
}

func browserAuthoritySlashNormalized(b []byte) bool {
	if len(b) <= 3 || !operandStarts(b, "/\\") {
		return false
	}
	var norm [256]byte
	if len(b) > len(norm) {
		return false
	}
	copy(norm[:], b)
	norm[1] = '/'
	return browserAuthority(norm[:len(b)])
}

// Stop at the end of the authority. Return the remaining suffix so a
// consumer can distinguish a path operand from a query or fragment.
func networkReference(b []byte) ([]byte, bool) {
	switch {
	case sliceHasPrefixASCII(b, "https://"):
		b = b[8:]
	case sliceHasPrefixASCII(b, "http://"):
		b = b[7:]
	case operandStarts(b, "//"):
		b = b[2:]
	default:
		return nil, false
	}
	i := 0
	for i < len(b) && b[i] != ':' && b[i] != '/' && b[i] != '?' && b[i] != '#' {
		i++
	}
	if !qualifiedName(b[:i]) {
		return nil, false
	}
	if i < len(b) && b[i] == ':' {
		i++
		start := i
		for i < len(b) && jsonDigit(b[i]) {
			i++
		}
		if i == start || i-start > 5 || i < len(b) && b[i] != '/' && b[i] != '?' && b[i] != '#' {
			return nil, false
		}
	}
	return b[i:], true
}

func danglingReference(b []byte) bool {
	tail, ok := networkReference(b)
	if !ok {
		return false
	}
	query := false
	for _, c := range tail {
		switch c {
		case '<', '>':
			return false
		case '#':
			return query
		case '?':
			query = true
		}
	}
	return query
}

func localStyleReference(b []byte) bool {
	if !hasSuffixFoldASCII(b, ".htc") || len(b) <= 4 {
		return false
	}
	for _, c := range b {
		if !sqlNameByte(c) && c != '-' && c != '.' && c != '/' {
			return false
		}
	}
	return true
}

func cssLayer(b []byte) bool {
	if !sliceHasPrefixASCII(b, "layer(") || b[len(b)-1] != ')' {
		return false
	}
	for _, c := range b[6 : len(b)-1] {
		if !sqlNameByte(c) && c != '-' && c != '.' && !trimWSLUT[c] {
			return false
		}
	}
	return true
}

func browserGlobal(b []byte) bool {
	switch string(b) {
	case "document", "window", "self", "location", "defaultView", "defaultview", "body", "cookie",
		"createElement", "createelement", "attributes", "outerHTML", "outerhtml", "innerHTML", "innerhtml",
		"alert", "onload", "fetch", "eval", "prototype", "constructor", "__proto__":
		return true
	}
	return false
}

func browserRelation(b []byte, word string) bool {
	for len(b) > 0 {
		b = browserSpace(b)
		i := 0
		for i < len(b) && !trimWSLUT[b[i]] {
			i++
		}
		if eqFoldASCII(b[:i], word) {
			return true
		}
		b = b[i:]
	}
	return false
}

// Recognize a single resource directive, not a URL inside a CSS string,
// another property or a longer sheet. The resource and its delimiters
// must be complete before the optional media clause.
func browserCSS(b []byte, inline bool) bool {
	b = trimScalar(b)
	if inline {
		prop, tail := takeBrowserNameBeforeColon(b)
		if !eqFoldASCII(prop, "behavior") && !eqFoldASCII(prop, "-ms-behavior") && !eqFoldASCII(prop, "-moz-binding") {
			return false
		}
		b = tail
	} else {
		const at = "@import"
		if !sliceHasPrefixASCII(b, at) {
			return false
		}
		b = browserSpace(b[len(at):])
	}
	url := sliceHasPrefixASCII(b, "url(")
	if url {
		b = browserSpace(b[4:])
	}
	if len(b) == 0 {
		return false
	}
	var dest []byte
	if b[0] == '"' || b[0] == '\'' {
		n := findByte(b[1:], b[0])
		if n < 0 {
			return false
		}
		dest, b = b[1:1+n], browserSpace(b[2+n:])
	} else if url {
		n := findByte(b, ')')
		if n < 0 {
			return false
		}
		dest, b = trimScalar(b[:n]), b[n:]
	} else {
		return false
	}
	if !browserAuthority(dest) && !(inline && url && localStyleReference(dest)) {
		return false
	}
	if url {
		if len(b) == 0 || b[0] != ')' {
			return false
		}
		b = browserSpace(b[1:])
	}
	b = trimScalar(withoutTerminator(b))
	return len(b) == 0 || !inline && (eqFoldASCII(b, "screen") || eqFoldASCII(b, "all") ||
		cssLayer(b))
}

func takeBrowserNameBeforeColon(b []byte) ([]byte, []byte) {
	i := findByte(b, ':')
	if i < 1 {
		return nil, nil
	}
	return trimScalar(b[:i]), browserSpace(b[i+1:])
}

func browserFragment(b []byte) string {
	t, tail, ok := readBrowserTag(b)
	if !ok {
		return ""
	}
	tail = trimScalar(tail)
	if t.pendingTag {
		if danglingReference(t.policy) && browserAuthority(t.dest) {
			return "dangling_resource"
		}
		return ""
	}
	if t.openValue {
		if danglingReference(t.dest) && (eqFoldASCII(t.name, "img") || eqFoldASCII(t.name, "form") || eqFoldASCII(t.name, "video")) {
			return "dangling_resource"
		}
		return ""
	}
	if eqFoldASCII(t.name, "style") && hasSuffixFoldASCII(tail, "</style>") && browserSheet(tail[:len(tail)-8]) ||
		len(t.style) != 0 && browserCSS(t.style, true) {
		return "external_style_directive"
	}
	if eqFoldASCII(t.name, "base") && (len(tail) == 0 || hasSuffixFoldASCII(tail, "</base>") && findByte(tail[:len(tail)-7], '<') < 0 || sliceHasPrefixASCII(tail, "<a ") || sliceHasPrefixASCII(tail, "<form ") || sliceHasPrefixASCII(tail, "<script ")) && browserAuthority(t.dest) {
		return "external_base"
	}
	if eqFoldASCII(t.name, "link") && len(tail) == 0 && browserAuthority(t.dest) &&
		(browserRelation(t.rel, "modulepreload") ||
			(eqFoldASCII(t.kind, "script") || t.kind == nil && hasSuffixFoldASCII(t.dest, ".js")) && (browserRelation(t.rel, "preload") || browserRelation(t.rel, "prefetch"))) {
		return "external_active_resource"
	}
	if chain := nestedBrowserTag(t, tail); chain != "" {
		return chain
	}
	if len(t.style) != 0 && transparentFrame(t, tail) {
		return "transparent_frame_overlay"
	}
	if len(t.dest) > 0 {
		if sliceHasPrefixASCII(t.dest, "intent://") && hasSuffixFoldASCII(t.dest, ";end") {
			if _, fragment, ok := takeOperand(t.dest[9:], '#'); ok && sliceHasPrefixASCII(fragment, "intent;") {
				return "external_app_intent"
			}
		}
		if sliceHasPrefixASCII(t.dest, "vbscript:") {
			op := browserSpace(t.dest[9:])
			if sliceHasPrefixASCII(op, "msgbox(") || sliceHasPrefixASCII(op, "execute(") {
				return "script_destination"
			}
		}
		if eqFoldASCII(t.name, "iframe") {
			if scheme, rest, ok := takeOperand(t.dest, ':'); ok && len(scheme) > 0 && len(scheme) <= 24 &&
				operandStarts(rest, "//") && !eqFoldASCII(scheme, "http") && !eqFoldASCII(scheme, "https") {
				_, q, _ := takeOperand(rest[2:], '?')
				if _, v, ok := takeOperand(q, '='); ok && browserAuthority(v) {
					return "external_app_intent"
				}
			}
		}
		// A remote embed can run scripts within its own origin. Do not
		// infer control of the parent from those two permissions alone.
		// Require an explicit permission to leave the sandbox.
		if eqFoldASCII(t.name, "iframe") && browserAuthority(t.dest) && browserRelation(t.policy, "allow-scripts") &&
			browserRelation(t.policy, "allow-same-origin") && (browserRelation(t.policy, "allow-top-navigation") ||
			browserRelation(t.policy, "allow-popups-to-escape-sandbox")) {
			return "scripted_frame"
		}
		if (eqFoldASCII(t.name, "embed") || eqFoldASCII(t.name, "object")) &&
			((browserAuthority(t.dest) && eqFoldASCII(t.policy, "always")) ||
				(operandStarts(t.dest, "/\\") && len(t.dest) > 3 && browserAuthoritySlashNormalized(t.dest))) {
			return "plugin_script_permission"
		}
	}
	// Named elements can replace browser properties. Do not trigger on
	// the spelling of an id inside prose, inert data or an unrelated tag.
	if eqFoldASCII(t.name, "img") || eqFoldASCII(t.name, "form") || eqFoldASCII(t.name, "object") || eqFoldASCII(t.name, "embed") || eqFoldASCII(t.name, "a") || eqFoldASCII(t.name, "iframe") {
		if browserGlobal(t.alias) || browserGlobal(t.id) {
			return "named_dom_property"
		}
	}
	if eqFoldASCII(t.name, "form") && !t.selfClosing {
		for n := 0; n < 6; n++ {
			c, rest, ok := readBrowserTag(tail)
			if !ok || c.openValue || (!eqFoldASCII(c.name, "input") && !eqFoldASCII(c.name, "button")) {
				break
			}
			if len(c.dest) > 0 && eqFoldASCII(c.name, "button") && sliceHasPrefixASCII(c.dest, "vbscript:") {
				return "script_destination"
			}
			if len(t.id) != 0 && eqFoldASCII(c.name, "input") && destinationName(c.alias) && browserAuthority(c.dest) {
				return "named_form_property"
			}
			if browserAuthority(t.dest) && eqFoldASCII(c.kind, "password") {
				return "external_credential_form"
			}
			if (len(t.id) > 0 || len(t.alias) > 0) && (browserGlobal(c.alias) || eqFoldASCII(c.alias, "action") || eqFoldASCII(c.alias, "method") || eqFoldASCII(c.alias, "attributes")) {
				return "named_form_property"
			}
			tail = browserSpace(rest)
		}
	}
	return ""
}

func browserScalar(b []byte) string {
	if len(b) < 3 {
		return ""
	}
	if b[0] == '<' {
		if chain := browserFragment(b); chain != "" {
			return chain
		}
		if rawHTMLTag(b) {
			return "framework_raw_html"
		}
		return ""
	}
	return browserExpression(b)
}
