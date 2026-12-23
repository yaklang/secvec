package secvec

import "github.com/yaklang/minirehs/ragel"

const maxMarkupRegion = 8192

func browserRegionPrefix(b []byte) bool {
	return len(b) > 0 && (b[0] == '<' || operandStarts(b, "import") || operandStarts(b, "export") || operandStarts(b, "function") || operandStarts(b, "const"))
}

// Inspect a bounded HTML field in source order. A code example only
// accounts for its own region. In particular a decoded entity must not
// supply a tag delimiter in the enclosing document.
func activeMarkupRegion(raw []byte) (int, int) {
	if len(raw) < 16 || len(raw) > maxMarkupRegion {
		return 0, 0
	}
	b := browserSpace(raw)
	if !browserRegionPrefix(b) || findByte(b, 0) >= 0 {
		return 0, 0
	}
	if componentHTML(b) {
		return len(raw) - len(b), len(raw)
	}
	if b[0] != '<' {
		return 0, 0
	}
	if sliceHasPrefixASCII(b, "<!doctype html>") {
		b = b[15:]
	}
	var hidden [16][]byte
	depth := 0
	var unbound []byte
	unboundDepth := 0
	for n := 0; n < 192; n++ {
		i := 0
		for i < len(b) && b[i] != '<' {
			if (b[i] == 0x60 || b[i] == '~') && i+2 < len(b) && b[i+1] == b[i] && b[i+2] == b[i] {
				return 0, 0
			}
			i++
		}
		if i == len(b) {
			break
		}
		b = b[i:]
		from := len(raw) - len(b)
		if operandStarts(b, "<!--") {
			off := 4
			for ; off+2 < len(b) && !operandStarts(b[off:], "-->"); off++ {
			}
			if off+2 >= len(b) {
				break
			}
			b = b[off+3:]
			continue
		}
		if operandStarts(b, "</") {
			name, tail := takeBrowserName(b[2:])
			tail = browserSpace(tail)
			if len(name) == 0 || len(tail) == 0 || tail[0] != '>' {
				break
			}
			if depth > 0 && eqFoldASCII(name, string(hidden[depth-1])) {
				depth--
			} else if depth == 0 && unbound != nil && eqFoldASCII(name, string(unbound)) {
				unboundDepth--
				if unboundDepth == 0 {
					unbound = nil
				}
			}
			b = tail[1:]
			continue
		}
		tag, tail, ok := readBrowserTag(b)
		if !ok || tag.openValue || tag.pendingTag {
			break
		}
		b = tail
		if depth == 0 && tag.actionableEvent() {
			return from, len(raw) - len(b)
		}
		// A non-binding region concerns template expressions only. It
		// cannot hide a native event or a script in the same subtree.
		if depth == 0 && !tag.selfClosing && (tag.noBinding || tag.templateRoot || unbound != nil) && tag.templateContainer() {
			if unbound != nil {
				if eqFoldASCII(tag.name, string(unbound)) {
					unboundDepth++
				}
			} else if tag.noBinding {
				unbound, unboundDepth = tag.name, 1
			} else if tag.templateRoot {
				if end := tag.interpolationEnd(b); end > 0 {
					return from, len(raw) - len(b) + end
				}
			}
		}
		switch {
		case eqFoldASCII(tag.name, "pre"), eqFoldASCII(tag.name, "code"), eqFoldASCII(tag.name, "template"), eqFoldASCII(tag.name, "noscript"):
			if depth == len(hidden) {
				return 0, 0
			}
			hidden[depth] = tag.name
			depth++
		case eqFoldASCII(tag.name, "script"), eqFoldASCII(tag.name, "style"), eqFoldASCII(tag.name, "textarea"),
			eqFoldASCII(tag.name, "title"), eqFoldASCII(tag.name, "iframe"), eqFoldASCII(tag.name, "xmp"):
			// Consume the entire raw text node even for a data block.
			body, after, closed := rawBrowserBody(b, tag.name)
			if !closed {
				return 0, 0
			}
			if depth == 0 && tag.inlineScript() && scriptBodyAction(body) {
				return from, len(raw) - len(after)
			}
			b = after
		}
	}
	return 0, 0
}

// Do not push a void element or a separately consumed text block onto
// the binding stack. It could suppress an unrelated later sibling.
func (t *browserTag) templateContainer() bool {
	for _, name := range [...]string{"div", "span", "p", "section", "main", "article", "li", "body", "html", "form", "aside", "header", "footer"} {
		if eqFoldASCII(t.name, name) {
			return true
		}
	}
	return false
}

// Only a complete, locally paired interpolation can supply the call.
// A variable read, an include URL, and an evaluator in another element
// have no execution role here.
func (t *browserTag) interpolationEnd(b []byte) int {
	i := findByte(b, '<')
	if i < 8 || i > 768 || !operandStarts(b[i:], "</") {
		return 0
	}
	name, rest := takeBrowserName(b[i+2:])
	rest = browserSpace(rest)
	body := trimScalar(b[:i])
	if len(rest) == 0 || rest[0] != '>' || !eqFoldASCII(name, string(t.name)) ||
		len(body) < 8 || !operandStarts(body, "{{") || !sliceHasSuffixASCII(body, "}}") {
		return 0
	}
	p := browserCode{b: trimScalar(body[2 : len(body)-2])}
	if !p.lex() || !(p.dynamicConstructor() || p.word(0, "$eval") && p.n == 4 &&
		p.callEndsAt(1, 4) && p.kind(2) == jsString && browserActionCall(p.text(2))) {
		return 0
	}
	return len(b) - len(rest) + 1
}

func rawBrowserBody(b, name []byte) ([]byte, []byte, bool) {
	for i := 0; i < len(b); i++ {
		if b[i] != '<' || i+2+len(name) >= len(b) || b[i+1] != '/' || !eqFoldASCII(b[i+2:i+2+len(name)], string(name)) {
			continue
		}
		tail := browserSpace(b[i+2+len(name):])
		if len(tail) > 0 && tail[0] == '>' {
			return b[:i], tail[1:], true
		}
	}
	return nil, nil, false
}

func (t *browserTag) inlineScript() bool {
	return eqFoldASCII(t.name, "script") && !t.selfClosing && t.dest == nil &&
		(t.kind == nil || eqFoldASCII(t.kind, "module") || eqFoldASCII(t.kind, "text/javascript") || eqFoldASCII(t.kind, "application/javascript"))
}

func (t *browserTag) actionableEvent() bool {
	return t.event != nil && !t.ambiguousEvent && !t.disabled && (!focusControl(t.name) || t.autofocus) &&
		(browserActionCall(t.event) || scriptBodyAction(t.event))
}

// Require an actual browser input and a sink in the same script. A
// static include, inert template or fetch of a local asset is insufficient.
func scriptBodyAction(b []byte) bool {
	if len(b) < 10 || len(b) > maxProofBytes {
		return false
	}
	p := browserCode{b: b, requireSource: true}
	if !p.lex() {
		return false
	}
	if p.flow() != "" {
		return true
	}
	for i := 0; i < p.n; i++ {
		if !p.word(i, "fetch") || p.kind(i+1) != '(' || p.kind(i+2) != jsString || !browserAuthority(p.text(i+2)) || p.kind(i+3) != '+' {
			continue
		}
		if i > 0 && p.kind(i-1) == '.' && !p.word(i-2, "window") {
			continue
		}
		end := p.end(i + 2)
		if end <= int(p.t[i+1].match) && p.input(i+4, end, -1) {
			return true
		}
	}
	return false
}

func (d *docContextTrackState) markupRegion(c *ragel.ActionCtx) {
	if c.Track() != ragel.TrackRaw {
		return
	}
	b := c.TrackBytes()
	if len(b) < 16 || len(b) > maxMarkupRegion || !browserRegionPrefix(b) || c.Stats().Freq['('] == 0 && c.Stats().Freq['='] == 0 {
		return
	}
	if a, z := activeMarkupRegion(b); z > 0 {
		c.SetReg(d.spec.regs.activeMarkup, int32(a<<16|z))
	}
}

func (s *payloadStream) locateMarkupRegion(r *PayloadDetection) {
	if r.Alert || r.Prediction.AllowlistVetoed || s.ws.mathFoldCount != 0 || s.sum.benignSerialized || len(s.raw) != len(s.bytes) {
		return
	}
	v := int(s.ws.sc.TrackReg(ragel.TrackRaw, s.engine.regs.activeMarkup))
	a, z := v>>16, v&0xffff
	if a >= 0 && a < z && z <= len(s.raw) {
		r.markupRegionMatch(a, z)
	}
}

func (r *PayloadDetection) markupRegionMatch(a, z int) {
	r.Alert, r.Review, r.Family = true, false, ClassXSS
	r.Source, r.Risk = PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteStart: a, ByteEnd: z, DominantChain: "active_markup_region"}
}
