package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

type componentCode struct {
	b []byte
	t []browserToken
	n int
}

// Component markup needs both an unmodified data source and a raw HTML
// sink. Never import a binding from a sibling component or a different
// message. Tokens refer to the same local buffer throughout this check.
func componentHTML(b []byte) bool {
	if len(b) < 64 || len(b) > maxProofBytes {
		return false
	}
	view := operandStarts(b, "<template>")
	if !view && !operandStarts(b, "import ") && !operandStarts(b, "export ") && !operandStarts(b, "function ") && !operandStarts(b, "const ") {
		return false
	}
	var tokens [240]browserToken
	r := scriptComponent.Start(tokens[:])
	facts := r.Feed(b, true)
	p := componentCode{b: b, t: tokens[:], n: facts.Count}
	if facts.Status != 0 || p.n == 0 {
		return false
	}
	if view {
		return p.viewBinding()
	}
	return p.stateBinding()
}

func (p *componentCode) token(i int) byte {
	if i < 0 || i >= p.n {
		return 0
	}
	return p.t[i].Kind
}

func (p *componentCode) id(i int) string {
	if p.token(i) != jsIdent {
		return ""
	}
	t := p.t[i]
	return string(p.b[t.Start:t.End])
}

func (p *componentCode) closeAt(i int) int {
	switch p.token(i) {
	case '(', '[', '{':
		return int(p.t[i].Mate)
	}
	return -1
}

// Match the JSON conversion of the response parameter on this promise.
// No intervening transform may be treated as an identity operation.
func (p *componentCode) responseEnd(i int) int {
	if p.id(i) != "fetch" || p.token(i-1) == '.' || p.token(i+1) != '(' || p.closeAt(i+1) != i+3 ||
		p.token(i+2) != jsString && p.token(i+2) != jsIdent {
		return -1
	}
	i += 4
	if p.token(i) != '.' || p.id(i+1) != "then" || p.token(i+2) != '(' {
		return -1
	}
	last := p.closeAt(i + 2)
	i += 3
	param := p.id(i)
	if p.token(i) == '(' && p.closeAt(i) == i+2 {
		param = p.id(i + 1)
		i += 2
	}
	if param == "" || p.token(i+1) != jsArrow || p.id(i+2) != param || p.token(i+3) != '.' ||
		p.id(i+4) != "json" || p.token(i+5) != '(' || p.closeAt(i+5) != i+6 || last != i+7 {
		return -1
	}
	return last + 1
}

func (p *componentCode) stateBinding() bool {
	for i := 0; i < p.n; i++ {
		if p.id(i) != "const" || p.token(i+1) != '[' || p.closeAt(i+1) != i+5 || p.token(i+3) != ',' ||
			p.token(i+6) != '=' || p.id(i+7) != "useState" || p.token(i+8) != '(' {
			continue
		}
		state, setter := p.id(i+2), p.id(i+4)
		if state == "" || setter == "" || state == setter {
			continue
		}
		// The matching function body ends the lifetime of both names.
		end := -1
		for j := i - 1; j >= 0; j-- {
			if p.token(j) == '{' && p.closeAt(j) > i {
				if p.token(j-1) == ')' || p.token(j-1) == jsArrow {
					end = p.closeAt(j)
				}
				break
			}
		}
		bound := false
		for j := p.closeAt(i+8) + 1; j < end; j++ {
			if p.id(j) == "function" || p.id(j) == "export" {
				break
			}
			if p.id(j) == "fetch" {
				k := p.responseEnd(j)
				if k > 0 && p.token(k) == '.' && p.id(k+1) == "then" && p.token(k+2) == '(' && p.id(k+3) == setter &&
					p.closeAt(k+2) == k+4 && p.token(k+5) == ';' {
					bound = true
					j = k + 4
					continue
				}
			}
			if p.id(j) == setter || p.id(j) == state && p.token(j-1) != '.' && p.token(j+1) == '=' {
				break
			}
			if p.id(j) == "return" {
				if bound && p.renderBinding(j+1, state) {
					return true
				}
				break
			}
		}
	}
	return false
}

func (p *componentCode) renderBinding(i int, state string) bool {
	end := p.closeAt(i)
	if p.token(i) != '(' || p.token(i+1) != '<' || end <= i+1 {
		return false
	}
	item, until := "", -1
	for j := i + 1; j < end; j++ {
		if p.id(j) == state && p.token(j-1) == '{' && p.token(j+1) == '.' && p.id(j+2) == "map" && p.token(j+3) == '(' {
			until = p.closeAt(j + 3)
			k := j + 4
			item = p.id(k)
			if p.token(k) == '(' && p.closeAt(k) == k+2 {
				item = p.id(k + 1)
				k += 2
			}
			if item == "" || p.token(k+1) != jsArrow || p.token(k+2) != '(' || p.token(k+3) != '<' || p.closeAt(k+2) != until-1 {
				return false
			}
			j = k + 2
			continue
		}
		if p.token(j) == jsArrow || p.id(j) == "function" {
			return false
		}
		if p.id(j) != "dangerouslySetInnerHTML" || p.token(j-2) != '<' || p.id(j-1) == "" ||
			p.token(j+1) != '=' || p.token(j+2) != '{' || p.token(j+3) != '{' || p.id(j+4) != "__html" || p.token(j+5) != ':' {
			continue
		}
		v := p.id(j + 6)
		if v != state && (j >= until || v != item || v == "") {
			continue
		}
		k := j + 7
		for p.token(k) == '.' && p.id(k+1) != "" {
			k += 2
		}
		if p.closeAt(j+3) == k && p.closeAt(j+2) == k+1 && p.token(k+2) == '/' && p.token(k+3) == '>' && k+3 < end {
			return true
		}
	}
	return false
}

// A raw template directive depends on a property of this component.
// Track the original property spelling and keep each destructured
// response in its own array position.
func (p *componentCode) viewBinding() bool {
	end := p.n - 4
	if p.token(end) != '<' || p.token(end+1) != '/' || p.id(end+2) != "script" || p.token(end+3) != '>' {
		return false
	}
	var slots [8]string
	n := 0
	script := -1
	inTag := false
	for i := 3; i < end; i++ {
		switch p.token(i) {
		case '<':
			if p.token(i+1) == '/' && p.id(i+2) == "template" && p.token(i+3) == '>' {
				script = i + 4
				break
			}
			if p.token(i+1) == '!' || p.id(i+1) == "code" || p.id(i+1) == "pre" || p.id(i+1) == "template" || p.id(i+1) == "textarea" {
				return false
			}
			inTag = p.token(i+1) == jsIdent
		case '>':
			inTag = false
		case jsIdent:
			if !inTag || p.id(i) != "v" || p.token(i+1) != '-' || p.id(i+2) != "html" || p.token(i+3) != '=' || p.token(i+4) != jsString {
				continue
			}
			t := p.t[i+4]
			if p.t[i].Start == 0 || !trimWSLUT[p.b[p.t[i].Start-1]] || n == len(slots) {
				return false
			}
			name, member, dot := takeOperand(p.b[t.Start+1:t.End-1], '.')
			if fieldplan.TokenUnit(name).HasAny(fieldplan.UnitVariable) && (!dot || fieldplan.TokenUnit(member).HasAny(fieldplan.UnitVariable)) {
				slots[n] = string(name)
				n++
			}
		}
		if script >= 0 {
			break
		}
	}
	if n == 0 || script < 0 || p.token(script) != '<' || p.id(script+1) != "script" || p.token(script+2) != '>' ||
		p.id(script+3) != "export" || p.id(script+4) != "default" || p.token(script+5) != '{' {
		return false
	}
	block := p.closeAt(script + 5)
	if block != end-1 && !(block == end-2 && p.token(block+1) == ';') {
		return false
	}
	for i := script + 6; i < block; i++ {
		if p.id(i) != "const" {
			continue
		}
		if p.assignedResponse(i+1, slots[:n], block) {
			return true
		}
	}
	return false
}

func (p *componentCode) assignedResponse(i int, props []string, end int) bool {
	var names [8]string
	n := 0
	batch := p.token(i) == '['
	if batch {
		i++
	}
	for {
		if n == len(names) || p.id(i) == "" {
			return false
		}
		names[n] = p.id(i)
		n++
		i++
		if !batch || p.token(i) != ',' {
			break
		}
		i++
	}
	if batch {
		if p.token(i) != ']' {
			return false
		}
		i++
	}
	if p.token(i) != '=' || p.id(i+1) != "await" {
		return false
	}
	i += 2
	if batch {
		if p.id(i) != "Promise" || p.token(i+1) != '.' || p.id(i+2) != "all" || p.token(i+3) != '(' || p.token(i+4) != '[' {
			return false
		}
		i += 5
	}
	for j := 0; j < n; j++ {
		if j > 0 {
			if p.token(i) != ',' {
				return false
			}
			i++
		}
		i = p.responseEnd(i)
		if i < 0 {
			return false
		}
	}
	if batch {
		if p.token(i) == ',' {
			i++
		}
		if p.token(i) != ']' || p.token(i+1) != ')' {
			return false
		}
		i += 2
	}
	if p.token(i) != ';' {
		return false
	}
	for i++; i+4 < end && p.id(i) == "this" && p.token(i+1) == '.' && p.token(i+3) == '='; i += 6 {
		if p.token(i+5) != ';' {
			return false
		}
		for _, prop := range props {
			if prop != p.id(i+2) {
				continue
			}
			for _, name := range names[:n] {
				if name == p.id(i+4) {
					return true
				}
			}
		}
	}
	return false
}
