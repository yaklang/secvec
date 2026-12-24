package morpheme

// Element describes one name in a closed, element-only tree. Parent is
// an ordinal in preorder or -1 at the root. Attributes refer to their
// original key, assignment and quoted value terms in the same layout.
type Element struct {
	Parent            int
	RawStart, RawEnd  uint32
	first, attrs, end int
}

func (e Element) Attributes() int { return (e.end - e.attrs) / 3 }
func (e Element) Attribute(i int) (key, value int) {
	if uint(i) >= uint(e.Attributes()) {
		return -1, -1
	}
	return e.attrs + 3*i, e.attrs + 3*i + 2
}

// Elements is a bounded preorder view. Mixed content, declarations in
// the tree, incomplete nesting and further roots are unsupported.
type Elements struct {
	nodes [MaxGrammarIslands]Element
	n     int
	r     FieldLayout
}

func (e *Elements) Nodes() []Element { return e.nodes[:e.n:e.n] }
func (e *Elements) Is(i int, name string) bool {
	if uint(i) >= uint(e.n) {
		return false
	}
	t := &e.nodes[i]
	return string(e.r.view.text[e.r.atoms[t.first].ViewStart:e.r.atoms[t.attrs-1].ViewEnd]) == name
}

// ElementTree accepts a complete suffix after a caller-verified preamble.
// Element names may contain one contiguous qualification. All open/close
// comparisons use the original case, never hash or symbol-slot equality.
func (r FieldLayout) ElementTree(start int) Elements {
	if uint(start) >= uint(r.Len()) {
		return Elements{}
	}
	var e Elements
	e.r = r
	parent, depth := -1, 0
	for i := start; i < r.Len(); {
		opener := i
		closing := r.Is(i, "</")
		if !closing && !r.Is(i, "<") || !r.Joined(i+1) || !r.Word(i+1) {
			return Elements{}
		}
		i += 2
		if r.Is(i, ".") && r.Joined(i) && r.Joined(i+1) && r.Word(i+1) {
			i += 2
		}
		if closing {
			if parent < 0 || !r.Is(i, ">") {
				return Elements{}
			}
			t := &e.nodes[parent]
			if !e.Is(parent, string(r.view.text[r.atoms[opener+1].ViewStart:r.atoms[i-1].ViewEnd])) {
				return Elements{}
			}
			t.RawEnd = r.atoms[i].RawEnd
			parent = t.Parent
			depth--
			i++
			continue
		}
		if e.n == len(e.nodes) || parent < 0 && e.n != 0 || depth >= MaxExprStackDepth {
			return Elements{}
		}
		j := e.n
		t := &e.nodes[j]
		t.first, t.attrs, t.RawStart, t.Parent = opener+1, i, r.atoms[opener].RawStart, parent
		for r.Word(i) {
			if r.Joined(i) || !r.Is(i+1, "=") || i+2 >= r.Len() {
				return Elements{}
			}
			v := &r.atoms[i+2]
			if v.Kind != AtomStringLiteralCandidate || v.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 {
				return Elements{}
			}
			i += 3
		}
		t.end = i
		switch {
		case r.Is(i, "/>"):
			t.RawEnd = r.atoms[i].RawEnd
		case r.Is(i, ">"):
			parent = j
			depth++
		default:
			return Elements{}
		}
		e.n++
		i++
	}
	if parent != -1 {
		return Elements{}
	}
	return e
}
