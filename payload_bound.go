package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

// Certain short fragments have an operation, a binding and an operand
// but no complete outer program. Inspect only the indexed run boundaries
// from this scan. A missing index, a nested document or a fenced example
// never establishes this witness.
func (s *payloadStream) boundScalar(r *PayloadDetection) bool {
	p := &r.Prediction
	if r.Alert || !p.IsAttack && !indexPredicate(s.raw) || p.AllowlistVetoed || s.sum.inCodeFence || len(s.raw) != len(s.bytes) {
		return false
	}
	sc := s.ws.sc
	st := &sc.Stats
	l := sc.RawLayout()
	if st.BytesTotal != len(s.raw) || st.HasFences || st.HighBytes != 0 || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len > 0 {
		return false
	}
	t := literalLayout{s.raw, l}
	var family, role string
	start, end := 0, len(s.raw)
	switch {
	case indexPredicate(s.raw) && !st.HasDecoded &&
		(argumentLayout{s.raw, sc.TrackRuns(ragel.TrackRaw)}).returnedPredicate():
		family, role = ClassNoSQLiLDAPi, "returned_predicate"
	case !p.IsAttack:
		return false
	case r.Review && p.Label == ClassSSTI && !st.HasDecoded && sc.TrackUnfencedHits(ragel.TrackRaw, s.engine.ids.sstiExprGadget) > 0 &&
		executionCallback(argumentLayout{s.raw, sc.TrackRuns(ragel.TrackRaw)}.requestFilter()):
		// The option map generally exceeds the small layout's limit.
		// TrackRuns is the extended index from the same scan.
		family, role = ClassSSTI, "template_request_callback"
	case l == nil || l.Count < 2:
		return false
	case p.Label == ClassSQLi && sc.TrackUnfencedHits(ragel.TrackRaw, s.engine.ids.sqlErrorSys) > 0:
		end = t.boundAssignment()
		if end == 0 {
			return false
		}
		family, role = ClassSQLi, "sql_binary_assignment"
	case p.Label == ClassSQLi && sc.TrackHasFlag(ragel.TrackRaw, s.engine.flags.doubleDash) && t.interruptedCondition():
		family, role = ClassSQLi, "sql_interrupted_condition"
	case p.Label == ClassSSTI && sc.TrackUnfencedHits(ragel.TrackRaw, s.engine.ids.sstiExprGadget) > 0:
		var ok bool
		start, ok = t.evaluatedPair()
		if !ok {
			return false
		}
		family, role = ClassSSTI, "template_arithmetic"
	default:
		return false
	}
	r.Alert, r.Review = true, false
	r.Family, r.Source, r.Risk = family, PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{ByteStart: start, ByteEnd: end, Localized: true, DominantChain: role}
	return true
}

func indexPredicate(b []byte) bool {
	return len(b) >= 24 && len(b) <= ragel.MaxLayoutBytes && (b[0] == '\'' || b[0] == '"') &&
		b[1] == ';' && b[len(b)-1] == b[0]
}

func (p *valueCursor) equality() bool {
	p.take(' ')
	if !p.take('=') || !p.take('=') {
		return false
	}
	p.take('=')
	p.take(' ')
	return true
}

// A complete return statement or a constant comparison by itself is
// ordinary code. Require a split string on both sides of the returned
// predicate. The inner equality binds two identical, case-sensitive
// literals. The outer comparison must leave the original quote open.
func (t argumentLayout) returnedPredicate() bool {
	p := valueCursor{argumentLayout: t}
	q := t.b[0]
	if !p.take(q) || !p.take(';') {
		return false
	}
	p.take(' ')
	if string(p.ident()) != "return" || !p.take(' ') {
		return false
	}
	left := p.quotedName()
	if len(left) == 0 || !p.equality() || !bytes.Equal(left, p.quotedName()) {
		return false
	}
	p.take(' ')
	op := t.at(p.i).after
	if op != '&' && op != '|' || !p.take(op) || !p.take(op) {
		return false
	}
	p.take(' ')
	return p.take(q) && p.take(q) && p.equality() && p.take(q) && p.i+1 == t.runs.Len() && p.take(0)
}

// Consume a delimiter, allowing a single space on either side. The
// current run may be a word. Intervening runs must be empty.
func (t literalLayout) advance(i int, c byte) int {
	if t.at(i).after == ' ' {
		i++
		if len(t.at(i).text) != 0 {
			return -1
		}
	}
	if t.at(i).after != c {
		return -1
	}
	i++
	if t.at(i).after == ' ' && len(t.at(i).text) == 0 {
		i++
	}
	return i
}

// Return the end of the binary operand, excluding punctuation. Both the
// repeated identifier and the literal have fixed comparison budgets.
func (t literalLayout) boundAssignment() int {
	if !httpEqualFold(t.at(0).text, "declare") || t.at(0).after != ' ' || t.at(1).after != '@' || len(t.at(1).text) != 0 {
		return 0
	}
	variable := t.at(2)
	if !variable.name() || len(variable.text) > 32 || variable.after != ' ' {
		return 0
	}
	kind := t.at(3).text
	if !httpEqualFold(kind, "varchar") && !httpEqualFold(kind, "nvarchar") && !httpEqualFold(kind, "varbinary") {
		return 0
	}
	n := t.advance(3, '(')
	if n < 0 || !t.at(n).number() || t.at(n).after != ')' || len(t.at(n).text) > 5 {
		return 0
	}
	i := n + 1
	if len(t.at(i).text) != 0 || t.at(i).after != ' ' {
		return 0
	}
	assign := t.at(i + 1)
	if !(httpEqualFold(assign.text, "select") || httpEqualFold(assign.text, "set")) || assign.after != ' ' || t.at(i+2).after != '@' || len(t.at(i+2).text) != 0 || !bytes.Equal(variable.text, t.at(i+3).text) {
		return 0
	}
	i = t.advance(i+3, '=')
	if i < 0 {
		return 0
	}
	x := t.at(i).text
	if len(x) < 6 || len(x) > 34 || !httpHasPrefixFold(x, "0x") {
		return 0
	}
	for _, b := range x[2:] {
		if unhex(b) < 0 {
			return 0
		}
	}
	end := int(t.l.Offsets[i-1]) + 1 + len(x)
	switch string(t.raw[end:]) {
	case "", ";", "...", " ...":
		return end
	}
	return 0
}

func (t literalLayout) interruptedCondition() bool {
	n := len(t.raw)
	x := t.at(0)
	return t.l.Count == 5 && x.after == ' ' && (httpEqualFold(x.text, "or") || httpEqualFold(x.text, "and") || httpEqualFold(x.text, "xor")) &&
		t.at(1).number() && t.at(1).after == ' ' && len(t.at(2).text) == 0 && int(t.l.Offsets[2]) == n-3 &&
		(httpHasSuffixFold(t.raw, "--'") || httpHasSuffixFold(t.raw, "--\""))
}

// A constant product must occupy a complete template expression.
// The value can have a single identifier in front, never a free
// document prefix, comment or another statement.
func (t literalLayout) evaluatedPair() (int, bool) {
	i, start := 0, 0
	if t.at(0).name() {
		i = t.identifierEnd(0)
		if i < 0 || t.at(i).after != '=' {
			return 0, false
		}
		start = int(t.l.Offsets[i]) + 1
		i++
	}
	open, close := "<%=", "%>"
	if t.at(i).after == '{' {
		open, close = "{{", "}}"
	}
	for k := 0; k < len(open); k++ {
		if t.at(i).after != open[k] || len(t.at(i).text) != 0 {
			return 0, false
		}
		i++
	}
	if t.at(i).after == ' ' && len(t.at(i).text) == 0 {
		i++
	}
	if !t.at(i).number() {
		return 0, false
	}
	i = t.advance(i, '*')
	if i < 0 || !t.at(i).number() {
		return 0, false
	}
	if t.at(i).after == ' ' {
		i++
		if len(t.at(i).text) != 0 {
			return 0, false
		}
	}
	return start, i+2 == int(t.l.Count) && int(t.l.Offsets[i]) == len(t.raw)-2 && httpHasSuffixFold(t.raw, close)
}
