package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

// A compact projection can use a nested query as data. Keep each
// argument's role until its parent consumes it. Siblings of a call
// cannot provide its operands. Only the indexed runs are inspected.
type resultRole uint8

const (
	noResult resultRole = iota
	markerResult
	metadataResult
	slicedResult
	projectedRead
	digestResult
	leftRead
	leftDigest
	enclosedRead
	enclosedDigest
	projectedDigest
	conditionalDigest
)

func indexResult(b []byte) bool {
	if len(b) < 24 || len(b) > 3*ragel.MaxLayoutBytes {
		return false
	}
	return (b[0] == '(' || httpHasPrefixFold(b, "%28")) && (b[len(b)-1] == ')' || httpHasSuffixFold(b, "%29"))
}

func (p *valueCursor) integer() bool {
	if p.word || !p.at(p.i).number() || len(p.at(p.i).text) > 20 {
		return false
	}
	p.word = true
	return true
}

// Keep only the two ends and the returned value. A marker on one
// side can come from a nested concatenation. It cannot cross another
// call, a second value, or the boundary of the current expression.
func (p *valueCursor) delimitedValue(depth int) resultRole {
	v := p.returnedValue(depth)
	if v == markerResult && p.comma() {
		switch p.returnedValue(depth) {
		case projectedRead:
			v = leftRead
		case digestResult:
			v = leftDigest
		default:
			return noResult
		}
	}
	if v != leftRead && v != leftDigest {
		return noResult
	}
	if p.take(')') {
		return v
	}
	for {
		if !p.comma() || p.returnedValue(depth) != markerResult {
			return noResult
		}
		if p.take(')') {
			if v == leftRead {
				return enclosedRead
			}
			return enclosedDigest
		}
	}
}

// A subquery is a producer only if its full projection is a recognized
// value. A derived table has a single input. No joins or column lists.
func (p *valueCursor) resultGroup(depth int) resultRole {
	if !httpEqualFold(p.at(p.i).text, "select") {
		v := p.returnedValue(depth)
		if p.take(')') {
			return v
		}
		return noResult
	}
	p.word = true
	if !p.take(' ') {
		return noResult
	}
	if p.take('*') {
		if !p.take(' ') || !httpEqualFold(p.ident(), "from") || !p.take(' ') || p.returnedValue(depth) != projectedDigest {
			return noResult
		}
		p.take(' ')
		if len(p.ident()) != 0 && p.take(')') {
			return projectedDigest
		}
		return noResult
	}
	product := p.integer()
	if product && !p.take('*') {
		return noResult
	}
	v := p.returnedValue(depth)
	if !p.take(')') || product && v != conditionalDigest {
		return noResult
	}
	switch v {
	case slicedResult:
		return projectedRead
	case enclosedDigest:
		return projectedDigest
	case enclosedRead, conditionalDigest:
		return v
	}
	return noResult
}

func (p *valueCursor) returnedValue(depth int) resultRole {
	// Every recursive call consumes a delimiter. Bound the call stack
	// independently of the layout's separator and byte limits.
	if depth >= 12 {
		return noResult
	}
	depth++
	if p.take('(') {
		return p.resultGroup(depth)
	}
	x := p.at(p.i).text
	// A one-byte delimiter can also be written as a hex literal.
	if len(x) >= 4 && len(x) <= 34 && len(x)%2 == 0 && httpHasPrefixFold(x, "0x") && isAllHexBytes(x[2:]) {
		p.word = true
		return markerResult
	}
	name := p.ident()
	if len(name) == 0 || !p.take('(') {
		return noResult
	}
	switch {
	case httpEqualFold(name, "concat"):
		return p.delimitedValue(depth)
	case httpEqualFold(name, "char"), httpEqualFold(name, "chr"):
		if p.integer() && p.take(')') {
			return markerResult
		}
	case httpEqualFold(name, "md5"), httpEqualFold(name, "sha1"):
		if p.integer() && p.take(')') {
			return digestResult
		}
	case httpEqualFold(name, "db_name"), httpEqualFold(name, "database"), httpEqualFold(name, "current_database"),
		httpEqualFold(name, "current_user"), httpEqualFold(name, "system_user"):
		if p.take(')') {
			return metadataResult
		}
	case httpEqualFold(name, "cast"):
		if p.returnedValue(depth) != metadataResult || !p.take(' ') || !httpEqualFold(p.ident(), "as") || !p.take(' ') {
			return noResult
		}
		typ := p.ident()
		if (httpEqualFold(typ, "varchar") || httpEqualFold(typ, "nvarchar") || httpEqualFold(typ, "char")) && p.take('(') && p.integer() && p.take(')') && p.take(')') {
			return metadataResult
		}
	case httpEqualFold(name, "isnull"), httpEqualFold(name, "coalesce"), httpEqualFold(name, "ifnull"):
		if p.returnedValue(depth) == metadataResult && p.comma() && p.returnedValue(depth) == markerResult && p.take(')') {
			return metadataResult
		}
	case httpEqualFold(name, "substring"), httpEqualFold(name, "substr"):
		if p.returnedValue(depth) == metadataResult && p.comma() && p.integer() && p.comma() && p.integer() && p.take(')') {
			return slicedResult
		}
	case httpEqualFold(name, "if"):
		if p.returnedValue(depth) == projectedDigest && p.comma() && p.integer() && p.comma() && p.integer() && p.take(')') {
			return conditionalDigest
		}
	}
	return noResult
}

func (t argumentLayout) resultFlow(i int) (resultRole, int) {
	p := valueCursor{argumentLayout: t, i: i}
	v := p.returnedValue(0)
	return v, p.i
}

// The value starts with an unbound variable and the projection must
// export that same variable under its own name. A normal SELECT or an
// alias without an output target and a terminal comment is insufficient.
func (p *valueCursor) variableOutput() bool {
	if !p.take('@') {
		return false
	}
	name := p.ident()
	if len(name) == 0 || !p.take(' ') || !httpEqualFold(p.ident(), "select") || !p.take(' ') || !p.take('@') ||
		!bytes.Equal(name, p.ident()) || !p.take(' ') || !httpEqualFold(p.ident(), "as") || !p.take(' ') ||
		!bytes.Equal(name, p.ident()) || !p.take(' ') || !httpEqualFold(p.ident(), "into") || !p.take(' ') {
		return false
	}
	target := p.ident()
	if len(target) == 0 || httpEqualFold(target, "end") || httpEqualFold(target, "select") ||
		httpEqualFold(target, "from") || httpEqualFold(target, "where") || !p.take(' ') {
		return false
	}
	if httpEqualFold(p.at(p.i).text, "end") {
		p.word = true
		if !p.take(' ') {
			return false
		}
	}
	return p.take('-') && p.take('-')
}

func (t argumentLayout) fieldProjection(i int) (int, string) {
	p := valueCursor{argumentLayout: t, i: i}
	if t.at(i).after == '@' && p.variableOutput() {
		return p.i, "bound_variable_projection"
	}
	if !t.at(i).number() || t.at(i).after != ' ' {
		return 0, ""
	}
	op := t.at(i + 1)
	if op.after != ' ' || !(httpEqualFold(op.text, "and") || httpEqualFold(op.text, "or")) ||
		t.at(i+2).after != '(' || len(t.at(i+2).text) != 0 {
		return 0, ""
	}
	if v, end := t.resultFlow(i + 2); v == conditionalDigest {
		return end, "conditional_projection"
	}
	return 0, ""
}

func (t argumentLayout) projectedSpan(sc *ragel.Scratch, tr ragel.TrackKind, raw []byte) (int, int, string) {
	n := t.runs.Len()
	if n < 12 || sc.TrackTotalFenceToggles(tr) != 0 {
		return 0, 0, ""
	}
	if httpHasPrefixFold(t.b, "(select ") {
		if v, end := t.resultFlow(0); v == enclosedRead && end == n-1 && len(t.at(end).text) == 0 {
			return 0, len(raw), "nested_projection_result"
		}
		return 0, 0, ""
	}
	// A constant digest is only meaningful when the conditional is
	// attached to a numeric argument. Keep scalar and array names in
	// the original field. Decoding cannot create a new field boundary.
	for i := 0; i < n-5; i++ {
		if t.at(i).after != '=' {
			continue
		}
		end, role := t.fieldProjection(i + 1)
		if role == "" || end >= n || len(t.at(end).text) != 0 || end != n-1 && t.at(end).after != '&' {
			continue
		}
		key := i
		if i >= 2 && t.at(i-2).after == '[' && t.at(i-1).after == ']' && len(t.at(i-1).text) == 0 && len(t.at(i).text) == 0 {
			key -= 2
		}
		start, ok := t.keyStart(key)
		if !ok || !t.boundName(sc, tr, raw, start, i) {
			continue
		}
		lo, hi, ok := sc.TrackRawRange(tr, t.mark(i)+1, t.mark(end))
		if ok && (hi == len(raw) || hi < len(raw) && raw[hi] == '&') {
			return lo, hi, role
		}
	}
	return 0, 0, ""
}

func (s *payloadStream) resultWitness(r *PayloadDetection) bool {
	const sql = 1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24)
	if s.pre.active&sql == 0 || r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || len(s.raw) != len(s.bytes) || len(s.raw) < 24 {
		return false
	}
	sc := s.ws.sc
	st := &sc.Stats
	if st.HasFences || st.NullBytes+st.Ctrls+st.HighBytes != 0 || st.Freq['('] < 4 && st.Freq['@'] < 2 && st.URLEncBytes == 0 {
		return false
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		data := s.bytes
		if tr == ragel.TrackDecoded {
			if !st.HasDecoded || st.URLEncBytes == 0 || st.NestedLayers != 1 || st.NormHighBytes != 0 || st.NormByteMask[0]&1 != 0 || st.QueryPlusDecoded {
				break
			}
			data = sc.NormBytes()
		}
		t := argumentLayout{data, sc.TrackRuns(tr)}
		lo, hi, role := t.projectedSpan(sc, tr, s.raw)
		if hi > lo {
			r.Alert, r.Review = true, false
			r.Family, r.Source, r.Risk = ClassSQLi, PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{ByteStart: lo, ByteEnd: hi, Localized: true, Decoded: tr == ragel.TrackDecoded, DominantChain: role}
			return true
		}
	}
	return false
}
