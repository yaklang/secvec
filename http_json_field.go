package secvec

import "github.com/yaklang/minirehs/ragel"

// These observations belong to one field and one spelling. They contain
// no input pointers. Never share them between an escaped value and its
// unescaped inner record.
type jsonFieldObservation struct {
	ragel.JSONCloseMismatch
	layout ragel.JSONLayout
	scalar scalarProof
}

func jsonMismatchedClose(v jsonFieldObservation, end int) bool {
	return v.Found != 0 && v.MaxDepth < 32 && (v.Expected == 0 || v.Start >= end-3)
}

func (v *jsonFieldObservation) layoutProof(b []byte) scalarProof {
	l := &v.layout
	if !l.RootClosed || !l.Extra() && !l.Comment && !l.TrailingComma || !hasJSONActionableKey(b) {
		return scalarProof{}
	}
	if l.Extra() {
		return scalarProof{ClassJSONParser, "trailing_json_differential"}
	}
	return scalarProof{ClassJSONParser, "json5_comment_or_comma"}
}

type jsonFieldReducer struct {
	raw                       []byte
	from                      int
	scalars, controls, layout bool
	members                   ragel.JSONMemberView
	result                    jsonFieldObservation
}

func (r *jsonFieldReducer) init(raw, b []byte, scalars, controls, layout bool) {
	from := cap(raw) - cap(b)
	*r = jsonFieldReducer{raw: raw[:from+len(b)], from: from, scalars: scalars, controls: controls, layout: layout}
}

func (r *jsonFieldReducer) finish(close ragel.JSONCloseMismatch) jsonFieldObservation {
	v := r.result
	v.JSONCloseMismatch = close
	return v
}

func jsonControlMark(t ragel.JSONTextMarks) bool {
	const ws = 1<<'\t' | 1<<'\r' | 1<<'\n'
	return t.RawC0&^ws != 0 || t.EscapedC0&3 != 0 || t.EscapedLine || t.EscapedParagraph
}

func (r *jsonFieldReducer) observe(c *ragel.JSONCursor, e ragel.JSONEvent) {
	if e.Start < r.from || e.Start >= len(r.raw) {
		return
	}
	if r.layout {
		r.result.layout.Observe(c, e)
	}
	if !r.scalars || r.result.scalar.family != "" {
		return
	}
	var t ragel.JSONMemberToken
	for r.members.Next(c, e, &t) {
		if t.Kind == ragel.JSONScalarValue {
			if jsonNumberDifferential(t.Number) {
				r.result.scalar = scalarProof{ClassJSONParser, "nonstandard_number"}
				return
			}
			continue
		}
		if !r.controls || !jsonControlMark(t.Marks) {
			continue
		}
		if t.Kind == ragel.JSONKey {
			r.result.scalar = scalarProof{ClassJSONParser, "control_in_key"}
			return
		}
		// Only a marked value needs its parent's role. Ordinary fields
		// bypass both the dictionary lookup and the byte escape dialect.
		if t.Name.Start != 0 && t.Name.End <= len(r.raw) && isScopedJSONControlMember(argumentMemberKnownEscape(r.raw[t.Name.Start:t.Name.End], t.NameEscaped)) {
			r.result.scalar = scalarProof{ClassJSONParser, "control_in_privileged_value"}
			return
		}
	}
}

const (
	fieldQuoteTags = 1 << iota
	fieldTextMarks
)

// The argument reader alone needs the quoted-record tag alphabet.
// Requests for boundaries alone do not materialize either projection.
var jsonFieldPlans = func() (plans [2][4]*ragel.JSONContainerPlan) {
	text, err := quotedRecordPlan.JSONStrings()
	if err != nil {
		panic(err)
	}
	for i := range plans {
		for projection := range plans[i] {
			spec := ragel.JSONContainerSpec{
				Scalars: jsonScalars, CheckDelimiters: i != 0,
				Limits: ragel.GrammarLimits{Depth: 32, Events: maxProofBytes},
			}
			spec.TextMarks = projection&fieldTextMarks != 0
			spec.BoundariesOnly = projection&fieldQuoteTags == 0
			if !spec.BoundariesOnly {
				spec.Keys, spec.Strings = text, text
			}
			p, err := ragel.CompileJSONContainer(spec)
			if err != nil {
				panic(err)
			}
			plans[i][projection] = p
		}
	}
	return
}()

// A request is local to a single spelling. A ready quote index is
// input, an empty one is an optional output for readArgumentView.
type jsonFieldRequest struct {
	mask                   *[4]uint64
	quotes                 *quoteIndex
	pairs                  *jsonTypedMembers
	close, scalars, layout bool
}

func (req jsonFieldRequest) read(b []byte) jsonFieldObservation {
	quotes := req.quotes
	i := 0
	if req.close {
		i = 1
	}
	controls := req.scalars && (req.mask == nil || jsonMayHaveCtrl(req.mask))
	build := quotes != nil && !quotes.ready
	indexed := quotes != nil && quotes.ready && quotes.n != 0 && !controls
	projection := 0
	if controls {
		projection |= fieldTextMarks
	}
	if build {
		projection |= fieldQuoteTags
	}
	c := jsonFieldPlans[i][projection].Read(b, 0)
	var r jsonFieldReducer
	r.init(b, b, req.scalars, controls, req.layout)
	if build {
		quotes.n, quotes.ready, quotes.active = 0, true, false
	}
	var e ragel.JSONEvent
	n := 0
	for {
		var ok bool
		if indexed && n < quotes.n {
			q := quotes.ends[n]
			ok = c.NextWithQuote(&e, int(q&0x7fff), q>>15 != 0)
		} else {
			ok = c.Next(&e)
		}
		if !ok {
			break
		}
		if req.layout || req.scalars {
			r.observe(&c, e)
		}
		if req.pairs != nil && !req.pairs.conflict {
			req.pairs.observe(&c, e, b)
		}
		if e.Kind != ragel.JSONKey && e.Kind != ragel.JSONStringValue {
			continue
		}
		n++
		if build {
			f := c.Text()
			quotes.push(ragel.QuotedSpan{Start: f.Start, End: f.End, Next: c.Offset(), Escaped: f.Escaped, Closed: f.Closed, Tags: byte(f.Tags)}, b)
		}
	}
	return r.finish(c.CloseMismatch())
}

// The caller has already bounded and trimmed this decoded object. Build
// the argument reader's quote index during the same traversal used for
// the differential observations. Keep the original proof precedence.
func jsonArgumentDifferential(b []byte) scalarProof {
	return jsonArgumentWithMembers(b, nil)
}

// A caller which also compares raw duplicate members can request that
// projection here, sharing all token boundaries including nested values.
func jsonArgumentWithMembers(b []byte, pairs *jsonTypedMembers) scalarProof {
	if pairs != nil {
		*pairs = jsonTypedMembers{}
	}
	if len(b) < 8 || len(b) > maxProofBytes || b[0] != '{' {
		return scalarProof{}
	}
	if len(b) < 10 || b[len(b)-1] != '}' {
		pairs = nil
	}
	var quotes quoteIndex
	v := jsonFieldRequest{
		close:   len(b) >= 10 && len(b) <= 320 && b[1] == '"',
		scalars: len(b) <= 512, layout: len(b) <= 512, quotes: &quotes, pairs: pairs,
	}.read(b)
	if quotes.active {
		if p, _ := readArgumentView(b, nil, nil, &quotes); p.family != "" {
			return p
		}
	}
	return jsonFieldDifferential(b, nil, &v, nil)
}

// Preserve the existing comparison window and exact raw spelling.
type jsonTypedMembers struct {
	root     ragel.JSONRootPairs
	seen     [16]ragel.JSONRootPair
	n        int
	conflict bool
}

func (r *jsonTypedMembers) observe(c *ragel.JSONCursor, e ragel.JSONEvent, b []byte) {
	var pair ragel.JSONRootPair
	if !r.root.Observe(c, e, &pair) {
		return
	}
	k := b[pair.Key.Start:pair.Key.End]
	v := b[pair.Value.Start:pair.Value.End]
	for _, a := range r.seen[:r.n] {
		if string(k) == string(b[a.Key.Start:a.Key.End]) && string(v) != string(b[a.Value.Start:a.Value.End]) {
			r.conflict = true
			return
		}
	}
	if r.n < len(r.seen) {
		r.seen[r.n] = pair
		r.n++
	}
}

// Compatibility for the standalone caller. A combined observer should
// pass its jsonTypedMembers to jsonArgumentWithMembers instead.
var jsonPairPlan = func() *ragel.JSONContainerPlan {
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
		BoundariesOnly: true, Limits: ragel.GrammarLimits{Depth: 32, Events: 64 << 20},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func hasDuplicateTypedJSONKey(b []byte) bool {
	b = trimScalar(b)
	if len(b) < 10 || b[0] != '{' || b[len(b)-1] != '}' {
		return false
	}
	var pairs jsonTypedMembers
	c := jsonPairPlan.Read(b, 0)
	var e ragel.JSONEvent
	for c.Next(&e) {
		pairs.observe(&c, e, b)
		if pairs.conflict {
			return true
		}
	}
	return false
}
