package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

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
	from, to                  int
	scalars, controls, layout bool
	members                   ragel.JSONMemberView
	result                    jsonFieldObservation
}

func jsonFieldProjection(raw, b []byte, scalars, controls, layout bool) jsonFieldReducer {
	from := cap(raw) - cap(b)
	return jsonFieldReducer{
		to: from + len(b), from: from, scalars: scalars, controls: controls, layout: layout,
		members: ragel.JSONMemberView{MarkedTextOnly: true},
	}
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
	if e.Start < r.from || e.Start >= r.to {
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
		if r.controls && jsonControlMark(t.Marks) {
			r.result.scalar = jsonMarkedMember(c.Slice(0, min(c.Offset(), r.to)), t, nil)
			if r.result.scalar.family != "" {
				return
			}
		}
	}
}

// Only a marked value needs its owning key's role. An incomplete record
// cannot reuse prefilter decisions and resolves the raw name directly.
func jsonMarkedMember(raw []byte, t ragel.JSONMemberToken, x *quoteIndex) scalarProof {
	if t.Kind == ragel.JSONKey {
		return scalarProof{ClassJSONParser, "control_in_key"}
	}
	k := t.Name
	if k.Start == 0 || k.End > len(raw) {
		return scalarProof{}
	}
	var role vecplan.MemberRole
	if x != nil {
		role = x.member(k.Start, k.End)
	} else {
		role = argumentMemberKnownEscape(raw[k.Start:k.End], t.NameEscaped)
	}
	if isScopedJSONControlMember(role) {
		return scalarProof{ClassJSONParser, "control_in_privileged_value"}
	}
	return scalarProof{}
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
	x := req.quotes
	if x != nil && x.ready && !x.covers(b) {
		req.quotes, x = nil, nil
	}
	if x != nil && !x.ready && req.pairs == nil && !req.close && !req.scalars && !req.layout {
		x.scan(b, false, false, false, nil)
		return jsonFieldObservation{}
	}
	if x != nil && x.ready && x.record.Complete() {
		// An ordered single root has no extra token, trailing comma,
		// comment or mismatched close. Rare scalar projections use
		// the same event positions, without reopening a container.
		var v jsonFieldObservation
		v.layout.RootClosed = req.layout
		controls := req.scalars && x.marks && (req.mask == nil || jsonMayHaveCtrl(req.mask))
		if req.pairs != nil || controls || req.scalars && x.record.Tagged() {
			v.scalar = req.projectRecord(b, controls)
		}
		return v
	}
	return req.readContainer(b)
}

// Independent consumers share the same committed positions. Neither a
// scalar observation nor a duplicate terminates the other projection.
func (req jsonFieldRequest) projectRecord(b []byte, controls bool) (proof scalarProof) {
	x := req.quotes
	c := x.record.Cursor()
	scalars := controls || req.scalars && x.record.Tagged()
	pairs := req.pairs
	var view ragel.JSONMemberView
	var t ragel.JSONRecordToken
	var member ragel.JSONMemberToken
	for (scalars || pairs != nil) && c.Next(&t) {
		if pairs != nil {
			var pair ragel.JSONRootPair
			if pairs.root.Record(t, &pair) {
				pairs.compare(pair, b)
				if pairs.conflict {
					pairs = nil
				}
			}
		}
		if !scalars || !view.Record(t, &member) {
			continue
		}
		end := member.Content.End
		if t.Tagged {
			proof = scalarProof{ClassJSONParser, "nonstandard_number"}
		} else if controls && member.Kind != ragel.JSONScalarValue && end < 512 && x.controls[end>>6]&(1<<uint(end&63)) != 0 {
			proof = jsonMarkedMember(b, member, x)
		}
		scalars = proof.family == ""
	}
	return proof
}

// Keep the full cursor frame off the ordinary indexed path.
func (req jsonFieldRequest) readContainer(b []byte) jsonFieldObservation {
	quotes := req.quotes
	i := 0
	if req.close {
		i = 1
	}
	controls := req.scalars && (req.mask == nil || jsonMayHaveCtrl(req.mask))
	build := quotes != nil && !quotes.ready
	if quotes != nil && quotes.ready && !quotes.marks {
		controls = false
	}
	indexed := quotes != nil && quotes.ready && !controls
	projection := 0
	if controls || build && len(b) <= 512 {
		projection |= fieldTextMarks
	}
	if build {
		projection |= fieldQuoteTags
	}
	c := jsonFieldPlans[i][projection].Read(b, 0)
	r := jsonFieldProjection(b, b, req.scalars, controls, req.layout)
	if build {
		quotes.reset(len(b))
	}
	var e ragel.JSONEvent
	var bounds ragel.JSONRecordCursor
	var end int
	var escaped bool
	if indexed {
		bounds = quotes.record.Cursor()
		end, escaped = bounds.NextQuote()
	}
	for c.NextWithQuote(&e, end, escaped) {
		if build {
			quotes.record.Observe(&c, e)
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
		if indexed {
			end, escaped = bounds.NextQuote()
		}
		if build {
			f := c.Text()
			quotes.push(ragel.QuotedSpan{Start: f.Start, End: f.End, Next: c.Offset(), Escaped: f.Escaped, Closed: f.Closed, Tags: byte(f.Tags)}, c.QuotedWord(), c.Offset() < len(b) && b[c.Offset()] == ':')
		}
	}
	if build {
		quotes.record.Finish()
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
	if r.root.Observe(c, e, &pair) {
		r.compare(pair, b)
	}
}

func (r *jsonTypedMembers) compare(pair ragel.JSONRootPair, b []byte) {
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
	var c ragel.JSONCursor
	jsonPairPlan.ReadInto(b, 0, &c)
	var e ragel.JSONEvent
	for c.Next(&e) {
		pairs.observe(&c, e, b)
		if pairs.conflict {
			return true
		}
	}
	return false
}
