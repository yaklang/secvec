package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	quoteControl byte = 1 << iota
	quoteRisk
	quoteCall
	quoteBlank
	quoteNonSpaceControl
)
const (
	termAny = iota
	termOne
	termAll
	termProperties
	termType
	termRef
	termDefs
	termDefinitions
	termDefsRef
	termDefinitionsRef
	termID
	termComponents
)

var schemaTerms = []string{
	termAny: "\"anyof\"", termOne: "\"oneof\"", termAll: "\"allof\"",
	termProperties: "\"properties\"", termType: "\"type\"", termRef: "\"$ref\"",
	termDefs: "\"$defs\"", termDefinitions: "\"definitions\"",
	termDefsRef: "\"#/$defs/", termDefinitionsRef: "\"#/definitions/",
	termID: "\"$id\"", termComponents: "\"#/components/",
}

var quotedRecordPlan = func() *ragel.QuotedPlan {
	s := ragel.QuotedSpec{Quote: '"', Escape: '\\', Open: "{[", Close: "}]", Space: " \t\r\n",
		Outside: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:,-+.", Literals: schemaTerms}
	for i := 0; i < 32; i++ {
		s.Tags[i] |= quoteControl
		if i != '\t' && i != '\r' && i != '\n' {
			s.Tags[i] |= quoteNonSpaceControl
		}
	}
	for i := 128; i < 256; i++ {
		s.Tags[i] |= quoteRisk
	}
	for _, c := range []byte(";\n\r'$*?") {
		s.Tags[c] |= quoteRisk
	}
	s.Tags['('] |= quoteCall
	s.Tags[' '] |= quoteBlank
	s.Tags['\t'] |= quoteBlank
	p, err := ragel.CompileQuotedPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

// quoteIndex owns exactly one trimmed spelling. The first matching
// key and all earlier negative dictionary results belong to that field.
// The record stores structural facts and quote bounds, never input bytes.
type quoteIndex struct {
	record               ragel.JSONRecordIndex
	controls             [512 / 64]uint64
	first                int
	role                 memberRole
	ready, active, marks bool
}

// The argument budget must always fit the compiled record projection.
const _ = uint(ragel.JSONRecordBytes - maxProofBytes)

var argumentRecord = ragel.JSONRecordProjection{DecimalTag: jsonNumberDifferential}

func (x *quoteIndex) reset(size int) {
	_ = x.record.ResetProjection(0, size, &argumentRecord)
	x.ready, x.active, x.marks = true, false, false
	x.first, x.role = 0, otherMember
	x.controls = [512 / 64]uint64{}
}

func (x *quoteIndex) push(q ragel.QuotedSpan, b []byte) {
	if q.Closed && q.End < 512 && (q.Tags&quoteNonSpaceControl != 0 || q.Escaped && jsonControlMark(x.record.EscapedMarks())) {
		x.controls[q.End>>6] |= 1 << uint(q.End&63)
		x.marks = true
	}
	if x.active {
		return
	}
	if q.Escaped || q.Tags&quoteRisk != 0 {
		x.active = true
	} else if q.Closed {
		v := b[q.Start:q.End]
		if q.Next < len(b) && b[q.Next] == ':' {
			x.role = argumentMemberKnownEscape(v, false)
			x.active = x.role != otherMember
		} else if len(v) >= 8 {
			x.active = q.Tags&quoteCall != 0 || len(v) >= 16 && q.Tags&quoteBlank != 0 ||
				len(v) >= 14 && eqFoldASCII(trimScalar(v), "content-length")
		}
	}
	if x.active {
		x.first = q.Start
	}
}

// Only a closed, ordered record can reuse these lexical key decisions.
// An escape or a risk tag can activate before a key was looked up.
func (x *quoteIndex) member(v []byte, from int, escaped bool) memberRole {
	if !x.active || from < x.first {
		return otherMember
	}
	if from == x.first && x.role != otherMember {
		return x.role
	}
	return argumentMemberKnownEscape(v, escaped)
}

// The lexical cursor and the optional counts have identical input bounds.
// A negative literal projection on the same track rules out all schema
// terms. Detached views compute their own observations.
func (x *quoteIndex) scan(b []byte, large, terms, schemaPossible bool, m *[4]uint64) scalarProof {
	n := len(b)
	var record *ragel.JSONRecordIndex
	if x != nil {
		x.reset(n)
		record = &x.record
	}
	var storage ragel.QuoteCounts
	var counts *ragel.QuoteCounts
	if large && terms && b[0] == '{' {
		counts = &storage
	}
	c := quotedRecordPlan.QuotesPrefix(b, 8192)
	for q, ok := c.NextRecord(counts, record); ok; q, ok = c.NextRecord(counts, record) {
		if large && q.Start == 2 && n >= 1030 && b[0] == '{' && q.End >= 1026 && q.Closed && q.End+1 < n && b[q.End+1] == ':' && q.Tags&quoteControl == 0 {
			return scalarProof{ClassJSONParser, "oversized_key"}
		}
		if x != nil {
			x.push(q, b)
		}
	}
	if !large {
		return scalarProof{}
	}
	if c.Peak >= 45 {
		return scalarProof{ClassJSONParser, "deep_nesting"}
	}
	if counts != nil && c.Bad < 0 && (m == nil || counts.OpenBytes >= 45 || schemaPossible && maskHas(m, '"') && jsonMaskMayNeedSchemaCheck(n, m)) &&
		schemaTermsMatch(counts, c.Peak) {
		return scalarProof{ClassJSONParser, "schema_bomb"}
	}
	return scalarProof{}
}

// A caller owns one index per spelling. Never borrow a prefix from a
// parent object, a trimmed slice or another decoded view.
func (x *quoteIndex) covers(b []byte) bool {
	return x.ready && x.record.Span() == (ragel.JSONSpan{End: len(b)})
}

func (x *quoteIndex) requiresArgument(b []byte) bool {
	if !x.covers(b) {
		x.scan(b, false, false, false, nil)
	}
	return x.active
}

func schemaTermsMatch(q *ragel.QuoteCounts, peak int) bool {
	c := &q.Count
	if c[termAny]+c[termOne]+c[termAll] >= 5 || peak >= 12 && c[termProperties] >= 6 && c[termType] >= 6 {
		return true
	}
	refs := c[termRef]
	if refs == 0 || c[termDefs] == 0 && c[termDefinitions] == 0 {
		return false
	}
	if named := c[termDefsRef] + c[termDefinitionsRef]; named != 0 {
		return named >= 2 || c[termType] == 0
	}
	return refs >= 2 && (refs >= 3 || c[termID] != 0) && c[termComponents] == 0
}
