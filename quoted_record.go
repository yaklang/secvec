package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	quoteControl byte = 1 << iota
	quoteRisk
	quoteCall
	quoteBlank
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

// quoteIndex lives only for one trimmed scalar. Each completed quotation
// costs at least two input bytes. End offsets include the closing quote.
// This lets the argument reader advance over text without finding quote
// boundaries a second time, including when an escape precedes a quote.
type quoteIndex struct {
	ends          [maxProofBytes / 2]uint16
	n             int
	ready, active bool
}

func (x *quoteIndex) push(q ragel.QuotedSpan, b []byte) {
	if q.Closed {
		v := uint16(q.End + 1)
		if q.Escaped {
			v |= 1 << 15
		}
		x.ends[x.n] = v
		x.n++
	}
	if x.active {
		return
	}
	if q.Escaped || q.Tags&quoteRisk != 0 {
		x.active = true
		return
	}
	if !q.Closed {
		return
	}
	v := b[q.Start:q.End]
	if q.Next < len(b) && b[q.Next] == ':' {
		x.active = argumentMemberKnownEscape(v, false) != otherMember
	} else if len(v) >= 8 {
		x.active = q.Tags&quoteCall != 0 || len(v) >= 16 && q.Tags&quoteBlank != 0 ||
			len(v) >= 14 && eqFoldASCII(trimScalar(v), "content-length")
	}
}

// The lexical cursor and the optional counts have identical input bounds.
// A negative literal projection on the same track rules out all schema
// terms. Detached views compute their own observations.
func (x *quoteIndex) scan(b []byte, large, terms, schemaPossible bool, m *[4]uint64) scalarProof {
	n := len(b)
	if x != nil {
		x.ready = true
	}
	var storage ragel.QuoteCounts
	var counts *ragel.QuoteCounts
	if large && terms && b[0] == '{' {
		counts = &storage
	}
	c := quotedRecordPlan.QuotesPrefix(b, 8192)
	for q, ok := c.Next(counts); ok; q, ok = c.Next(counts) {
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

func (x *quoteIndex) requiresArgument(b []byte) bool {
	if !x.ready {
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
