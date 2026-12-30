package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Below depth 12, every positive schemaTermsMatch needs one of these
// four declarations. Use the same compiled raw dictionary on both paths.
var shallowJSONEnds = quotedRecordPlan.JSONEnds(1<<termAny | 1<<termOne | 1<<termAll | 1<<termRef)

// Single, line-delimited, mixed-text and adjacent roots have separate
// framing contracts. Extensions are opt-in on explicitly declared bodies.
// The dissection API retains its original loose scalar and depth limits.
func compileJSONBody(format jsonFormat, strict, boundaries, marks bool) *ragel.JSONContainerPlan {
	s := ragel.JSONContainerSpec{
		Keys: jsonMemberText, Strings: jsonText, Scalars: jsonScalars,
		Paths: true, RecoverKeys: true, Loose: !strict, BoundariesOnly: boundaries,
		Limits:      ragel.GrammarLimits{Depth: inlineJSONDepth, Events: 64 << 20, DerivedBytes: 64 << 20},
		MaxKeyBytes: 256,
	}
	s.SingleQuotes = format&jsonSingleQuotes != 0
	if !strict {
		s.TokenSpelling = vecplan.NameSpelling()
		// Match the existing JK: sketch before the first emitted key byte.
		s.FoldedKeySeed = 0xcbf29ce484222325
		for _, c := range []byte("JK:") {
			s.FoldedKeySeed = (s.FoldedKeySeed ^ uint64(c)) * 0x100000001b3
		}
	}
	if strict {
		s.KeySpelling = vecplan.NameSpelling()
		s.Limits.Depth = screenJSONDepth
		s.CheckDelimiters = true
		s.TextMarks = marks
		s.MaxStringBytes = morpheme.MaxVerifySpanBytes
		s.BareKeys = format&jsonBareKeys != 0
		switch format &^ (jsonSingleQuotes | jsonBareKeys) {
		case jsonLines:
			s.Records = ragel.JSONLines
		case jsonInText:
			s.Records = ragel.JSONTextLines
		case jsonContainers:
			s.Records = ragel.JSONContainers
		}
	}
	p, err := ragel.CompileJSONContainer(s)
	if err != nil {
		panic(err)
	}
	return p
}

var looseJSONBody = compileJSONBody(jsonSingle, false, true, false)
var looseQuotedJSONBody = compileJSONBody(jsonSingleQuotes, false, true, false)
var screenJSONBodies = func() (plans [2][4][4]jsonWirePlan) {
	for mode := range plans {
		for ext := range plans[mode] {
			for record := range plans[mode][ext] {
				format := jsonFormat(ext)<<4 | jsonFormat(record)
				plans[mode][ext][record] = jsonWirePlan{
					plan:  compileJSONBody(format, true, mode != 0, false),
					field: compileJSONBody(format, true, mode != 0, true),
				}
			}
		}
	}
	return
}()

type jsonWirePlan struct {
	plan, field *ragel.JSONContainerPlan
}

func jsonBodyPlan(r *httpRegionBudget, format jsonFormat) jsonWirePlan {
	if r == nil || !r.screen {
		if format&jsonSingleQuotes != 0 {
			return jsonWirePlan{plan: looseQuotedJSONBody}
		}
		return jsonWirePlan{plan: looseJSONBody}
	}
	mode := 0
	if r.jsonBoundariesOnly {
		mode = 1
	}
	return screenJSONBodies[mode][(format&(jsonSingleQuotes|jsonBareKeys))>>4][format&3]
}

// nextPrefix only delegates a bounded, validated prefix. The cursor
// resumes at the first unclaimed byte, even in malformed input.
func (g *jsonGrammar) nextPrefix(cursor *jsonWireCursor, b []byte, start int, entry *httpFieldMeta, policy bool) {
	if err := cursor.AdvancePrefix(g.stringPrefix(b, start, entry, policy)); err != nil {
		panic(err)
	}
}

func (g *jsonGrammar) stringPrefix(b []byte, start int, entry *httpFieldMeta, policy bool) int {
	g.letterEscapes, g.quotedRecord, g.linkedTypes = 0, false, 0
	end := start
	switch {
	case entry != nil && policy:
		end, entry.policyList = policyListPrefix(b, start)
	case entry != nil:
		end, entry.querySeparator, entry.versionEscapes = reportURLPrefix(b, start)
	case start < len(b) && (b[start] == '{' || b[start] == '['):
		end, g.linkedTypes = g.readQuotedRecord(b, start)
		if end != start {
			g.letterEscapes = -1
		}
	}
	return end
}

// Project a committed string once. A prefix owned by another production
// cannot certify the name, decoded scalar or alphabet of the whole value.
func (g *jsonGrammar) projectString(f ragel.JSONString, full, boundaries bool, decoded []byte) {
	g.escapedScalar.n = -1
	if full && !f.Simple && !f.Surrogate && f.Status == 0 {
		g.escapedScalar.n = 0
		if f.Escaped && len(decoded) == f.Bytes && len(decoded) <= len(g.escapedScalar.data) {
			g.escapedScalar.n = copy(g.escapedScalar.data[:], decoded)
		}
	}
	g.dotQuote, g.keyEscape, g.keySurrogate = f.BeforeQuote, f.Escaped, f.Surrogate
	g.layoutEscapes = f.LayoutEscapes
	if f.Simple || f.MatchedUnits != f.UnicodeUnits {
		g.letterEscapes = -1
	} else if g.letterEscapes >= 0 {
		g.letterEscapes = f.UnicodeUnits
	}
	g.observed = 0
	if f.Closed {
		g.observed = segmentFlags(f.Tags)
		if !boundaries && !f.Escaped && full {
			g.observed |= segmentInspected
		}
	}
}

// The role dictionary contains only ASCII names. For valid escaped keys
// its byte-only interpretation can match exactly when the canonical UTF-8
// spelling is ASCII. Keep the raw span for ownership and explanations.
func (r *memberReader) projectedName(depth int, raw, decoded []byte, from int, escaped bool) {
	if !escaped {
		r.keyAtKnownEscape(depth, raw, from, false)
		return
	}
	a := &r.stack[depth]
	a.key = vecplan.MemberOther
	if len(raw) >= 2 && len(raw) <= 128 {
		name := trimScalar(decoded)
		if len(name) == 9 && name[0] == '_' && eqFoldASCII(name, "__proto__") {
			a.key = vecplan.MemberEscapedProto
		} else {
			a.key = argumentMemberCleanTrimmed(name)
		}
	}
	r.search.key(depth, raw, a.key)
	a.keyEscaped = true
	a.name = valueSpan{uint16(from), uint16(from + len(raw))}
}

// scanJSONLeaves2x already reduced this exact wire view.
func jsonContainerDifferential(raw []byte, facts jsonFieldObservation) scalarProof {
	return jsonFieldDifferential(raw, nil, &facts, nil)
}

// The HTTP dissection loop consumes the same tokens as the projections.
// The private adapter preserves its existing handoff at CloseMismatch.
type jsonWireCursor struct {
	ragel.JSONCursor
	field jsonFieldReducer
}

func (p jsonWirePlan) Read(raw []byte, parent uint64) jsonWireCursor {
	var c jsonWireCursor
	p.ReadInto(raw, parent, &c)
	return c
}

// Initialize the inline stack at its final address. Reusing the cursor
// must also detach the previous document's optional field projection.
func (p jsonWirePlan) ReadInto(raw []byte, parent uint64, c *jsonWireCursor) {
	c.field = jsonFieldReducer{}
	// Only bounded objects consume the spelling marks. Select the
	// immutable plan before the first event, including for padded input.
	if p.field != nil && len(raw) >= 7 && (len(raw) <= 512 || trimWSLUT[raw[0]] || trimWSLUT[raw[len(raw)-1]]) {
		b := trimScalar(raw)
		if len(b) >= 7 && len(b) <= 512 && b[0] == '{' {
			p.plan = p.field
			c.field = jsonFieldProjection(raw, b, true, true, true)
		}
	}
	p.plan.ReadInto(raw, parent, &c.JSONCursor)
}

func (c *jsonWireCursor) Next(e *ragel.JSONEvent) bool {
	if !c.JSONCursor.Next(e) {
		return false
	}
	if c.field.to > c.field.from && e.Kind != ragel.JSONPrefix {
		c.field.observe(&c.JSONCursor, *e)
	}
	return true
}

func (c *jsonWireCursor) CloseMismatch() jsonFieldObservation {
	return c.field.finish(c.JSONCursor.CloseMismatch())
}

// Keep the physical span with the spelling. A nested object can
// temporarily hide an array label, including a label on an outer array.
type jsonKeyReceipt struct {
	span  ragel.JSONSpan
	facts httpKeyFacts
	forms uint64
}

func (r jsonKeyReceipt) at(s ragel.JSONSpan) jsonKeyReceipt {
	if r.span == s {
		return r
	}
	return jsonKeyReceipt{}
}

func (b *httpParamBatch) commitJSONKey(f ragel.SpellingFacts, start int, name []byte, base []byte, request string) jsonKeyReceipt {
	if len(name) == 0 || !f.Present {
		return jsonKeyReceipt{}
	}
	key := committedKey(len(name), f.Classes, f.Forms, f.Hash)
	if b.regions != nil && b.regions.business != nil && len(b.regions.business.aliases) > 0 {
		b.regions.business.bindAlias(&key, LocBody, reqSliceString(base, request, name))
	}
	return jsonKeyReceipt{span: ragel.JSONSpan{Start: start, End: start + len(name)}, facts: key, forms: f.Forms}
}

// The public slot uses the raw label even when a different derived
// spelling provided the expression evidence.
func (b *httpParamBatch) addJSONValue(start int, name, value string, raw []byte, key jsonKeyReceipt, cursor *jsonWireCursor, deferred bool) {
	prev := b.current.keyFacts
	b.current.keyFacts = key.facts
	if deferred {
		b.addWholeOverflow(LocBody, name, value, raw)
	} else {
		b.addWholeValue(LocBody, name, value, raw)
	}
	if b.regions == nil {
		b.commitJSONValue(start, len(raw), deferred)
		b.commitHints(vecplan.TokenEvidence(ragel.SpellingFacts{Forms: key.forms, Present: key.facts.binding != 0}, cursor.TokenSpelling(), len(value)), deferred)
	}
	b.current.keyFacts = prev
}
