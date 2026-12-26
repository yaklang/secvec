package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
)

// Single, line-delimited, mixed-text and adjacent roots have separate
// framing contracts. Extensions are opt-in on explicitly declared bodies.
// The dissection API retains its original loose scalar and depth limits.
func compileJSONBody(format jsonFormat, strict, boundaries bool) *ragel.JSONContainerPlan {
	s := ragel.JSONContainerSpec{
		Keys: jsonMemberText, Strings: jsonText, Scalars: jsonScalars,
		Paths: true, RecoverKeys: true, Loose: !strict, BoundariesOnly: boundaries,
		Limits:      ragel.GrammarLimits{Depth: inlineJSONDepth, Events: 64 << 20, DerivedBytes: 64 << 20},
		MaxKeyBytes: 256,
	}
	s.SingleQuotes = format&jsonSingleQuotes != 0
	if !strict {
		// Match the existing JK: sketch before the first emitted key byte.
		s.FoldedKeySeed = 0xcbf29ce484222325
		for _, c := range []byte("JK:") {
			s.FoldedKeySeed = (s.FoldedKeySeed ^ uint64(c)) * 0x100000001b3
		}
	}
	if strict {
		s.Limits.Depth = screenJSONDepth
		s.CheckDelimiters = true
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

var looseJSONBody = compileJSONBody(jsonSingle, false, true)
var looseQuotedJSONBody = compileJSONBody(jsonSingleQuotes, false, true)
var screenJSONBodies = func() (plans [2][4][4]*ragel.JSONContainerPlan) {
	for mode := range plans {
		for ext := range plans[mode] {
			for record := range plans[mode][ext] {
				plans[mode][ext][record] = compileJSONBody(jsonFormat(ext)<<4|jsonFormat(record), true, mode != 0)
			}
		}
	}
	return
}()

func jsonBodyPlan(r *httpRegionBudget, format jsonFormat) *ragel.JSONContainerPlan {
	if r == nil || !r.screen {
		if format&jsonSingleQuotes != 0 {
			return looseQuotedJSONBody
		}
		return looseJSONBody
	}
	mode := 0
	if r.jsonBoundariesOnly {
		mode = 1
	}
	return screenJSONBodies[mode][(format&(jsonSingleQuotes|jsonBareKeys))>>4][format&3]
}

// nextPrefix only delegates a bounded, validated prefix. The cursor
// resumes at the first unclaimed byte, even in malformed input.
func (g *jsonGrammar) nextPrefix(cursor *ragel.JSONCursor, b []byte, start int, entry *httpFieldMeta, policy bool) {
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
	a.key = otherMember
	if len(raw) >= 2 && len(raw) <= 128 {
		name := trimScalar(decoded)
		if len(name) == 9 && name[0] == '_' && eqFoldASCII(name, "__proto__") {
			a.key = escapedProtoMember
		} else {
			a.key = argumentMemberCleanTrimmed(name)
		}
	}
	r.search.key(depth, raw, a.key)
	a.keyEscaped = true
	a.name = valueSpan{uint16(from), uint16(from + len(raw))}
}

// Preserve the scalar policy's precedence. Only the object window
// eligible for its closing-delimiter proof needs an alternate dispatch.
// All other inputs use the shared policy unchanged. The wire offset of
// the first mismatch is already known, including for a damaged document.
func jsonContainerDifferential(raw []byte, close ragel.JSONCloseMismatch) scalarProof {
	b := trimScalar(raw)
	if len(b) < 10 || len(b) > 320 || b[0] != '{' || b[1] != '"' || operandStarts(b, "{\"／／") {
		return jsonParserDifferential(b, true)
	}
	if p := json5SingleQuotedProof(b); p.family != "" {
		return p
	}
	if p := jsonControlOrNumberDifferential(b); p.family != "" {
		return p
	}
	if p := jsonCommentOrTrailingDifferential(b); p.family != "" {
		return p
	}
	if jsonMismatchedClose(close, cap(raw)-cap(b)+len(b)) {
		return scalarProof{ClassJSONParser, "mismatched_delimiter"}
	}
	return scalarProof{}
}

func jsonMismatchedClose(close ragel.JSONCloseMismatch, end int) bool {
	return close.Found != 0 && close.MaxDepth < 32 && (close.Expected == 0 || close.Start >= end-3)
}
