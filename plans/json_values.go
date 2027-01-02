package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const InlineJSONDepth = 32

// JSONValues, JSONKeys and JSONNumbers are immutable. Container readers
// reuse the same declarations as standalone token readers.
var (
	jsonText       = compileTextToken(nil)
	jsonMemberText = compileTextToken(vecplan.JSONNames())
)

func JSONValues() *ragel.JSONStringPlan  { return jsonText }
func JSONKeys() *ragel.JSONStringPlan    { return jsonMemberText }
func JSONNumbers() *ragel.JSONScalarPlan { return jsonScalars }

func compileTextToken(names *ragel.NamePlan) *ragel.JSONStringPlan {
	spec := ragel.JSONStringSpec{
		Names: names, RawTags: vecplan.Alphabet(), BeforeEscapedQuote: "..",
		MatchUnit: func(v uint16) bool { return byte(v) >= 0x80 && ragel.LetterUnit(v) },
	}
	if names != nil {
		spec.Spelling = vecplan.JSONSpelling()
	}
	p, err := ragel.CompileJSONStrings(spec)
	if err != nil {
		panic(err)
	}
	return p
}

// JSONInterior locates one permissive quoted fragment. The view borrows
// b and retains exact escape spellings. No claim of syntactic validity is made.
func JSONInterior(b []byte, quote int) ([]byte, int) {
	if quote < 0 || quote >= len(b) {
		return nil, quote
	}
	start := quote + 1
	var token ragel.JSONString
	jsonText.BoundariesInto(b[start:], nil, &token)
	end := start + token.End
	if token.Closed {
		return b[start:end], end + 1
	}
	return b[start:end], end
}

// JSONStringResult holds committed facts only, with positions in the
// original input. No member state survives across calls.
type JSONStringResult struct {
	vecplan.JSONTextFacts
	Start, End, Next          int
	Bad, Closed, QuotedRecord bool
	LinkedTypes               uint8
	Scalar                    [ragel.ShortSpellingBytes]byte
}

// ReadJSONValue projects an isolated double-quoted value. After an
// embedded record the string cursor resumes at its first unclaimed byte.
func ReadJSONValue(b []byte, quote int, boundaries bool) (v JSONStringResult) {
	if quote < 0 || quote >= len(b) || b[quote] != '"' {
		v.Bad = true
		return
	}
	v.Start = quote + 1
	start, count, record := QuotedPrefix(b, v.Start)
	v.LinkedTypes, v.QuotedRecord = count, record
	var f ragel.JSONString
	var dst []byte
	if start == v.Start {
		dst = v.Scalar[:]
	}
	if boundaries {
		jsonText.BoundariesInto(b[start:], dst, &f)
	} else {
		jsonText.ReadInto(b[start:], dst, &f, nil)
	}
	v.End = start + f.End
	v.Next = v.End
	v.Closed = f.Closed
	if f.Closed {
		v.Next++
	}
	v.Bad = f.Status&ragel.Invalid != 0
	full := start == v.Start
	v.JSONTextFacts = vecplan.ProjectJSONText(f, full, boundaries, min(len(dst), f.Bytes), !full)
	return
}

// JSONMember is a detached single-key projection. The owner retains an
// exact decoded spelling only if its bounded buffer was sufficient.
type JSONMember struct {
	Facts            ragel.JSONString
	Spelling         ragel.JSONSpelling
	Start, End, Next int
	Projected, Bad   bool
	data             [256]byte
}

func (m *JSONMember) Read(b []byte, quote int, state ragel.JSONState) {
	*m = JSONMember{}
	if !state.WantsKey() || quote < 0 || quote >= len(b) || b[quote] != '"' {
		m.Bad = true
		return
	}
	m.Start = quote + 1
	jsonMemberText.ReadInto(b[m.Start:], m.data[:], &m.Facts, &m.Spelling)
	f := &m.Facts
	m.End = m.Start + f.End
	m.Next = m.End
	if f.Closed {
		m.Next++
	}
	m.Bad = f.Status&ragel.Invalid != 0
	m.Projected = f.Closed && !m.Bad && (!f.Escaped || f.Status&ragel.Overflow == 0)
}

func (m *JSONMember) Decoded() []byte {
	if !m.Projected || m.Facts.Bytes < 0 || m.Facts.Bytes > len(m.data) {
		return nil
	}
	return m.data[:m.Facts.Bytes:m.Facts.Bytes]
}

// One compiled projection serves wire fields and embedded records. An
// exhausted decimal cannot prove an exact relation. Its complete source
// spelling and valid JSON structure remain available to the caller.
var jsonScalars = func() *ragel.JSONScalarPlan {
	p, err := ragel.CompileJSONScalars(ragel.JSONScalarSpec{})
	if err != nil {
		panic(err)
	}
	return p
}()

var quotedJSONBody = func() *ragel.JSONContainerPlan {
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
		Records: ragel.JSONQuotedRecord, Scalars: jsonScalars,
		Limits: ragel.GrammarLimits{Depth: InlineJSONDepth, Events: 64 << 20},
	})
	if err != nil {
		panic(err)
	}
	plan, err := p.WithQuotedForms(vecplan.JSONMetadataKeys(), vecplan.JSONMetadataValues())
	if err != nil {
		panic(err)
	}
	return plan
}()

var jsonLead = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{Patterns: []ragel.BytePattern{{ID: 0, Text: `{\"`}, {ID: 0, Text: `[{\"`}}})
	if err != nil {
		panic(err)
	}
	return p
}()

func QuotedRecordStart(b []byte) bool { return jsonLead.MatchPrefix(b) != 0 }

// QuotedPrefix returns the resume offset, linked type count and whether
// a record separator committed. Rejection discards only its own evidence.
// Both metadata roles come from the active token's compiled DFA.
func QuotedPrefix(b []byte, start int) (int, uint8, bool) {
	seen := false
	if start < 0 || start > len(b) {
		return start, 0, false
	}
	if !QuotedRecordStart(b[start:]) {
		return start, 0, seen
	}
	var reader ragel.JSONContainerReader
	_ = reader.Reset(quotedJSONBody, start)
	var event ragel.JSONEvent
	var scopes [InlineJSONDepth]struct{ keys, pending byte }
	var n, unresolved, key byte
	i := start
	for {
		used, ok, _ := reader.Next(b[i:], true, &event)
		i += used
		if !ok {
			return i, 0, seen
		}
		if event.Kind == ragel.JSONFragment {
			return event.Start, 0, seen
		}
		if event.Status&ragel.Invalid != 0 {
			if event.Kind == ragel.JSONKey || event.Kind == ragel.JSONStringValue {
				if text := reader.Text(); !text.Closed || text.Status&ragel.Invalid != 0 {
					return reader.QuotedPrefixEnd(), 0, seen
				}
			}
			switch event.Kind {
			case ragel.JSONClose:
				// A matching delimiter is consumed even when the
				// preceding member was incomplete.
				if key != 0 || event.Depth == 0 || event.Array != (event.First == ']') {
					return event.Start, 0, seen
				}
			case ragel.JSONScalarValue:
				if reader.Scalar().Kind != ragel.JSONNumber {
					return event.Start, 0, seen
				}
			}
			return i, 0, seen
		}
		switch event.Kind {
		case ragel.JSONColon:
			seen = true
		case ragel.JSONOpen:
			if event.Depth >= len(scopes) || key != 0 {
				return event.Start, 0, seen
			}
			scope := &scopes[event.Depth]
			scope.keys, scope.pending = 0, unresolved
		case ragel.JSONClose:
			if key != 0 || event.Depth == 0 {
				return event.Start, 0, seen
			}
			scope := scopes[event.Depth-1]
			if scope.keys&vecplan.JSONContextKey != 0 {
				unresolved = scope.pending
			}
			if event.Depth == 1 {
				if i == len(b) || b[i] != '"' || unresolved != 0 {
					return i, 0, seen
				}
				return i, n, seen
			}
		case ragel.JSONKey:
			forms, committed := reader.QuotedForms()
			if !committed {
				return i, 0, seen
			}
			key = uint8(forms)
			scope := &scopes[event.Depth-1]
			if scope.keys&key != 0 {
				return i, 0, seen
			}
			scope.keys |= key
		case ragel.JSONStringValue:
			text := reader.Text()
			forms, committed := reader.QuotedForms()
			if !committed {
				return i, 0, seen
			}
			payload := vecplan.JSONValueForms(forms)
			switch key {
			case vecplan.JSONContextKey:
				if !payload.Context(text.End - text.Start) {
					return i, 0, seen
				}
			case vecplan.JSONTypeKey:
				if n == 255 || !payload.Type() {
					return i, 0, seen
				}
				n++
				unresolved++
			}
			key = 0
		case ragel.JSONScalarValue:
			if key != 0 {
				return event.Start, 0, seen
			}
		}
	}
}
