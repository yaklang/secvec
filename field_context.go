package secvec

import "github.com/yaklang/minirehs/ragel"

// FieldWitness identifies one committed physical occurrence. RawStart and
// RawEnd bound the original bytes, including when the match used a derived
// view. A discontinuous identity describes an envelope.
type FieldWitness struct {
	Identity         ragel.FlowIdentity
	View             ragel.GrammarView
	RawStart, RawEnd int
}

func (f fieldOrigin) witness() FieldWitness {
	return FieldWitness{Identity: f.id, View: f.view, RawStart: f.start, RawEnd: f.end}
}

// CookieContext counts request cookies across the current message.
// DuplicateUnknown and Unresolved must not be interpreted as matches.
// First is valid only when Observed is true.
type CookieContext struct {
	Names, Duplicates, DuplicateUnknown, Anomalies int
	Fragments, Unresolved                          int
	Observed                                       bool
	First                                          FieldWitness
}

// FieldContext is evidence, not a verdict. Argument is valid only when
// ArgumentRole is nonzero. Coverage determines whether input is complete.
type FieldContext struct {
	Cookies      CookieContext
	ArgumentRole int32
	Argument     FieldWitness
}

// Context snapshots already committed evidence without advancing the
// parser. The returned values remain valid across Feed and Reset.
func (s *FieldSession) Context() FieldContext {
	p := &s.session.consumer
	c := &p.cookies
	return FieldContext{
		Cookies: CookieContext{
			Names: c.names, Duplicates: c.duplicates, DuplicateUnknown: c.unknownNames,
			Anomalies: c.anomalies, Fragments: c.fragments, Unresolved: c.unresolved,
			Observed: c.observed, First: c.origin.witness(),
		},
		ArgumentRole: p.argument.role, Argument: p.argument.origin.witness(),
	}
}

// ProjectTerminal converts the result of a standalone scalar production.
// A rejected or incomplete terminal cannot supply a model input.
func ProjectTerminal(f ragel.TerminalFacts) (PVec2x, bool) {
	t := classifyTerminal(f)
	return t.project(false), t.admitted
}

// ProtocolProjection returns copies of the compiled vector and syntax
// window for a declared literal. IDs are local to this declaration set.
// Unknown IDs do not silently produce a usable vector.
func ProtocolProjection(id int) (PVec2x, ragel.SyntaxWindow, bool) {
	e, ok := protocolEntry(id)
	if !ok {
		return PVec2x{}, ragel.SyntaxWindow{}, false
	}
	return e.prefix, e.window, true
}
