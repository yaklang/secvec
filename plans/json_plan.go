package plans

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

const (
	JSONObjectScope uint8 = iota + 1
	JSONArrayScope
	jsonWS = " \n\t\r"
)

// An unescaped token does not acquire double-quote escape semantics.
const (
	SingleName ragel.Role = PartExtendedName + 1 + iota
	SingleText
)

var jsonLiteral = sync.OnceValue(func() *ragel.ASCIIClassifier {
	p, err := ragel.CompileASCIIClassifier([]string{"true|false|null|-?(0|[1-9][0-9]*)([.][0-9]+)?([eE][+-]?[0-9]+)?"}, 64)
	if err != nil {
		panic(err)
	}
	return p
})

// Event slots are local to the message declaration.
const (
	NextDocument uint8 = iota
	BareName
	SingleToken
)

// DocumentOptions declares endpoint permissions before the first symbol.
// The controlling media token must still request the corresponding grammar.
func DocumentOptions(c *ragel.FlowCursor, containers, bare, single bool) error {
	var opt uint64
	if containers {
		opt |= sequenceDocuments
	}
	if bare {
		opt |= allowBareNames
	}
	if single {
		opt |= allowQuotedTokens
	}
	return c.ConfigureOptions(opt)
}

// Closing delimiters return to the parent continuation. Only an outer
// container may continue directly into another container, and only under
// the endpoint's explicit contract. A scalar root never gains that right.
func jsonFields(s ragel.States) {
	const (
		initial  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
		ordinary = initial + "0123456789"
	)
	obj := ragel.Leave(JSONObjectScope, "json-done")
	arr := ragel.Leave(JSONArrayScope, "json-done")
	ws := ragel.On(jsonWS, "")
	bad := ragel.Otherwise("json-recover", malformed, ragel.Mark(InvalidDocument), ragel.Take(Opaque))
	single := func(to string) ragel.Edge {
		return ragel.On("'", to, ragel.CountEvent(SingleToken).If(acceptSingle), malformed.Unless(acceptSingle), ragel.Mark(InvalidDocument).Unless(acceptSingle))
	}
	keys := func(close ragel.Edge) []ragel.Edge {
		return []ragel.Edge{ws, ragel.On("\"", "json-name"), single("json-single-name"),
			ragel.On(initial, "json-identifier", ragel.CountEvent(BareName).If(acceptBare), malformed.Unless(acceptBare), ragel.Mark(InvalidDocument).Unless(acceptBare), ragel.Take(JSONName)),
			close, bad}
	}
	s["json-object"] = keys(ragel.On("}", "", obj))
	s["json-key"] = keys(ragel.On("}", "", malformed, ragel.Mark(InvalidDocument), obj))
	s["json-identifier"] = []ragel.Edge{ragel.On(ordinary, "", ragel.Take(JSONName)),
		ragel.On(jsonWS, "json-colon", ragel.Emit(JSONName)), ragel.On(":", "json-obj-value", ragel.Emit(JSONName)),
		ragel.Otherwise("json-recover", ragel.ReportField(ragel.Invalid), ragel.Flush(), ragel.Mark(InvalidDocument), ragel.Take(Opaque))}
	s["json-colon"] = []ragel.Edge{ws, ragel.On(":", "json-obj-value"), bad}
	s["json-after-object"] = []ragel.Edge{ws, ragel.On(",", "json-key"), ragel.On("}", "", obj), bad}
	s["json-after-array"] = []ragel.Edge{ws, ragel.On(",", "json-arr-value"), ragel.On("]", "", arr), bad}
	s["json-recover"] = []ragel.Edge{
		ragel.On("}", "", ragel.Flush(), obj), ragel.On("]", "", ragel.Flush(), arr),
		ragel.On(",", "json-key", ragel.Flush()), ragel.Otherwise("", ragel.Take(Opaque)),
		ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Invalid))}
	jsonTerminals(s)
	jsonDeep(s)
	quoted := func(start, next string, role ragel.Role) {
		s[start] = []ragel.Edge{ragel.On("\"", next, ragel.Emit(role)), ragel.On("\\", start+"-esc", ragel.Take(role)), ragel.Otherwise("", ragel.Take(role)), ragel.AtEnd(ragel.Report(ragel.Partial), ragel.RecoverScope())}
		s[start+"-esc"] = []ragel.Edge{ragel.Otherwise(start, ragel.Take(role)), ragel.AtEnd(ragel.Report(ragel.Partial), ragel.RecoverScope())}
	}
	quoted("json-name", "json-colon", JSONName)
	jsonSingle(s, "json-single-name", "json-colon", SingleName)
	for _, v := range []struct{ state, after, comma string }{
		{"json-root", "json-done", "json-recover"}, {"json-line", "json-done", "json-recover"},
		{"json-obj-value", "json-after-object", "json-key"}, {"json-arr-value", "json-after-array", "json-arr-value"},
	} {
		root := v.after == "json-done"
		str, literal := v.state+"-string", v.state+"-atom"
		next := v.after
		if root {
			next = "json-scalar-end"
		} else {
			jsonSingle(s, str+"-single", next, SingleText)
		}
		quoted(str, next, JSONString)
		valueStart := func(closeArray ragel.Edge) []ragel.Edge {
			edges := []ragel.Edge{ws,
				ragel.On("{", "json-object", ragel.EnterCounting(JSONObjectScope, v.after, "json-depth")),
				ragel.On("[", "json-array", ragel.EnterCounting(JSONArrayScope, v.after, "json-depth")),
				ragel.On("\"", str),
				ragel.On("}", "", malformed, ragel.Mark(InvalidDocument), obj), closeArray,
				ragel.On(",", v.comma, malformed, ragel.Mark(InvalidDocument))}
			if !root {
				edges = append(edges, single(str+"-single"))
			}
			if v.state == "json-line" {
				edges = append(edges, ragel.AtEnd())
			}
			return append(edges, ragel.Otherwise(literal, ragel.Take(JSONLiteral)))
		}
		s[v.state] = valueStart(ragel.On("]", "", malformed, ragel.Mark(InvalidDocument), arr))
		if v.state == "json-arr-value" {
			s["json-array"] = valueStart(ragel.On("]", "", arr))
		}
		end := ragel.Emit(JSONLiteral)
		more := []ragel.Op{end}
		if root {
			more = append(more, malformed, ragel.Mark(InvalidDocument))
		}
		lf := ragel.On("\n", next, end)
		if root {
			lf = ragel.On("\n", next, end, ragel.Jump("json-line").If(lineJSON))
		}
		s[literal] = []ragel.Edge{
			ragel.On(" \t\r", next, end), lf,
			ragel.On(",", v.comma, more...), ragel.On("}", "", end, obj), ragel.On("]", "", end, arr),
			ragel.Otherwise("", ragel.Take(JSONLiteral)), ragel.AtEnd(end)}
	}
}

// Only unescaped, properly closed UTF-8 text is admitted to this opt-in
// carrier. U+2028 and U+2029 cannot be confused with ordinary whitespace.
func jsonSingle(s ragel.States, start, next string, role ragel.Role) {
	bad := ragel.Mark(InvalidDocument)
	close := ragel.On("'", next, ragel.Emit(role))
	more := ragel.Otherwise(start, ragel.Take(role))
	s[start] = []ragel.Edge{close, ragel.On("\\", start+"-escape", bad, malformed, ragel.Take(role)),
		ragel.On("\xe2", start+"-sep", ragel.Take(role)), more}
	s[start+"-escape"] = []ragel.Edge{more}
	s[start+"-sep"] = []ragel.Edge{close, ragel.On("\x80", start+"-endsep", ragel.Take(role)), more}
	s[start+"-endsep"] = []ragel.Edge{close, ragel.On("\xa8\xa9", start, bad, malformed, ragel.Take(role)), more}
}

func jsonTerminals(s ragel.States) {
	next := func(b, to string, k uint8) ragel.Edge {
		return ragel.On(b, "opaque",
			ragel.Take(Opaque).Unless(acceptSequence), malformed.Unless(acceptSequence), ragel.Mark(InvalidDocument).Unless(acceptSequence),
			ragel.CountEvent(NextDocument).If(acceptSequence), ragel.Jump(to).If(acceptSequence),
			ragel.EnterCounting(k, "json-done", "json-depth").If(acceptSequence))
	}
	s["json-scalar-end"] = []ragel.Edge{ragel.On(" \r\t", ""), ragel.On("\n", "", ragel.Jump("json-line").If(lineJSON)),
		ragel.Otherwise("opaque", malformed, ragel.Mark(InvalidDocument), ragel.Take(Opaque)), ragel.AtEnd()}
	s["json-done"] = append([]ragel.Edge{next("{", "json-object", JSONObjectScope), next("[", "json-array", JSONArrayScope)}, s["json-scalar-end"]...)
}

// The depth limit leaves parent frames intact. Stop binding inner keys
// and keep only balance, string boundaries and the opaque text lane.
func jsonDeep(s ragel.States) {
	s["json-depth"] = []ragel.Edge{
		ragel.On("{[", "", ragel.EnterCounting(JSONObjectScope, "json-depth", "json-depth"), ragel.Take(Opaque)),
		ragel.On("}]", "", ragel.Flush(), ragel.Leave(JSONObjectScope, "json-recover")),
		ragel.On("\"", "json-depth-quote", ragel.Take(Opaque)),
		ragel.On("'", "", ragel.Jump("json-depth-single").If(acceptSingle), ragel.Take(Opaque)),
		ragel.Otherwise("", ragel.Take(Opaque)),
		ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Partial))}
	s["json-depth-single"] = []ragel.Edge{
		ragel.On("'", "json-depth", ragel.Take(Opaque)),
		ragel.On("\\", "json-depth-single-escape", ragel.Take(Opaque)),
		ragel.Otherwise("", ragel.Take(Opaque))}
	s["json-depth-single-escape"] = []ragel.Edge{ragel.Otherwise("json-depth-single", ragel.Take(Opaque))}
	s["json-depth-quote"] = []ragel.Edge{ragel.On("\"", "json-depth", ragel.Take(Opaque)), ragel.On("\\", "json-depth-escape", ragel.Take(Opaque)), ragel.Otherwise("", ragel.Take(Opaque))}
	s["json-depth-escape"] = []ragel.Edge{ragel.Otherwise("json-depth-quote", ragel.Take(Opaque))}
}
