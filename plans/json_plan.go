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

var jsonLiteral = sync.OnceValue(func() *ragel.ASCIIClassifier {
	p, err := ragel.CompileASCIIClassifier([]string{"true|false|null|-?(0|[1-9][0-9]*)([.][0-9]+)?([eE][+-]?[0-9]+)?"}, 64)
	if err != nil {
		panic(err)
	}
	return p
})

// A continuation, not a second cursor over a closed body, holds the
// return state of each array and object. String delimiters are external
// to the field. Escape spellings go to the child program unchanged.
func jsonFields(s ragel.States) {
	obj := ragel.Leave(JSONObjectScope, "json-done")
	arr := ragel.Leave(JSONArrayScope, "json-done")
	ws := ragel.On(jsonWS, "")
	name := ragel.On("\"", "json-name")
	bad := ragel.Otherwise("json-recover", malformed, ragel.Take(Opaque))
	s["json-object"] = []ragel.Edge{ws, name, ragel.On("}", "", obj), bad}
	s["json-key"] = []ragel.Edge{ws, name, ragel.On("}", "", malformed, obj), bad}
	s["json-colon"] = []ragel.Edge{ws, ragel.On(":", "json-obj-value"), bad}
	s["json-after-object"] = []ragel.Edge{ws, ragel.On(",", "json-key"), ragel.On("}", "", obj), bad}
	s["json-after-array"] = []ragel.Edge{ws, ragel.On(",", "json-arr-value"), ragel.On("]", "", arr), bad}
	s["json-done"] = []ragel.Edge{ws, ragel.Otherwise("opaque", malformed, ragel.Take(Opaque)), ragel.AtEnd()}
	s["json-recover"] = []ragel.Edge{
		ragel.On("}", "", ragel.Flush(), obj), ragel.On("]", "", ragel.Flush(), arr),
		ragel.On(",", "json-key", ragel.Flush()),
		ragel.Otherwise("", ragel.Take(Opaque)), ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Invalid))}
	quoted := func(start, next string, role ragel.Role) {
		s[start] = []ragel.Edge{ragel.On("\"", next, ragel.Emit(role)), ragel.On("\\", start+"-esc", ragel.Take(role)), ragel.Otherwise("", ragel.Take(role)), ragel.AtEnd(ragel.Report(ragel.Partial), ragel.RecoverScope())}
		s[start+"-esc"] = []ragel.Edge{ragel.Otherwise(start, ragel.Take(role)), ragel.AtEnd(ragel.Report(ragel.Partial), ragel.RecoverScope())}
	}
	quoted("json-name", "json-colon", JSONName)
	for _, v := range []struct{ state, after, comma string }{
		{"json-root", "json-done", "json-recover"},
		{"json-obj-value", "json-after-object", "json-key"},
		{"json-arr-value", "json-after-array", "json-arr-value"},
	} {
		str, literal := v.state+"-string", v.state+"-atom"
		quoted(str, v.after, JSONString)
		valueStart := func(closeArray ragel.Edge) []ragel.Edge {
			return []ragel.Edge{
				ws,
				ragel.On("{", "json-object", ragel.Enter(JSONObjectScope, v.after, "opaque")),
				ragel.On("[", "json-array", ragel.Enter(JSONArrayScope, v.after, "opaque")),
				ragel.On("\"", str),
				ragel.On("}", "", malformed, obj), closeArray,
				ragel.On(",", v.comma, malformed),
				ragel.Otherwise(literal, ragel.Take(JSONLiteral)),
			}
		}
		s[v.state] = valueStart(ragel.On("]", "", malformed, arr))
		if v.state == "json-arr-value" {
			s["json-array"] = valueStart(ragel.On("]", "", arr))
		}
		end := ragel.Emit(JSONLiteral)
		more := []ragel.Op{end}
		if v.state == "json-root" {
			more = append(more, malformed)
		}
		s[literal] = []ragel.Edge{
			ragel.On(jsonWS, v.after, end), ragel.On(",", v.comma, more...),
			ragel.On("}", "", end, obj), ragel.On("]", "", end, arr),
			ragel.Otherwise("", ragel.Take(JSONLiteral)), ragel.AtEnd(end),
		}
	}

}
