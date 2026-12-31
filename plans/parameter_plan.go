package plans

import "github.com/yaklang/minirehs/ragel"

func arguments(key, value ragel.Role) *ragel.MachinePlan {
	s := ragel.States{}
	pairs(s, "entry", key, value, false, false)
	return ragel.MustCompileMachine(ragel.MachineSpec{Start: "entry", States: s, Programs: programs()})
}
func queryFields(s ragel.States, record bool) { pairs(s, "query", QueryName, QueryValue, true, record) }
func formFields(s ragel.States)               { pairs(s, "form", FormName, FormValue, false, false) }

// Only the request-target production terminates at whitespace. Assignment
// and raw separators are identical in the two standalone encodings.
func pairs(s ragel.States, name string, key, value ragel.Role, target, record bool) {
	v := name + "-value"
	s[name] = []ragel.Edge{ragel.On("=", v, ragel.Link(key)), ragel.On("&", name, ragel.Flush()), ragel.Otherwise("", ragel.Take(key))}
	s[v] = []ragel.Edge{ragel.On("&", name, ragel.Emit(value)), ragel.Otherwise("", ragel.Take(value))}
	finish := func(state string, role, left ragel.Role, end ragel.Op) {
		if target {
			s[state] = append(s[state], targetGap(s, state, role, left, startMark(record, badRequestLine)), ragel.On("\t", "version", end, startMark(record, badRequestLine)), ragel.On("\r\n", "bad-line", end, malformed))
		} else {
			s[state] = append(s[state], ragel.AtEnd(end))
		}
	}
	finish(name, key, 0, ragel.Flush())
	finish(v, value, value, ragel.Emit(value))
}
