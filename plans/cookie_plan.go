package plans

import "github.com/yaklang/minirehs/ragel"

// One request header is a list of pairs. On responses, only the first
// pair is a cookie. The rest are independently scoped attributes.
func cookies(s ragel.States, reply bool) {
	next := "cookie"
	if reply {
		next = "attribute"
		cookiePair(s, next, next, AttributeName, AttributeValue)
	}
	cookiePair(s, "cookie", next, CookieName, CookieValue)
}

var malformedEnd = ragel.ReportField(ragel.Invalid | ragel.Recovered)

func cookiePair(s ragel.States, name, next string, key, value ragel.Role) {
	v, q, esc := name+"-value", name+"-quoted", name+"-escape"
	s[name] = []ragel.Edge{
		ragel.On(" \t", name),
		ragel.On(";", next, malformed),
		ragel.On("=", v, ragel.Link(key), malformed),
		ragel.On("\r", "line-lf"),
		ragel.On("\n", "header"),
		ragel.Otherwise(name+"-key", ragel.Take(key)),
	}
	s[name+"-key"] = []ragel.Edge{
		ragel.On("=", v, ragel.Link(key)),
		ragel.On(";", next, ragel.Emit(key)),
		ragel.On("\r", "line-lf", ragel.Emit(key)),
		ragel.On("\n", "header", ragel.Emit(key)),
		ragel.Otherwise("", ragel.Take(key)),
	}
	s[v] = []ragel.Edge{
		ragel.On(" \t", "", ragel.Pad(value)),
		ragel.On(";", next, ragel.Emit(value)),
		ragel.On("\r", "line-lf", ragel.Emit(value)),
		ragel.On("\n", "header", ragel.Emit(value)),
		ragel.On("\"", q, ragel.Take(value)),
		ragel.Otherwise(v+"-text", ragel.Take(value)),
	}
	// A quoted string can only begin at the start of the member.
	// A stray quote in ordinary text cannot consume the next member.
	s[v+"-text"] = []ragel.Edge{
		ragel.On(" \t", "", ragel.Pad(value)),
		ragel.On(";", next, ragel.Emit(value)),
		ragel.On("\r", "line-lf", ragel.Emit(value)),
		ragel.On("\n", "header", ragel.Emit(value)),
		ragel.Otherwise("", ragel.Take(value)),
	}
	// Quotes shield separators, never physical line endings.
	s[q] = []ragel.Edge{
		ragel.On("\\", esc, ragel.Take(value)),
		ragel.On("\"", v, ragel.Take(value)),
		ragel.On("\r", "line-lf", malformedEnd, ragel.Emit(value)),
		ragel.On("\n", "header", malformedEnd, ragel.Emit(value)),
		ragel.Otherwise("", ragel.Take(value)),
	}
	s[esc] = []ragel.Edge{
		ragel.On("\r", "line-lf", malformedEnd, ragel.Emit(value)),
		ragel.On("\n", "header", malformedEnd, ragel.Emit(value)),
		ragel.Otherwise(q, ragel.Take(value)),
	}
}
