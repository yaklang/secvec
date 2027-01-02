package plans

import (
	"github.com/yaklang/minirehs/ragel"
)

const MultipartScope uint8 = 3

func multipartDelimiter() *ragel.DelimiterSpec {
	return &ragel.DelimiterSpec{
		Prefix: "--", Final: "--", Padding: " \t", LineEnd: '\n', BeforeEnd: '\r',
		Limit: 70, Continue: "part-head", End: "parts-end", EmitEmpty: true, Tag: MultipartScope,
	}
}

// All parameter actions share the outer header's cursor. Only an exact
// token on the left of '=' can bind the data separator. A quoted parameter
// or a marker in another property cannot allocate a second register.
func multipartFields(s ragel.States) {
	parameterStates(s)
	s["parts-leading"] = []ragel.Edge{ragel.Otherwise("", ragel.Delimited(Opaque)), ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Partial|ragel.Invalid))}
	s["parts-end"] = []ragel.Edge{ragel.On("\r\n \t", ""), ragel.Otherwise("opaque", ragel.Take(Opaque)), ragel.AtEnd()}
	s["part-head"] = []ragel.Edge{
		ragel.On("\r", "part-blank"), ragel.On("\n", "part-body"),
		ragel.On(": \t", "part-bad", malformed, ragel.Take(Opaque)), ragel.Otherwise("part-key", ragel.Take(PartName)),
	}
	s["part-key"] = []ragel.Edge{
		ragel.On(":", "part-before", ragel.Link(PartName)),
		ragel.On("\r", "part-eol", ragel.Flush(), malformed), ragel.On("\n", "part-head", ragel.Flush(), malformed),
		ragel.Otherwise("", ragel.Take(PartName)),
	}
	values := []ragel.Edge{ragel.On("\r", "part-eol", ragel.Emit(PartHeader)), ragel.On("\n", "part-head", ragel.Emit(PartHeader)), ragel.Otherwise("part-value", ragel.Take(PartHeader))}
	s["part-before"] = append([]ragel.Edge{ragel.On(" \t", "")}, values...)
	s["part-value"] = append([]ragel.Edge{ragel.On(" \t", "", ragel.Pad(PartHeader))}, values...)
	s["part-bad"] = []ragel.Edge{ragel.On("\n", "part-head", ragel.Flush()), ragel.Otherwise("", ragel.Take(Opaque))}
	s["part-eol"] = []ragel.Edge{ragel.On("\n", "part-head"), ragel.Otherwise("part-bad", malformed, ragel.Take(Opaque))}
	s["part-blank"] = []ragel.Edge{ragel.On("\n", "part-body"), ragel.Otherwise("part-bad", malformed, ragel.Take(Opaque))}
	s["part-body"] = []ragel.Edge{ragel.Otherwise("", ragel.Delimited(PartData)), ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Invalid|ragel.Partial))}
}

func parameterStates(s ragel.States) {
	take, emit, keep, seal := ragel.Take(HeaderValue), ragel.Emit(HeaderValue), ragel.SaveToken(), ragel.SealToken()
	normalEnd := []ragel.Edge{ragel.On("\r", "line-lf", emit), ragel.On("\n", "header", emit)}
	advance := ragel.On(";", "param-start", take)
	quote := ragel.On("\"", "param-q", take)
	rest := ragel.Otherwise("param-other", take)
	next := func(name string, edges ...ragel.Edge) {
		s[name] = append(edges, normalEnd...)
	}
	next("param-other", advance, quote, ragel.On(" \t", "", ragel.Pad(HeaderValue)), rest)
	next("param-q", ragel.On("\"", "param-other", take), ragel.On("\\", "param-backslash", take), ragel.Otherwise("", take))
	next("param-backslash", ragel.Otherwise("param-q", take))
	// Expand the fixed parameter key at declaration time. The executor only
	// sees disjoint byte classes and pre-resolved edges.
	const key = "boundary"
	state := "param-start"
	for i := range len(key) {
		to := "param-" + key[:i+1]
		edges := []ragel.Edge{ragel.On(string([]byte{key[i], key[i] - 32}), to, take), advance, quote, rest}
		if i == 0 {
			edges = append(edges, ragel.On(" \t", "", take))
		}
		next(state, edges...)
		state = to
	}
	next(state, ragel.On(" \t", "", take), ragel.On("=", "param-begin", take), advance, quote, rest)
	next("param-begin", ragel.On(" \t", "", take), ragel.On("\"", "param-string", take), ragel.On(";", "param-start", take, malformed), ragel.Otherwise("param-word", keep, take))
	next("param-string", ragel.On("\\", "param-escaped", take), ragel.On("\"", "param-after", seal, take), ragel.Otherwise("", keep, take))
	next("param-escaped", ragel.Otherwise("param-string", keep, take))
	s["param-word"] = []ragel.Edge{
		ragel.On(";", "param-start", seal, take), ragel.On(" \t", "param-after", seal, ragel.Pad(HeaderValue)),
		ragel.On("\r", "line-lf", seal, emit), ragel.On("\n", "header", seal, emit), ragel.Otherwise("", keep, take),
	}
	next("param-after", advance, ragel.On(" \t", "", ragel.Pad(HeaderValue)), ragel.Otherwise("param-other", malformed, take))
}
