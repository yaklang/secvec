package plans

import "github.com/yaklang/minirehs/ragel"

func headers(s ragel.States, reply, detector bool) {
	cookie := nameCookie
	if reply {
		cookie = nameSetCookie
	}
	end := endHeaders(reply, detector)
	if detector {
		s["header"] = []ragel.Edge{
			ragel.On("\r", "head-lf"),
			ragel.On("\n", "body", end...),
			ragel.On(": \t", "bad-hdr-line", malformed, ragel.Take(BadHeaderLine)),
			ragel.Otherwise("name", ragel.Take(HeaderName)),
		}
		s["bad-hdr-line"] = []ragel.Edge{
			ragel.On("\r", "bad-hdr-lf", ragel.Emit(BadHeaderLine)),
			ragel.On("\n", "header", ragel.Emit(BadHeaderLine)),
			ragel.Otherwise("", ragel.Take(BadHeaderLine)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["bad-hdr-lf"] = []ragel.Edge{
			ragel.On("\n", "header"),
			ragel.Otherwise("bad-line", malformed),
		}
	} else {
		s["header"] = []ragel.Edge{
			ragel.On("\r", "head-lf"),
			ragel.On("\n", "body", end...),
			ragel.On(": \t", "bad-line", malformed),
			ragel.Otherwise("name", ragel.Take(HeaderName)),
		}
	}
	s["name"] = []ragel.Edge{
		ragel.On(":", "value-start", ragel.Link(HeaderName),
			ragel.Jump("cookie").ForClass(cookie),
			ragel.Jump("type").ForClass(nameType),
			ragel.Jump("length").ForClass(nameLength),
			ragel.Jump("transfer").ForClass(nameTransfer),
			ragel.Mark(AmbiguousLength).If(HasLength).ForClass(nameLength|nameTransfer),
			ragel.Mark(AmbiguousLength).If(HasTransfer).ForClass(nameTransfer|nameLength),
			ragel.Mark(AmbiguousMedia).If(HasMedia).ForClass(nameType),
			ragel.Mark(HasMedia).ForClass(nameType),
			ragel.Mark(HasLength).ForClass(nameLength),
			ragel.Mark(HasTransfer).ForClass(nameTransfer)),
		ragel.On("\r", "line-lf", ragel.Flush(), malformed),
		ragel.On("\n", "header", ragel.Flush(), malformed),
		ragel.Otherwise("", ragel.Take(HeaderName)),
	}
	s["value-start"] = []ragel.Edge{
		ragel.On(" \t", ""),
		ragel.On("\r", "line-lf", ragel.Emit(HeaderValue)),
		ragel.On("\n", "header", ragel.Emit(HeaderValue)),
		ragel.Otherwise("value", ragel.Take(HeaderValue)),
	}
	s["value"] = []ragel.Edge{
		ragel.On(" \t", "", ragel.Pad(HeaderValue)),
		ragel.On("\r", "line-lf", ragel.Emit(HeaderValue)), ragel.On("\n", "header", ragel.Emit(HeaderValue)),
		ragel.Otherwise("", ragel.Take(HeaderValue)),
	}
	s["line-lf"] = []ragel.Edge{ragel.On("\n", "header"), ragel.Otherwise("bad-line", malformed)}
	s["bad-line"] = []ragel.Edge{ragel.On("\n", "header"), ragel.Otherwise("")}
	s["head-lf"] = []ragel.Edge{ragel.On("\n", "body", end...), ragel.Otherwise("bad-line", malformed)}

	// Only the media token selects a grammar. Parameters cannot activate it.
	token(s, "type", ";", []ragel.Op{
		ragel.Emit(HeaderValue),
		ragel.Mark(Form).ForClass(valueForm),
		ragel.Mark(JSON).ForClass(valueJSON),
		ragel.Mark(Multipart).ForClass(valueMultipart),
		ragel.Mark(TextPlain).ForClass(valueTextPlain),
	})
	token(s, "transfer", "", []ragel.Op{ragel.Emit(HeaderValue), ragel.Mark(Chunked).ForClass(valueChunked)})
	length(s)
}

func token(s ragel.States, state, delimiters string, finish []ragel.Op) {
	s[state] = []ragel.Edge{
		ragel.On(" \t", ""),
		ragel.On("\r", "line-lf", malformed),
		ragel.On("\n", "header", malformed),
		ragel.Otherwise(state+"-token", ragel.Take(HeaderValue)),
	}
	// Observe the token boundary without closing or shortening the field.
	prefix := append([]ragel.Op{ragel.Probe()}, finish[1:]...)
	var separator []ragel.Edge
	if delimiters != "" {
		separator = append(separator, ragel.On(delimiters, "value", append(prefix[:len(prefix):len(prefix)], ragel.Take(HeaderValue), ragel.Jump("param-start").If(Multipart))...))
	}
	prefix = append(prefix, ragel.Pad(HeaderValue))
	if delimiters != "" {
		prefix = append(prefix, ragel.Jump("param-other").If(Multipart))
	}
	s[state+"-token"] = []ragel.Edge{
		ragel.On(" \t", "value", prefix...),
		ragel.On("\r", "line-lf", finish...),
		ragel.On("\n", "header", finish...),
		ragel.Otherwise("", ragel.Take(HeaderValue)),
	}
	s[state+"-token"] = append(s[state+"-token"], separator...)
}

func length(s ragel.States) {
	const digits = "0123456789"
	bad := ragel.Mark(AmbiguousLength)
	s["length"] = []ragel.Edge{
		ragel.On(" \t", ""),
		ragel.On(digits, "digits", ragel.Take(HeaderValue), ragel.Digit(10)),
		ragel.On("\r", "line-lf", bad), ragel.On("\n", "header", bad),
		ragel.Otherwise("bad-line", bad),
	}
	s["digits"] = []ragel.Edge{
		ragel.On(digits, "", ragel.Take(HeaderValue), ragel.Digit(10)),
		ragel.On(" \t", "after-length", ragel.Emit(HeaderValue)),
		ragel.On("\r", "line-lf", ragel.Emit(HeaderValue)),
		ragel.On("\n", "header", ragel.Emit(HeaderValue)),
		ragel.Otherwise("bad-line", ragel.Flush(), bad),
	}
	s["after-length"] = []ragel.Edge{
		ragel.On(" \t", ""), ragel.On("\r", "line-lf"), ragel.On("\n", "header"),
		ragel.Otherwise("bad-line", bad),
	}
}
