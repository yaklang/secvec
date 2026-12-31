package plans

import "github.com/yaklang/minirehs/ragel"

func headers(s ragel.States, reply, isolated, parameters bool) {
	bearer := "value-start"
	if parameters {
		bearer = credentialOperand(s)
	}
	cookie := nameCookie
	if reply {
		cookie = nameSetCookie
	}
	end := endHeaders(reply, isolated)
	s["header"] = []ragel.Edge{
		ragel.On("\r", "head-lf"),
		ragel.On("\n", "body", end...),
		ragel.On(": \t", "bad-line", ragel.Mark(MalformedName), malformed),
		ragel.On(fieldNameBytes, "name", ragel.Take(HeaderName)), ragel.Otherwise("name", ragel.Mark(MalformedName), ragel.Take(HeaderName)),
	}
	s["name"] = []ragel.Edge{
		ragel.On(":", "value-start", ragel.Link(HeaderName),
			ragel.Jump("cookie").ForClass(cookie),
			ragel.Jump(bearer).ForClass(nameCredential),
			ragel.Jump("type").ForClass(nameType),
			ragel.Jump("length").ForClass(nameLength),
			ragel.Jump("transfer").ForClass(nameTransfer),
			ragel.Jump("encoding-head").ForClass(nameEncoding),
			ragel.Mark(EncodingConflict).If(HasEncoding).ForClass(nameEncoding),
			ragel.Mark(HasEncoding).ForClass(nameEncoding),
			ragel.Mark(RepeatedLength).If(HasLength).ForClass(nameLength),
			ragel.Mark(AmbiguousLength).If(HasLength).ForClass(nameLength|nameTransfer),
			ragel.Mark(AmbiguousLength).If(HasTransfer).ForClass(nameTransfer|nameLength),
			ragel.Mark(AmbiguousMedia).If(HasMedia).ForClass(nameType),
			ragel.Mark(HasMedia).ForClass(nameType),
			ragel.Mark(HasLength).ForClass(nameLength),
			ragel.Mark(HasTransfer).ForClass(nameTransfer)),
		ragel.On("\r", "line-lf", ragel.Flush(), malformed),
		ragel.On("\n", "header", ragel.Flush(), malformed),
		ragel.On(fieldNameBytes, "", ragel.Take(HeaderName)), ragel.Otherwise("", ragel.Mark(MalformedName), ragel.Take(HeaderName)),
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
		ragel.Mark(JSON).ForClass(valueJSON), ragel.Mark(plainJSON).ForClass(valuePlainJSON),
		ragel.Mark(lineJSON).ForClass(valueJSONLines), ragel.Mark(MarkupEntity).ForClass(valueXML),
		ragel.Mark(Multipart).ForClass(valueMultipart), ragel.Mark(RequiresLabel).ForClass(valueFormSections),
	})
	// Continue a malformed list on the same cursor. Its last media
	// token can still choose a recovery production; the conflict survives.
	s["type-token"] = append([]ragel.Edge{ragel.On(",", "media-next", ragel.Mark(partMalformed), ragel.Take(HeaderValue))}, s["type-token"]...)
	mediaList(s)
	token(s, "transfer", "", []ragel.Op{ragel.Emit(HeaderValue), ragel.Mark(Chunked).ForClass(valueChunked)})
	done := []ragel.Op{ragel.Emit(HeaderValue), ragel.Mark(EncodingGzip).ForClass(valueGzip), ragel.Mark(EncodingDeflate).ForClass(valueDeflate), ragel.Mark(EncodingIdentity).ForClass(valueIdentity)}
	s["encoding-head"] = []ragel.Edge{
		ragel.On(" \t", ""), ragel.On("\r", "line-lf", done...), ragel.On("\n", "header", done...),
		ragel.Otherwise("encoding", ragel.Take(HeaderValue)),
	}
	s["encoding"] = []ragel.Edge{
		ragel.On(" \t", "", ragel.Pad(HeaderValue)),
		ragel.On("\r", "line-lf", done...), ragel.On("\n", "header", done...),
		ragel.Otherwise("", ragel.Take(HeaderValue)),
	}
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
		ragel.On("\r", "line-lf", ragel.Emit(HeaderValue), bad), ragel.On("\n", "header", ragel.Emit(HeaderValue), bad),
		ragel.Otherwise("value", ragel.Take(HeaderValue), bad),
	}
	s["digits"] = []ragel.Edge{
		ragel.On(digits, "", ragel.Take(HeaderValue), ragel.Digit(10)),
		ragel.On(" \t", "after-length", ragel.Pad(HeaderValue)),
		ragel.On("\r", "line-lf", ragel.Emit(HeaderValue)),
		ragel.On("\n", "header", ragel.Emit(HeaderValue)),
		ragel.Otherwise("value", ragel.Take(HeaderValue), bad),
	}
	s["after-length"] = []ragel.Edge{
		ragel.On(" \t", "", ragel.Pad(HeaderValue)), ragel.On("\r", "line-lf", ragel.Emit(HeaderValue)), ragel.On("\n", "header", ragel.Emit(HeaderValue)),
		ragel.Otherwise("value", ragel.Take(HeaderValue), bad),
	}
}

func mediaList(s ragel.States) {
	const token = "multipart/"
	from := "media-next"
	for i := range len(token) {
		next := "media-next-" + token[:i+1]
		sym := string(token[i])
		if token[i] >= 'a' && token[i] <= 'z' {
			sym += string(token[i] - 32)
		}
		var ready []ragel.Op
		if i == len(token)-1 {
			next = "param-other"
			ready = append(ready, ragel.Mark(Multipart))
		}
		if i == 0 {
			s[from] = append(s[from], ragel.On(" \t", "", ragel.Take(HeaderValue)))
		}
		s[from] = append(s[from], ragel.On(sym, next, append(ready, ragel.Take(HeaderValue))...), ragel.On("\r", "line-lf", ragel.Emit(HeaderValue)), ragel.On("\n", "header", ragel.Emit(HeaderValue)), ragel.Otherwise("value", ragel.Take(HeaderValue)))
		from = next
	}
}
