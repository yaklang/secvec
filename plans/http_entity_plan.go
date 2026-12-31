package plans

import "github.com/yaklang/minirehs/ragel"

// Selection runs on the blank line, after committing all controlling
// headers. A conflict cannot authorize a parameter decoder.
func endHeaders(reply, isolated bool) []ragel.Op {
	ops := []ragel.Op{
		ragel.Mark(AmbiguousLength).If(HasTransfer).Unless(Chunked),
		malformed.If(AmbiguousLength),
		malformed.If(AmbiguousMedia),
		ragel.Forget(Form | JSON | Multipart | plainJSON | lineJSON).If(AmbiguousMedia),
		ragel.Mark(acceptSequence).If(plainJSON | sequenceDocuments),
		ragel.Mark(acceptSingle).If(plainJSON | allowQuotedTokens),
		ragel.Mark(acceptBare).If(plainJSON | allowBareNames),
		ragel.Stop().If(NoBody),
		ragel.OpenExtent(),
		ragel.Jump("chunk-size").If(Chunked).Unless(AmbiguousLength),
	}
	if !reply && !isolated {
		ops = append(ops, ragel.Stop().Unless(HasLength|HasTransfer))
	}
	if reply {
		ops = append(ops, ragel.BeginEnvelope())
	} else {
		ops = append(ops, ragel.BeginEnvelope().If(JSON).Unless(Chunked|AmbiguousLength), ragel.BeginEnvelope().If(Multipart).Unless(Chunked|AmbiguousLength))
	}
	ops = append(ops, ragel.Jump("parts-leading").If(Multipart).Unless(Chunked|AmbiguousLength))
	ops = append(ops, ragel.Jump("json-root").If(JSON).Unless(Chunked|AmbiguousLength))
	if !reply {
		ops = append(ops,
			ragel.Jump("form").If(Form).Unless(Chunked|AmbiguousLength))
	}
	return append(ops, ragel.Bound().If(HasLength).Unless(AmbiguousLength))
}

func entity(s ragel.States, reply bool) {
	jsonFields(s)
	s["body"] = []ragel.Edge{ragel.Otherwise("", ragel.Take(Body)), ragel.AtEnd(ragel.Flush())}
	const hex = "0123456789abcdefABCDEF"
	bad := ragel.Otherwise("broken", ragel.Mark(InvalidSegment), ragel.Flush(), malformed)
	s["broken"] = []ragel.Edge{ragel.On("\n", "opaque"), ragel.Otherwise(""), ragel.AtEnd(ragel.Flush())}
	s["opaque"] = []ragel.Edge{ragel.Otherwise("", ragel.Take(Opaque)), ragel.AtEnd(ragel.Flush())}
	s["chunk-size"] = []ragel.Edge{ragel.On(hex, "chunk-digits", ragel.Digit(16)), bad}
	s["chunk-digits"] = []ragel.Edge{
		ragel.On(hex, "", ragel.Digit(16)), ragel.On(";", "extension"), ragel.On("\r", "chunk-lf"), bad,
	}
	s["extension"] = []ragel.Edge{ragel.On("\r", "chunk-lf"), ragel.On("\n", "opaque", ragel.Flush(), malformed), ragel.Otherwise("")}
	var payload []ragel.Op
	if reply {
		payload = append(payload, ragel.BeginEnvelope())
	} else {
		payload = append(payload, ragel.BeginEnvelope().If(JSON), ragel.BeginEnvelope().If(Multipart))
	}
	payload = append(payload, ragel.Jump("json-root").If(JSON), ragel.Jump("parts-leading").If(Multipart))
	if !reply {
		formFields(s)
		payload = append(payload, ragel.Jump("form").If(Form))
	}
	payload = append(payload, ragel.Segment("chunk-cr", "trailers"))
	s["chunk-lf"] = []ragel.Edge{ragel.On("\n", "body", payload...), bad}
	s["chunk-cr"] = []ragel.Edge{ragel.On("\r", "chunk-end"), bad}
	s["chunk-end"] = []ragel.Edge{ragel.On("\n", "chunk-size"), bad}
	s["trailers"] = []ragel.Edge{
		ragel.On("\r", "last-lf"), ragel.On("\n", "", ragel.Stop()),
		ragel.Otherwise("trailer-name", ragel.Take(TrailerName)),
	}
	s["trailer-name"] = []ragel.Edge{
		ragel.On(":", "trailer-value", ragel.Link(TrailerName), ragel.Mark(FramingTrailer).ForClass(nameLength|nameTransfer)),
		ragel.On("\r\n", "broken", ragel.Mark(InvalidTrailer), ragel.Flush(), malformed),
		ragel.Otherwise("", ragel.Take(TrailerName)),
	}
	s["trailer-value"] = []ragel.Edge{
		ragel.On("\r", "trailer-lf", ragel.Emit(TrailerValue)),
		ragel.On("\n", "trailers", ragel.Emit(TrailerValue)), ragel.Otherwise("", ragel.Take(TrailerValue)),
	}
	s["trailer-lf"] = []ragel.Edge{ragel.On("\n", "trailers"), bad}
	s["last-lf"] = []ragel.Edge{ragel.On("\n", "", ragel.Stop()), bad}
}
