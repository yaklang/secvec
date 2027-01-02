package plans

import "github.com/yaklang/minirehs/ragel"

// Selection runs on the blank line, after committing all controlling
// headers. A conflict cannot authorize a parameter decoder.
func endHeaders(reply, detector bool) []ragel.Op {
	ops := []ragel.Op{
		ragel.Mark(AmbiguousLength).If(HasTransfer).Unless(Chunked),
		malformed.If(AmbiguousLength),
		malformed.If(AmbiguousMedia),
		ragel.Forget(Form | JSON | Multipart | TextPlain).If(AmbiguousMedia),
		ragel.Stop().If(NoBody),
		ragel.Jump("chunk-size").If(Chunked).Unless(AmbiguousLength),
	}
	if !reply {
		if detector {
			ops = append(ops,
				ragel.Jump("unframed-multipart").If(Multipart).Unless(HasLength|HasTransfer|Chunked|AmbiguousLength),
				ragel.Jump("unframed-json").If(JSON).Unless(HasLength|HasTransfer|Chunked|AmbiguousLength),
				ragel.Jump("unframed-form").If(Form).Unless(HasLength|HasTransfer|Chunked|AmbiguousLength),
				ragel.Jump("unframed-body").Unless(HasLength|HasTransfer|Multipart|JSON|Form),
			)
		} else {
			ops = append(ops, ragel.Stop().Unless(HasLength|HasTransfer))
		}
	}
	if !reply && detector {
		ops = append(ops,
			ragel.BeginEnvelope().If(JSON|HasLength).Unless(Chunked|AmbiguousLength),
			ragel.BeginEnvelope().If(Multipart|HasLength).Unless(Chunked|AmbiguousLength),
			ragel.Jump("parts-leading").If(Multipart|HasLength).Unless(Chunked|AmbiguousLength),
			ragel.Jump("json-root").If(JSON|HasLength).Unless(Chunked|AmbiguousLength),
			ragel.Jump("form").If(Form|HasLength).Unless(Chunked|AmbiguousLength),
			ragel.Jump("text-body").If(HasLength).Unless(Chunked|AmbiguousLength|JSON|Form|Multipart),
		)
	} else {
		ops = append(ops, ragel.BeginEnvelope().If(JSON).Unless(Chunked|AmbiguousLength), ragel.BeginEnvelope().If(Multipart).Unless(Chunked|AmbiguousLength))
		ops = append(ops, ragel.Jump("parts-leading").If(Multipart).Unless(Chunked|AmbiguousLength))
		ops = append(ops, ragel.Jump("json-root").If(JSON).Unless(Chunked|AmbiguousLength))
		if !reply {
			ops = append(ops,
				ragel.Jump("form").If(Form).Unless(Chunked|AmbiguousLength))
		}
	}
	return append(ops, ragel.Bound().If(HasLength).Unless(AmbiguousLength))
}

func entity(s ragel.States, reply, detector bool) {
	jsonFields(s)
	s["body"] = []ragel.Edge{ragel.Otherwise("", ragel.Take(Body)), ragel.AtEnd(ragel.Flush())}
	if !reply && detector {
		// Single-pass JSON container sniff for text/plain bodies (e.g. sendBeacon JSON).
		// Bounded acyclic pad chain (<= 5 runs, well below pendingPadding's 32-run cap)
		// preserves exact raw bytes (including leading '{'/'[' for SSTI like {{7*7}})
		// whenever the body does not open a JSON object or array container.
		s["text-body"] = []ragel.Edge{
			ragel.On(" ", "", ragel.Pad(Body)),
			ragel.On("{", "text-json-obj", ragel.Pad(Body)),
			ragel.On("[", "text-json-arr", ragel.Pad(Body)),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		enterObj := []ragel.Op{ragel.DiscardPad(), ragel.BeginEnvelope(), ragel.Enter(JSONObjectScope, "json-done", "opaque")}
		enterObjDone := []ragel.Op{ragel.DiscardPad(), ragel.BeginEnvelope()}
		s["text-json-obj"] = []ragel.Edge{
			ragel.On("\"", "json-name", enterObj...),
			ragel.On("}", "json-done", enterObjDone...),
			ragel.On("\r", "text-json-obj-cr", ragel.Pad(Body)),
			ragel.On("\n", "text-json-obj-nl", ragel.Pad(Body)),
			ragel.On(" ", "text-json-obj-sp", ragel.Pad(Body)),
			ragel.On("\t", "text-json-obj-tab", ragel.Pad(Body)),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-obj-cr"] = []ragel.Edge{
			ragel.On("\n", "text-json-obj-nl", ragel.Pad(Body)),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-obj-nl"] = []ragel.Edge{
			ragel.On("\"", "json-name", enterObj...),
			ragel.On("}", "json-done", enterObjDone...),
			ragel.On(" ", "text-json-obj-sp", ragel.Pad(Body)),
			ragel.On("\t", "text-json-obj-tab", ragel.Pad(Body)),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-obj-sp"] = []ragel.Edge{
			ragel.On(" ", "", ragel.Pad(Body)),
			ragel.On("\"", "json-name", enterObj...),
			ragel.On("}", "json-done", enterObjDone...),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-obj-tab"] = []ragel.Edge{
			ragel.On("\t", "", ragel.Pad(Body)),
			ragel.On("\"", "json-name", enterObj...),
			ragel.On("}", "json-done", enterObjDone...),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		enterArrObj := []ragel.Op{ragel.DiscardPad(), ragel.BeginEnvelope(), ragel.Enter(JSONArrayScope, "json-done", "opaque"), ragel.Enter(JSONObjectScope, "json-after-array", "opaque")}
		enterArrStr := []ragel.Op{ragel.DiscardPad(), ragel.BeginEnvelope(), ragel.Enter(JSONArrayScope, "json-done", "opaque")}
		s["text-json-arr"] = []ragel.Edge{
			ragel.On("{", "json-object", enterArrObj...),
			ragel.On("\"", "json-arr-value-string", enterArrStr...),
			ragel.On("]", "json-done", enterObjDone...),
			ragel.On("\r", "text-json-arr-cr", ragel.Pad(Body)),
			ragel.On("\n", "text-json-arr-nl", ragel.Pad(Body)),
			ragel.On(" ", "text-json-arr-sp", ragel.Pad(Body)),
			ragel.On("\t", "text-json-arr-tab", ragel.Pad(Body)),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-arr-cr"] = []ragel.Edge{
			ragel.On("\n", "text-json-arr-nl", ragel.Pad(Body)),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-arr-nl"] = []ragel.Edge{
			ragel.On("{", "json-object", enterArrObj...),
			ragel.On("\"", "json-arr-value-string", enterArrStr...),
			ragel.On("]", "json-done", enterObjDone...),
			ragel.On(" ", "text-json-arr-sp", ragel.Pad(Body)),
			ragel.On("\t", "text-json-arr-tab", ragel.Pad(Body)),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-arr-sp"] = []ragel.Edge{
			ragel.On(" ", "", ragel.Pad(Body)),
			ragel.On("{", "json-object", enterArrObj...),
			ragel.On("\"", "json-arr-value-string", enterArrStr...),
			ragel.On("]", "json-done", enterObjDone...),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		s["text-json-arr-tab"] = []ragel.Edge{
			ragel.On("\t", "", ragel.Pad(Body)),
			ragel.On("{", "json-object", enterArrObj...),
			ragel.On("\"", "json-arr-value-string", enterArrStr...),
			ragel.On("]", "json-done", enterObjDone...),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(ragel.Flush()),
		}
		partial := ragel.Report(ragel.Partial)
		s["unframed-body"] = []ragel.Edge{
			ragel.On(" \t\r\n", "unframed-body-ws", partial),
			ragel.Otherwise("body", partial, ragel.Take(Body)),
			ragel.AtEnd(),
		}
		s["unframed-body-ws"] = []ragel.Edge{
			ragel.On(" \t\r\n", ""),
			ragel.Otherwise("body", ragel.Take(Body)),
			ragel.AtEnd(),
		}
		s["unframed-multipart"] = []ragel.Edge{
			ragel.Otherwise("parts-leading", partial, ragel.BeginEnvelope(), ragel.Delimited(Opaque)),
			ragel.AtEnd(),
		}
		s["unframed-form"] = []ragel.Edge{
			ragel.On("=", "form-value", partial, ragel.Link(FormName)),
			ragel.On("&", "form", partial, ragel.Flush()),
			ragel.Otherwise("form", partial, ragel.Take(FormName)),
			ragel.AtEnd(),
		}
		obj := ragel.Leave(JSONObjectScope, "json-done")
		arr := ragel.Leave(JSONArrayScope, "json-done")
		s["unframed-json"] = []ragel.Edge{
			ragel.On(jsonWS, "unframed-json-ws", partial, ragel.BeginEnvelope()),
			ragel.On("{", "json-object", partial, ragel.BeginEnvelope(), ragel.Enter(JSONObjectScope, "json-done", "opaque")),
			ragel.On("[", "json-array", partial, ragel.BeginEnvelope(), ragel.Enter(JSONArrayScope, "json-done", "opaque")),
			ragel.On("\"", "json-root-string", partial, ragel.BeginEnvelope()),
			ragel.On("}", "", partial, ragel.BeginEnvelope(), malformed, obj),
			ragel.On("]", "", partial, ragel.BeginEnvelope(), malformed, arr),
			ragel.On(",", "json-recover", partial, ragel.BeginEnvelope(), malformed),
			ragel.Otherwise("json-root-atom", partial, ragel.BeginEnvelope(), ragel.Take(JSONLiteral)),
			ragel.AtEnd(),
		}
		s["unframed-json-ws"] = []ragel.Edge{
			ragel.On(jsonWS, ""),
			ragel.On("{", "json-object", ragel.Enter(JSONObjectScope, "json-done", "opaque")),
			ragel.On("[", "json-array", ragel.Enter(JSONArrayScope, "json-done", "opaque")),
			ragel.On("\"", "json-root-string"),
			ragel.On("}", "", malformed, obj),
			ragel.On("]", "", malformed, arr),
			ragel.On(",", "json-recover", malformed),
			ragel.Otherwise("json-root-atom", ragel.Take(JSONLiteral)),
			ragel.AtEnd(ragel.Report(ragel.Invalid)),
		}
	}
	const hex = "0123456789abcdefABCDEF"
	const nzHex = "123456789abcdefABCDEF"
	bad := ragel.Otherwise("broken", ragel.Flush(), malformed)
	s["broken"] = []ragel.Edge{ragel.On("\n", "opaque"), ragel.Otherwise(""), ragel.AtEnd(ragel.Flush())}
	s["opaque"] = []ragel.Edge{ragel.Otherwise("", ragel.Take(Opaque)), ragel.AtEnd(ragel.Flush())}
	if !reply && detector {
		s["chunk-size"] = []ragel.Edge{
			ragel.On("0", "chunk-zero", ragel.Digit(16)),
			ragel.On(nzHex, "chunk-digits", ragel.Digit(16)),
			bad,
		}
		s["chunk-zero"] = []ragel.Edge{
			ragel.On("0", "chunk-digits", ragel.Digit(16), malformed),
			ragel.On(nzHex, "chunk-digits", ragel.Digit(16), malformed),
			ragel.On(";", "extension", ragel.Mark(ChunkExtension)),
			ragel.On("\r", "chunk-lf"),
			bad,
		}
		s["chunk-digits"] = []ragel.Edge{
			ragel.On(hex, "", ragel.Digit(16)),
			ragel.On(";", "extension", ragel.Mark(ChunkExtension)),
			ragel.On("\r", "chunk-lf"),
			bad,
		}
	} else {
		s["chunk-size"] = []ragel.Edge{ragel.On(hex, "chunk-digits", ragel.Digit(16)), bad}
		s["chunk-digits"] = []ragel.Edge{
			ragel.On(hex, "", ragel.Digit(16)), ragel.On(";", "extension"), ragel.On("\r", "chunk-lf"), bad,
		}
	}
	s["extension"] = []ragel.Edge{ragel.On("\r", "chunk-lf"), ragel.On("\n", "opaque", ragel.Flush(), malformed), ragel.Otherwise("")}
	payload := []ragel.Op{ragel.BeginEnvelope().If(JSON), ragel.BeginEnvelope().If(Multipart), ragel.Jump("json-root").If(JSON), ragel.Jump("parts-leading").If(Multipart)}
	if !reply {
		formFields(s)
		payload = append(payload, ragel.Jump("form").If(Form))
	}
	payload = append(payload, ragel.Segment("chunk-cr", "trailers"))
	s["chunk-lf"] = []ragel.Edge{ragel.On("\n", "body", payload...), bad}
	s["chunk-cr"] = []ragel.Edge{ragel.On("\r", "chunk-end"), bad}
	s["chunk-end"] = []ragel.Edge{ragel.On("\n", "chunk-size"), bad}
	if !reply && detector {
		s["trailers"] = []ragel.Edge{
			ragel.On("\r", "last-lf"), ragel.On("\n", "chunk-surplus-ws"),
			ragel.Otherwise("trailer-name", ragel.Take(TrailerName)),
		}
		s["last-lf"] = []ragel.Edge{ragel.On("\n", "chunk-surplus-ws"), bad}
		s["chunk-surplus-ws"] = []ragel.Edge{
			ragel.On(" \t\r\n", ""),
			ragel.Otherwise("chunk-surplus", ragel.Report(ragel.Partial), ragel.Take(ChunkSurplus)),
			ragel.AtEnd(),
		}
		s["chunk-surplus"] = []ragel.Edge{
			ragel.Otherwise("", ragel.Take(ChunkSurplus)),
			ragel.AtEnd(ragel.Flush()),
		}
	} else {
		s["trailers"] = []ragel.Edge{
			ragel.On("\r", "last-lf"), ragel.On("\n", "", ragel.Stop()),
			ragel.Otherwise("trailer-name", ragel.Take(TrailerName)),
		}
		s["last-lf"] = []ragel.Edge{ragel.On("\n", "", ragel.Stop()), bad}
	}
	s["trailer-name"] = []ragel.Edge{
		ragel.On(":", "trailer-value", ragel.Emit(TrailerName)),
		ragel.On("\r\n", "broken", ragel.Flush(), malformed),
		ragel.Otherwise("", ragel.Take(TrailerName)),
	}
	s["trailer-value"] = []ragel.Edge{
		ragel.On("\r", "trailer-lf", ragel.Emit(TrailerValue)),
		ragel.On("\n", "trailers", ragel.Emit(TrailerValue)), ragel.Otherwise("", ragel.Take(TrailerValue)),
	}
	s["trailer-lf"] = []ragel.Edge{ragel.On("\n", "trailers"), bad}
}
