package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	requestPathParent = iota
	requestPathParentEnd
	requestPathLeaf
)

const (
	requestDepth ragel.Role = iota + 1
	requestDestination
	requestVia
)

var requestExtraHeaders = func() *ragel.HeaderPlan {
	var s headerSchema
	s.add(requestDepth, 0, "depth")
	s.add(requestDestination, 0, "destination", "x-target")
	s.add(requestVia, 0, "via")
	return s.compile("")
}()

const requestMultipartBit = 0

var requestExcerptPlan = func() *ragel.RequestRecordPlan {
	media, err := ragel.CompileMediaPlan(ragel.MediaSpec{Terms: []ragel.MediaTerm{
		{ID: 1, Scope: ragel.MediaEssence, Match: ragel.WordExact, Text: "application/x-www-form-urlencoded", Class: recordForm},
		{ID: 2, Scope: ragel.MediaEssence, Match: ragel.WordExact, Text: "application/json", Class: recordJSON},
		{ID: 3, Scope: ragel.MediaEssence, Match: ragel.WordExact, Text: "application/json-patch+json", Class: recordJSON},
		{ID: 4, Scope: ragel.MediaEssence, Match: ragel.WordExact, Text: "multipart/form-data", Class: recordFormData},
	}})
	if err != nil {
		panic(err)
	}
	head, err := ragel.CompileLiteralMask([]ragel.LiteralBit{{Bit: requestMultipartBit, Text: "multipart/form-data"}})
	if err != nil {
		panic(err)
	}
	mask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: requestPathParent, Text: "/../"}, {Bit: requestPathParent, Text: "..%2f"}, {Bit: requestPathParent, Text: "%2e%2e"},
		{Bit: requestPathParentEnd, Text: "/.."}, {Bit: requestPathLeaf, Text: "/actuator/env"}, {Bit: requestPathLeaf, Text: "/actuator/heapdump"},
	})
	if err != nil {
		panic(err)
	}
	path, err := ragel.CompilePathSchema(ragel.PathSchema{Whole: mask})
	if err != nil {
		panic(err)
	}
	var inline headerSchema
	inline.add(recordHeader, 0, "host", "content-length", "transfer-encoding", "x-forwarded-for", "authorization")
	fold, err := ragel.CompileLiteralMask([]ragel.LiteralBit{{Bit: 0, Text: "127.0.0.1"}, {Bit: 0, Text: "localhost"}})
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileRequestRecordPlan(ragel.RequestRecordSpec{
		Records: capturedRecordPlan, Extra: requestExtraHeaders, Path: path, Head: head,
		Fields: []ragel.RecordHTTPField{
			{Role: recordTE, Media: recordTransfer},
			{Role: recordCT, Media: media, Parameter: recordBoundary},
		},
		Inline: inline.compile(""), Markers: []string{" http/1.1 ", " http/1.0 "}, MarkerOffset: 4, Continuation: fold,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var requestStandardMethods = [...]string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}

const lastStandardRequestMethod = len(requestStandardMethods)

var requestMethodKeys = func() *ragel.FieldKeyPlan {
	methods := append(requestStandardMethods[:], "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK")
	p, err := ragel.CompileFieldKeyPlan(' ', methods)
	if err != nil {
		panic(err)
	}
	return p
}()

func requestMethodID(raw []byte) uint16 {
	if len(raw) < 18 || len(raw) > 3*maxProofBytes {
		return 0
	}
	id, _ := requestMethodKeys.Prefix(raw)
	return id
}
func recordMethod(raw []byte) bool { return requestMethodID(raw) != 0 }

// Shared by the argument and protocol consumers. A missing or rejected
// request does not discard previously committed physical fields.
type requestRecordFrame struct {
	facts  ragel.RequestRecordFacts
	fields [32]ragel.RecordHTTPLine
	mode   ragel.RequestRecordMode
	kind   ragel.Class
}

func (f *requestRecordFrame) headers() []ragel.RecordHTTPLine {
	return f.fields[f.facts.Headers:f.facts.Lines]
}

func (f *requestRecordFrame) read(raw []byte) (r requestRecord, ok bool) {
	f.kind = 0
	f.facts = requestExcerptPlan.Read(raw, f.mode, f.fields[:], nil)
	if f.mode == ragel.RequestFields {
		return
	}
	v := &f.facts
	h2 := f.mode == ragel.RequestPseudo
	if !h2 {
		if !v.First.Terminated || v.TargetStart <= 0 || v.LineEnd-v.TargetStart < 2 || raw[v.TargetStart] != '/' || v.InteriorCR {
			return
		}
		if v.Version >= 0 {
			switch string(raw[v.Version:v.LineEnd]) {
			case "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3":
			default:
				return
			}
		}
		r.targetAt = v.TargetStart
		r.target = raw[v.TargetStart:v.TargetEnd]
	}
	headers := f.headers()
	// The blank line also consumed a slot in the 24-line log grammar.
	if len(headers) > 24 || len(headers) == 24 && v.Separated {
		return
	}
	host, methodOK := false, false
	for i := range headers {
		h := &headers[i]
		if h.Empty() {
			if !h.Terminated && i == len(headers)-1 {
				break
			}
			return
		}
		if h2 && h.Delimiter == h.Start {
			if h.PseudoStart == 0 {
				return
			}
			if h.PseudoExact {
				val := raw[h.PseudoStart:max(h.PseudoStart, h.ValueEnd)]
				switch requestExcerptPlan.PseudoName(h.PseudoID) {
				case "method":
					methodOK = isStandardHTTPMethodOverride(val)
				case "path":
					if len(val) == 0 || val[0] != '/' {
						return
					}
					r.target = val
					// The legacy result is relative to the end of the
					// physical line. PseudoStart retains the exact wire span.
					r.targetAt = h.Next - len(val)
				}
			}
			continue
		}
		if h.Delimiter <= h.Start || h.Delimiter-h.Start > 80 {
			return
		}
		exact := h.NameStart == h.Start && h.NameEnd == h.Delimiter
		if !h2 && (!h.SimpleName || !exact) {
			return
		}
		if !exact {
			continue
		}
		val := raw[h.ValueStart:h.ValueEnd]
		switch h.Role {
		case recordHost:
			if !h2 {
				if host || !navigationHost(val) {
					return
				}
				host = true
			}
		case recordCT:
			if !h2 && r.media != nil {
				return
			}
			r.media = raw[h.ValueStart:h.EssenceEnd]
			f.kind = h.ValueClass
		case recordTE:
			r.chunked = r.chunked || h.ValueClass&recordHasChunked != 0
		}
		if !h2 && h.ExtraID != 0 {
			switch requestExtraHeaders.Name(h.ExtraID) {
			case "depth":
				r.depthInfinity = r.depthInfinity || eqFoldASCII(val, "infinity")
			case "x-target", "destination":
				r.targetEtc = r.targetEtc || sliceHasPrefixASCII(val, "/etc/") || sliceHasPrefixASCII(val, "/proc/") || sliceHasPrefixASCII(val, "/var/run/")
			}
		}
	}
	if v.Separated {
		r.body = raw[v.BodyStart:]
	}
	if v.Path.Bytes > len(r.target) || v.Query >= 0 && v.Path.Bytes == len(r.target) {
		return r, false
	}
	if h2 {
		return r, methodOK && len(r.target) != 0
	}
	// An oversized capture historically accepted the marker anywhere.
	// The head projection stops exactly at the body. Only inspect the
	// remaining bytes if it failed to settle the admission condition.
	if host && len(raw) > maxProofBytes && v.HeadLo&(1<<requestMultipartBit) == 0 && !hasToken(r.body, "multipart/form-data") {
		return r, false
	}
	return r, host
}

func requestRecordMode(raw []byte) (ragel.RequestRecordMode, uint16, bool) {
	if len(raw) > 2*maxProofBytes {
		return 0, 0, false
	}
	if id := requestMethodID(raw); id != 0 {
		return ragel.RequestLine, id, true
	}
	if len(raw) >= 24 && sliceHasPrefixASCII(raw, ":method:") {
		return ragel.RequestPseudo, 0, true
	}
	if len(raw) >= 28 && len(raw) <= 512 && sliceHasPrefixASCII(raw, "content-type:") {
		return ragel.RequestFields, 0, true
	}
	return 0, 0, false
}
