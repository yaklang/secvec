package secvec

import "github.com/yaklang/minirehs/ragel"

// A field may itself be a request excerpt, for example in a gateway log.
// Its URL separators belong to the excerpt. Find their byte boundaries
// before decoding values. Never pass the excerpt back to a detector or
// use it to establish anything about the *outer* request's framing.
type requestRecord struct {
	target, body, media               []byte
	targetAt                          int
	chunked, depthInfinity, targetEtc bool
}

type recordMatch struct {
	scalarProof
	start, end int
	decoded    bool
}

func requestRecordProof(raw []byte) recordMatch {
	var deferred scalarProof
	return requestRecordDecision(raw, &deferred)
}

func requestRecordDecision(raw []byte, deferred *scalarProof) recordMatch {
	return requestRecordView(raw, deferred, false)
}

// noLF belongs to this exact spelling. A recognized request prefix
// still owns its capture. Without a prefix only the single-line branch
// can run on a view proved to contain no line terminator.
func requestRecordView(raw []byte, deferred *scalarProof, noLF bool) recordMatch {
	*deferred = scalarProof{}
	mode, method, active := requestRecordMode(raw)
	if !active {
		return requestRecordFallback(raw, nil, deferred, noLF)
	}
	return inspectRequestRecord(raw, mode, method, deferred)
}

func inspectRequestRecord(raw []byte, mode ragel.RequestRecordMode, method uint16, deferred *scalarProof) (out recordMatch) {
	f := requestRecordFrame{mode: mode}
	if r, ok := f.read(raw); ok {
		if int(method) > lastStandardRequestMethod && (r.depthInfinity || r.targetEtc) {
			return recordMatch{scalarProof{ClassPathTraversal, "webdav_propfind_traversal"}, 0, len(raw), false}
		}
		path := &f.facts.Path
		targetPath := r.target[:path.Bytes]
		if path.Seen&(1<<requestPathParent) != 0 || path.Last&(1<<requestPathParentEnd) != 0 {
			return recordMatch{scalarProof{ClassPathTraversal, "request_record_path_traversal"}, r.targetAt, r.targetAt + len(targetPath), false}
		}
		if p := pathNormalizationProofMasked(targetPath, true, &path.Mask); p.family != "" {
			return recordMatch{p, r.targetAt, r.targetAt + len(targetPath), false}
		}
		if path.Last&(1<<requestPathLeaf) != 0 {
			return recordMatch{scalarProof{ClassPathTraversal, "actuator_env_exposure"}, r.targetAt, r.targetAt + len(targetPath), false}
		}
		if i := path.Bytes; f.facts.Query >= 0 {
			if m := recordPairs(r.target[i+1:], r.targetAt+i+1); m.family != "" {
				return m
			}
		}
		if len(r.body) > 0 {
			off := f.facts.BodyStart
			var body []byte
			if len(r.media) == 0 {
				body = trimScalar(r.body)
			}
			switch {
			case f.kind == recordForm:
				if m := recordPairs(r.body, off); m.family != "" {
					return m
				}
			case f.kind == recordJSON,
				len(r.media) == 0 && len(body) >= 8 && (body[0] == '{' || body[0] == '[' || operandStarts(body, "\xef\xbd\x9b")):
				start := off
				for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n') {
					start++
				}
				var leaf recordMatch
				if p := requestObjectProof(raw[start:], &leaf); p.family != "" {
					if leaf.family != "" {
						leaf.start += start
						leaf.end += start
						return leaf
					}
					return recordMatch{p, off, len(raw), false}
				}
				if len(raw[start:]) <= maxNumericView && hasHighByte(raw[start:]) {
					var folded [maxNumericView]byte
					if n := foldScalarSyntax(raw[start:], &folded, false); n != 0 {
						fb := trimScalar(folded[:n])
						if p := requestObjectProof(fb, nil); p.family != "" {
							return recordMatch{p, off, len(raw), true}
						}
					}
				}
			case f.kind == recordFormData:
				if p := inspectMultipartRecordBody(r.body, r.chunked); p.family != "" {
					return recordMatch{p, off, len(raw), false}
				}
			case r.chunked && hasToken(r.body, "filename="):
				return recordMatch{scalarProof{ClassFileUpload, "chunked_multipart_upload"}, off, len(raw), false}
			default:
				if len(body) > 0 && r.body[0] != '=' && findByte(r.body, '\n') < 0 {
					if m := recordPairs(body, off); m.family != "" {
						return m
					}
				}
				if p := serverScriptProof(r.body); p.family != "" {
					return recordMatch{p, off, len(raw), false}
				}
				if p := uploadConfigProof(r.body); p.family != "" {
					return recordMatch{p, off, len(raw), false}
				}
				if p := objectTemplateScalarProof(r.body); p.family != "" {
					return recordMatch{p, off, len(raw), false}
				}
			}
		}
	}
	return requestRecordFallback(raw, &f, deferred, false)
}

func requestRecordFallback(raw []byte, f *requestRecordFrame, deferred *scalarProof, noLF bool) (out recordMatch) {
	var p scalarProof
	if f == nil && noLF {
		p = recordAlternatives(raw, nil, singleRecordLine(raw))
	} else {
		p = requestRecordProtocolProof(raw, f, deferred)
	}
	if p.family != "" {
		return recordMatch{p, 0, len(raw), false}
	}
	if p := bodyExcerptJSONProof(raw, f); p.family != "" {
		return recordMatch{p, 0, len(raw), false}
	}
	return
}

// A quoted JSON value owns one JSON escape layer, never a form layer.
// Do not descend into a new object or request from the decoded text.
func recordJSONValue(raw []byte, start int) (out recordMatch) {
	if len(raw) < 4 || len(raw) > 6*maxNumericView {
		return
	}
	rawMask := computeBytePresenceMask(raw)
	if rawMask[0]&0xffffffff != 0 {
		return
	}
	b := raw
	changed := maskHas(&rawMask, '\\')
	viewMask := rawMask
	if changed {
		var buf [6 * maxNumericView]byte
		var decodedMask [4]uint64
		data, tags, ok := jsonFieldPlan.Decode(buf[:0], raw, &decodedMask)
		b, ok = jsonFieldResult(data, tags, ok, false)
		if !ok {
			return
		}
		viewMask = requestScalarMask(decodedMask)
	}
	out.scalarProof, changed = recordPredicate(trimScalar(b), changed)
	if out.family == "" {
		if cp := encodedCRLFWithJSON(raw, b, true, &rawMask, &viewMask, b); cp.family != "" {
			out.scalarProof, changed = cp, true
		}
	}
	if out.family == "" {
		if p := proveScalarMasked(b, &viewMask); p.family != "" {
			out.scalarProof = p
		}
	}
	if out.family == "" {
		return
	}
	out.start, out.end, out.decoded = start, start+len(raw), changed
	return
}

func recordPredicate(b []byte, changed bool) (scalarProof, bool) {
	if transportedSQL(b, false) {
		return scalarProof{ClassSQLi, "request_predicate"}, changed
	}
	if directoryTransition(b) {
		return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}, changed
	}
	if p := nosqlScalarProof(b); p.family != "" {
		return p, changed
	}
	if foldedSQLRole(b) != noSQLRole {
		return scalarProof{ClassSQLi, "request_predicate"}, true
	}
	return scalarProof{}, false
}

func requestRecordProtocolProof(raw []byte, f *requestRecordFrame, deferred *scalarProof) scalarProof {
	if f == nil {
		return recordAlternatives(raw, nil, readEmbeddedHTTPProtocol(raw, deferred))
	}
	protocol := embeddedHTTPProtocolFromCapture(raw, raw[:f.capture.End], &f.capture, f.fields[:], f.members[:], deferred)
	return recordAlternatives(raw, f, protocol)
}

func recordAlternatives(raw []byte, f *requestRecordFrame, protocol scalarProof) scalarProof {
	if protocol.family != "" {
		return protocol
	}
	if p := requestRecordSOAPProof(raw); p.family != "" {
		return p
	}
	if len(raw) > maxProofBytes || f == nil || f.mode != ragel.RequestLine {
		return resourceMultilineLogProof(raw)
	}
	v := &f.facts
	if !v.First.Terminated || v.First.Next-1 < 12 {
		return scalarProof{}
	}
	rest := raw[v.First.Next:]
	if sliceHasSuffixASCII(raw[:v.LineEnd], " http/0.9") && containsFoldSlice(rest, "host:") {
		return scalarProof{ClassJSONParser, "http09_header_differential"}
	}
	if v.Inline && (sliceHasSuffixASCII(raw, "\r\n\r\n") || sliceHasSuffixASCII(raw, "\n\n")) && len(trimScalar(rest)) == 0 {
		return scalarProof{ClassJSONParser, "inline_request_line_header"}
	}
	// Exact fields already admitted by the request projection cannot
	// be continuations. Resume at the first undecided field and carry
	// only its immediate predecessor across the boundary.
	headers := f.headers()
	end := min(len(headers), 32)
	if f.foldStart >= end {
		return scalarProof{}
	}
	var prev ragel.PropertyIdentity
	if f.foldStart > 0 {
		prev = headers[f.foldStart-1].PropertyIdentity
	}
	for i := f.foldStart; i < end; i++ {
		h := &headers[i]
		if h.Empty() {
			break
		}
		if h.Continuation {
			if criticalRequestFold(prev, h) {
				return scalarProof{ClassJSONParser, "critical_obs_fold"}
			}
			continue
		}
		prev = h.PropertyIdentity
	}
	return scalarProof{}
}

func criticalRequestFold(prev ragel.PropertyIdentity, h *ragel.RecordHTTPLine) bool {
	if !h.FoldContent {
		return false
	}
	if n := h.NameEnd - h.NameStart; h.CompactName && n >= 2 && n <= 32 && h.ValueStart < h.ValueEnd {
		return true
	}
	if prev.Class&(recordCriticalFold|recordAuthFold) != 0 {
		return true
	}
	return (captureHeaders.Name(prev.ID) == "x-forwarded-for" || prev.Role == requestVia) && (h.FoldFirst == ',' || h.FoldHit)
}

// The message reader also calls this adapter with an already isolated
// folded line. The excerpt path uses the existing table entry directly.
func criticalObsFoldLine(prevHdr, foldedLine []byte) bool {
	prev := captureHeaders.Identify(prevHdr)
	h := requestExcerptPlan.Field(foldedLine)
	return criticalRequestFold(prev, &h)
}

func bodyExcerptJSONProof(raw []byte, f *requestRecordFrame) scalarProof {
	if f == nil || f.mode != ragel.RequestFields || !f.facts.Separated {
		return scalarProof{}
	}
	body := trimScalar(raw[f.facts.BodyStart:])
	if len(body) >= 8 && body[0] == '{' {
		if p := structuredArgument(body); p.family != "" {
			return p
		}
		return jsonParserDifferential(body, true)
	}
	return scalarProof{}
}

func iisActiveTagElement(b []byte) bool {
	b = trimScalar(b)
	if len(b) < 5 || b[0] != '<' || b[len(b)-1] != '>' {
		return false
	}
	t, _, ok := readBrowserTag(b)
	if !ok || t.pendingTag || t.openValue {
		return false
	}
	return eqFoldASCII(t.name, "svg") || eqFoldASCII(t.name, "script") || eqFoldASCII(t.name, "iframe") ||
		eqFoldASCII(t.name, "object") || eqFoldASCII(t.name, "embed")
}

// A capture may require a leaf span even if the argument prefilter is
// inactive. Keep the full member decision and the parser projection on
// the same spelling. A folded spelling starts with a new index.
func requestObjectProof(b []byte, leaf *recordMatch) scalarProof {
	if len(b) < 8 || len(b) > maxProofBytes || b[0] != '{' && b[0] != '[' {
		return jsonParserDifferential(b, true)
	}
	var quotes quoteIndex
	quotes.scan(b, false, false, false, nil)
	if p, _ := readArgumentView(b, leaf, nil, &quotes); p.family != "" {
		return p
	}
	return jsonParserDifferentialIndexed(b, nil, &quotes)
}
