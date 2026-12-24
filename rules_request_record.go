package secvec

// A field may itself be a request excerpt, for example in a gateway log.
// Its URL separators belong to the excerpt. Find their byte boundaries
// before decoding values. Never pass the excerpt back to a detector or
// use it to establish anything about the *outer* request's framing.
type requestRecord struct {
	target, body, media, contentType []byte
	targetAt                         int
	chunked                          bool
}

func recordMethod(raw []byte) bool {
	if len(raw) < 18 || len(raw) > 3*maxProofBytes {
		return false
	}
	i := findByte(raw[:8], ' ')
	return i >= 3 && isStandardHTTPMethodOverride(raw[:i])
}

func readHTTP2RequestRecord(raw []byte) (r requestRecord, ok bool) {
	if len(raw) < 24 || len(raw) > 2*maxProofBytes || !sliceHasPrefixASCII(raw, ":method:") {
		return
	}
	rest := raw
	var methodOK, hostOK bool
	for j := 0; j < 24 && len(rest) > 0; j++ {
		var line []byte
		var found bool
		line, rest, found = takeOperand(rest, '\n')
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			r.body = rest
			return r, methodOK && len(r.target) >= 1
		}
		if line[0] == ':' {
			key, val, colon := takeOperand(line[1:], ':')
			if !colon {
				return
			}
			val = trimScalar(val)
			switch {
			case eqFoldASCII(key, "method"):
				methodOK = isStandardHTTPMethodOverride(val)
			case eqFoldASCII(key, "path"):
				if len(val) == 0 || val[0] != '/' {
					return
				}
				r.target = val
				r.targetAt = len(raw) - len(rest) - len(line) + (len(line) - len(val))
			case eqFoldASCII(key, "authority"):
				hostOK = navigationHost(val)
			}
		} else {
			key, value, colon := takeOperand(line, ':')
			if !colon || len(key) == 0 || len(key) > 80 {
				return
			}
			switch {
			case eqFoldASCII(key, "host"):
				hostOK = hostOK || navigationHost(trimScalar(value))
			case eqFoldASCII(key, "content-type"):
				r.contentType = trimScalar(value)
				media, _, _ := takeOperand(value, ';')
				r.media = trimScalar(media)
			case eqFoldASCII(key, "transfer-encoding"):
				if hasToken(value, "chunked") {
					r.chunked = true
				}
			}
		}
		if !found {
			break
		}
	}
	_ = hostOK
	return r, methodOK && len(r.target) >= 1 && len(rest) == 0
}

func readRequestRecord(raw []byte) (r requestRecord, ok bool) {
	if !recordMethod(raw) {
		return readHTTP2RequestRecord(raw)
	}
	if len(raw) > maxProofBytes && (!hasToken(raw, "multipart/form-data") || len(raw) > 2*maxProofBytes) {
		return
	}
	line, rest, found := takeOperand(raw, '\n')
	if !found || len(line) < 6 {
		return
	}
	line = trimScalar(line)
	r.targetAt = findByte(line, ' ') + 1
	r.target = line[r.targetAt:]
	if len(r.target) < 2 || r.target[0] != '/' || findByte(r.target, '\r') >= 0 {
		return
	}
	// Logged requests may omit the protocol version. Spaces inside a
	// decoded argument are not a reliable end-of-target delimiter.
	if i := findLastByte(r.target, ' '); i >= 0 && operandStarts(r.target[i+1:], "HTTP/") {
		switch string(r.target[i+1:]) {
		case "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3":
			r.target = r.target[:i]
		default:
			return
		}
	}
	host := false
	for j := 0; j < 24 && len(rest) > 0; j++ {
		line, rest, found = takeOperand(rest, '\n')
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			r.body = rest
			return r, host
		}
		key, value, colon := takeOperand(line, ':')
		if !colon || len(key) == 0 || len(key) > 80 {
			return
		}
		for _, c := range key {
			if !sqlNameByte(c) && c != '-' {
				return
			}
		}
		switch {
		case eqFoldASCII(key, "host"):
			if host || !navigationHost(trimScalar(value)) {
				return
			}
			host = true
		case eqFoldASCII(key, "content-type"):
			if r.media != nil {
				return
			}
			r.contentType = trimScalar(value)
			media, _, _ := takeOperand(value, ';')
			r.media = trimScalar(media)
		case eqFoldASCII(key, "transfer-encoding"):
			if hasToken(value, "chunked") {
				r.chunked = true
			}
		}
		if !found {
			break
		}
	}
	return r, host && len(rest) == 0
}

type recordMatch struct {
	scalarProof
	start, end int
	decoded    bool
}

func requestRecordProof(raw []byte) (out recordMatch) {
	if p := requestRecordProtocolProof(raw); p.family != "" {
		return recordMatch{p, 0, len(raw), false}
	}
	if p := bodyExcerptJSONProof(raw); p.family != "" {
		return recordMatch{p, 0, len(raw), false}
	}
	r, ok := readRequestRecord(raw)
	if !ok {
		return
	}
	if i := findByte(r.target, '?'); i >= 0 {
		if m := recordPairs(r.target[i+1:], r.targetAt+i+1); m.family != "" {
			return m
		}
	}
	if len(r.body) > 0 {
		off := len(raw) - len(r.body)
		switch {
		case eqFoldASCII(r.media, "application/x-www-form-urlencoded"):
			return recordPairs(r.body, off)
		case eqFoldASCII(r.media, "application/json"),
			len(r.media) == 0 && len(trimScalar(r.body)) >= 8 && (trimScalar(r.body)[0] == '{' || trimScalar(r.body)[0] == '[' || operandStarts(trimScalar(r.body), "\xef\xbd\x9b")):
			start := off
			for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n') {
				start++
			}
			var leaf recordMatch
			if p, _ := readStructuredArgument(raw[start:], &leaf); p.family != "" {
				if leaf.family != "" {
					leaf.start += start
					leaf.end += start
					return leaf
				}
				return recordMatch{p, off, len(raw), false}
			}
			if jp := jsonParserDifferential(raw[start:], true); jp.family != "" {
				return recordMatch{jp, off, len(raw), false}
			}
			if len(raw[start:]) <= maxNumericView && hasHighByte(raw[start:]) {
				var folded [maxNumericView]byte
				if n := foldScalarSyntax(raw[start:], &folded, false); n != 0 {
					fb := trimScalar(folded[:n])
					if p, _ := readStructuredArgument(fb, nil); p.family != "" {
						return recordMatch{p, off, len(raw), true}
					}
					if jp := jsonParserDifferential(fb, true); jp.family != "" {
						return recordMatch{jp, off, len(raw), true}
					}
				}
			}
		case r.chunked && hasToken(r.body, "filename="):
			return recordMatch{scalarProof{ClassFileUpload, "chunked_multipart_upload"}, off, len(raw), false}
		case eqFoldASCII(r.media, "multipart/form-data"):
			if p := inspectMultipartRecordBody(r.body); p.family != "" {
				return recordMatch{p, off, len(raw), false}
			}
		default:
			if p := serverScriptProof(r.body); p.family != "" {
				return recordMatch{p, off, len(raw), false}
			}
			if p := uploadConfigProof(r.body); p.family != "" {
				return recordMatch{p, off, len(raw), false}
			}
		}
	}
	return
}

func inspectMultipartRecordBody(body []byte) scalarProof {
	rem := body
	for parts := 0; len(rem) > 0 && parts < 16; parts++ {
		idx := seekToken(rem, "\n--")
		var chunk []byte
		if idx >= 0 {
			chunk, rem = rem[:idx], rem[idx+3:]
		} else {
			chunk, rem = rem, nil
		}
		if hasToken(chunk, "content-disposition:") || hasToken(chunk, "filename=") {
			if p := inspectEmbeddedPartSnippet(chunk); p.family != "" {
				return p
			}
		}
	}
	if p := serverScriptProof(body); p.family != "" {
		return p
	}
	return uploadConfigProof(body)
}

// A quoted JSON value owns one JSON escape layer, never a form layer.
// Do not descend into a new object or request from the decoded text.
func recordJSONValue(raw []byte, start int) (out recordMatch) {
	if len(raw) < 4 || len(raw) > 6*maxNumericView {
		return
	}
	for _, c := range raw {
		if c < ' ' {
			return
		}
	}
	b := raw
	changed := findByte(raw, '\\') >= 0
	if changed {
		var buf [6 * maxNumericView]byte
		var ok bool
		b, ok = decodeJSONField(raw, buf[:0], false)
		if !ok {
			return
		}
	}
	out.scalarProof, changed = recordPredicate(trimScalar(b), changed)
	if out.family == "" {
		if cp := encodedCRLFScalarProof(raw, b, true); cp.family != "" {
			out.scalarProof, changed = cp, true
		}
	}
	if out.family == "" {
		if p := proveScalar(b); p.family != "" {
			out.scalarProof = p
		}
	}
	if out.family == "" {
		return
	}
	out.start, out.end, out.decoded = start, start+len(raw), changed
	return
}

func recordPairs(query []byte, off int) (out recordMatch) {
	for fields := 0; len(query) != 0 && fields < 32; fields++ {
		pair, tail, _ := takeOperand(query, '&')
		off += len(pair)
		key, raw, has := takeOperand(pair, '=')
		if has && len(key) > 0 && len(key) <= 80 && len(raw) >= 4 && len(raw) <= 3*maxNumericView {
			if p, decoded := recordArgument(raw); p.family != "" {
				return recordMatch{p, off - len(raw), off, decoded}
			}
		}
		off++
		query = tail
	}
	return
}

// Bind an operation to one complete argument. The same unaltered or
// folded grammar is used for direct values and nested values.
func recordArgument(raw []byte) (scalarProof, bool) {
	var decoded [3 * maxNumericView]byte
	b, ok := singlePercentDecodeUTF8(raw, true, decoded[:0])
	if !ok || len(b) > maxNumericView {
		if nulDirectoryRecordArg(raw) {
			return scalarProof{ClassNoSQLiLDAPi, "directory_nul_filter"}, true
		}
		if p := uploadFilenameProof(raw, false); p.family != "" {
			return p, true
		}
		return scalarProof{}, false
	}
	changed := len(raw) != len(b) || findByte(raw, '+') >= 0
	if headerTransition(b) {
		return scalarProof{ClassCRLF, "scalar_header_transition"}, changed
	}
	if cp := encodedCRLFScalarProof(raw, b, false); cp.family != "" {
		return cp, true
	}
	b = trimScalar(b)
	if role := assembledProgram(b); role != "" {
		return scalarProof{ClassCMDi, role}, changed
	}
	if role, folded := scalarTemplate(b); role != "" {
		return scalarProof{ClassSSTI, role}, changed || folded
	}
	if p, decoded := recordPredicate(b, changed); p.family != "" {
		return p, decoded
	}
	if p := foldedScalarProof(b); p.family != "" {
		return p, true
	}
	// Folding can be a no-op. Keep the original scalar too, including
	// separators that only have a role between typed operands. These
	// reducers inspect one value and never re-enter the record reader.
	if encodedBrowserDocument(b, false) {
		return scalarProof{ClassXSS, "encoded_document"}, true
	}
	if completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "inline_process"}, changed
	}
	if p := proveScalar(b); p.family != "" {
		return p, changed
	}
	if p := hppScalarProof(raw); p.family != "" {
		return p, true
	}
	if p := destinationProof(b, navigationDestination, nil); p.family != "" {
		return p, changed
	}
	if p := concealedEndpoint(b); p.family != "" {
		return p, true
	}
	if len(b) >= 8 && b[0] == '<' && inlineBrowserAction(b) {
		return scalarProof{ClassXSS, "active_markup_region"}, changed
	}
	return scalarProof{}, false
}

// nulDirectoryRecordArg recognizes %00-injected LDAP wildcard filters
// (e.g. admin%00(cn=*) or (uid=%00*)) inside embedded request records.
func nulDirectoryRecordArg(raw []byte) bool {
	if len(raw) < 9 || len(raw) > 256 {
		return false
	}
	var clean [256]byte
	n := 0
	sawNul := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) && isHexChar(raw[i+1]) && isHexChar(raw[i+2]) {
			v := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			i += 2
			if v == 0 {
				sawNul = true
				continue
			}
			if v < 0x20 || v >= 0x7f {
				return false
			}
			clean[n] = v
			n++
			continue
		}
		if raw[i] == 0 {
			sawNul = true
			continue
		}
		if raw[i] < 0x20 || raw[i] >= 0x7f {
			return false
		}
		clean[n] = raw[i]
		n++
	}
	if !sawNul || findByte(clean[:n], '*') < 0 {
		return false
	}
	c := clean[:n]
	if directoryEscapedFilter(c, true) {
		return true
	}
	if i := findByte(c, '('); i > 0 {
		for _, ch := range c[:i] {
			if !sqlNameByte(ch) && ch != '-' && ch != '.' {
				return false
			}
		}
		return directoryEscapedFilter(c[i:], true)
	}
	return false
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

func requestRecordProtocolProof(raw []byte) scalarProof {
	if p := embeddedHTTPProtocolOrHeaderProof(raw); p.family != "" {
		return p
	}
	if len(raw) > maxProofBytes || !recordMethod(raw) {
		return scalarProof{}
	}
	line, rest, found := takeOperand(raw, '\n')
	if !found || len(line) < 12 {
		return scalarProof{}
	}
	tLine := trimScalar(line)
	// 1. Explicit HTTP/0.9 with headers
	if sliceHasSuffixASCII(tLine, " HTTP/0.9") && containsFoldSlice(rest, "host:") {
		return scalarProof{ClassJSONParser, "http09_header_differential"}
	}
	// 2. Framed inline header on request line: "GET /path HTTP/1.1 Host: app.example\r\n\r\n"
	if len(trimScalar(rest)) == 0 && (sliceHasSuffixASCII(raw, "\r\n\r\n") || sliceHasSuffixASCII(raw, "\n\n")) {
		if inlineRequestLineHeader(tLine) {
			return scalarProof{ClassJSONParser, "inline_request_line_header"}
		}
	}
	// 3. Security-critical obs-fold header continuation
	var prevHdr []byte
	for j := 0; j < 32 && len(rest) > 0; j++ {
		var ln []byte
		ln, rest, found = takeOperand(rest, '\n')
		if len(ln) > 0 && ln[len(ln)-1] == '\r' {
			ln = ln[:len(ln)-1]
		}
		if len(ln) == 0 {
			break
		}
		if ln[0] == ' ' || ln[0] == '\t' {
			if criticalObsFoldLine(prevHdr, ln) {
				return scalarProof{ClassJSONParser, "critical_obs_fold"}
			}
			continue
		}
		h, _, colon := takeOperand(ln, ':')
		if colon {
			prevHdr = trimScalar(h)
		} else {
			prevHdr = nil
		}
		if !found {
			break
		}
	}
	return scalarProof{}
}

func inlineRequestLineHeader(line []byte) bool {
	for _, ver := range [...]string{" HTTP/1.1 ", " HTTP/1.0 "} {
		for i := 4; i+len(ver) < len(line); i++ {
			if sliceHasPrefixASCII(line[i:], ver) {
				tail := skipHorizontalWS(line[i+len(ver):])
				hn, hv, ok := takeOperand(tail, ':')
				if ok && len(trimScalar(hv)) > 0 &&
					(eqFoldASCII(hn, "host") || eqFoldASCII(hn, "content-length") ||
						eqFoldASCII(hn, "transfer-encoding") || eqFoldASCII(hn, "x-forwarded-for") ||
						eqFoldASCII(hn, "authorization")) {
					return true
				}
			}
		}
	}
	return false
}

func criticalObsFoldLine(prevHdr, foldedLine []byte) bool {
	cont := trimScalar(foldedLine)
	if len(cont) == 0 {
		return false
	}
	if hn, hv, colon := takeOperand(cont, ':'); colon && len(hn) >= 2 && len(hn) <= 32 && compactHeaderToken(hn) && len(trimScalar(hv)) > 0 {
		return true
	}
	if len(prevHdr) == 0 {
		return false
	}
	switch {
	case eqFoldASCII(prevHdr, "authorization"), eqFoldASCII(prevHdr, "proxy-authorization"),
		eqFoldASCII(prevHdr, "transfer-encoding"), eqFoldASCII(prevHdr, "content-length"),
		eqFoldASCII(prevHdr, "content-type"), eqFoldASCII(prevHdr, "x-api-key"),
		eqFoldASCII(prevHdr, "host"), eqFoldASCII(prevHdr, "cookie"),
		eqFoldASCII(prevHdr, "x-http-method-override"), eqFoldASCII(prevHdr, "x-method-override"),
		eqFoldASCII(prevHdr, "x-http-method"), eqFoldASCII(prevHdr, "x-original-url"),
		eqFoldASCII(prevHdr, "x-rewrite-url"), eqFoldASCII(prevHdr, "x-forwarded-host"):
		return true
	case eqFoldASCII(prevHdr, "x-forwarded-for"):
		return cont[0] == ',' || containsFoldSlice(cont, "127.0.0.1") || containsFoldSlice(cont, "localhost")
	}
	return false
}

func bodyExcerptJSONProof(raw []byte) scalarProof {
	if len(raw) < 28 || len(raw) > 512 || !sliceHasPrefixASCII(raw, "content-type:") {
		return scalarProof{}
	}
	idx := -1
	for i := 12; i+3 < len(raw); i++ {
		if raw[i] == '\r' && raw[i+1] == '\n' && raw[i+2] == '\r' && raw[i+3] == '\n' {
			idx = i + 4
			break
		}
		if raw[i] == '\n' && raw[i+1] == '\n' {
			idx = i + 2
			break
		}
	}
	if idx < 0 || idx >= len(raw) {
		return scalarProof{}
	}
	body := trimScalar(raw[idx:])
	if len(body) >= 8 && body[0] == '{' {
		if p := structuredArgument(body); p.family != "" {
			return p
		}
		return jsonParserDifferential(body, true)
	}
	return scalarProof{}
}
