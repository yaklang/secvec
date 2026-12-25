package secvec

// A field may itself be a request excerpt, for example in a gateway log.
// Its URL separators belong to the excerpt. Find their byte boundaries
// before decoding values. Never pass the excerpt back to a detector or
// use it to establish anything about the *outer* request's framing.
type requestRecord struct {
	method, target, body, media, contentType []byte
	targetAt                                 int
	chunked, depthInfinity, targetEtc        bool
}

func isWebDAVRecordMethod(m []byte) bool {
	return eqFoldASCII(m, "propfind") || eqFoldASCII(m, "proppatch") || eqFoldASCII(m, "mkcol") ||
		eqFoldASCII(m, "copy") || eqFoldASCII(m, "move") || eqFoldASCII(m, "lock") || eqFoldASCII(m, "unlock")
}

func recordMethod(raw []byte) bool {
	if len(raw) < 18 || len(raw) > 3*maxProofBytes {
		return false
	}
	i := findByte(raw[:min(len(raw), 10)], ' ')
	return i >= 3 && (isStandardHTTPMethodOverride(raw[:i]) || isWebDAVRecordMethod(raw[:i]))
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
	sp := findByte(line, ' ')
	r.method = line[:sp]
	r.targetAt = sp + 1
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
		case eqFoldASCII(key, "depth"):
			if eqFoldASCII(trimScalar(value), "infinity") {
				r.depthInfinity = true
			}
		case eqFoldASCII(key, "x-target"), eqFoldASCII(key, "destination"):
			tv := trimScalar(value)
			if sliceHasPrefixASCII(tv, "/etc/") || sliceHasPrefixASCII(tv, "/proc/") || sliceHasPrefixASCII(tv, "/var/run/") {
				r.targetEtc = true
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
	if r, ok := readRequestRecord(raw); ok {
		if isWebDAVRecordMethod(r.method) && (r.depthInfinity || r.targetEtc) {
			return recordMatch{scalarProof{ClassPathTraversal, "webdav_propfind_traversal"}, 0, len(raw), false}
		}
		targetPath, _, _ := takeOperand(r.target, '?')
		if hasToken(targetPath, "/../") || sliceHasSuffixASCII(targetPath, "/..") ||
			hasToken(targetPath, "..%2f") || hasToken(targetPath, "%2e%2e") {
			return recordMatch{scalarProof{ClassPathTraversal, "request_record_path_traversal"}, r.targetAt, r.targetAt + len(targetPath), false}
		}
		if p := pathNormalizationProof(targetPath, true); p.family != "" {
			return recordMatch{p, r.targetAt, r.targetAt + len(targetPath), false}
		}
		if sliceHasSuffixASCII(targetPath, "/actuator/env") || sliceHasSuffixASCII(targetPath, "/actuator/heapdump") {
			return recordMatch{scalarProof{ClassPathTraversal, "actuator_env_exposure"}, r.targetAt, r.targetAt + len(targetPath), false}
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
				if m := recordPairs(r.body, off); m.family != "" {
					return m
				}
			case eqFoldASCII(r.media, "application/json"), eqFoldASCII(r.media, "application/json-patch+json"),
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
				if len(r.media) == 0 && findByte(r.body, '=') > 0 && findByte(r.body, '\n') < 0 {
					if m := recordPairs(trimScalar(r.body), off); m.family != "" {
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
	if p := requestRecordProtocolProof(raw); p.family != "" {
		return recordMatch{p, 0, len(raw), false}
	}
	if p := bodyExcerptJSONProof(raw); p.family != "" {
		return recordMatch{p, 0, len(raw), false}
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
		pair, tail := takeRecordPair(query)
		off += len(pair)
		key, raw, has := takeOperand(pair, '=')
		if has && len(key) > 0 && len(key) <= 80 && len(raw) >= 4 && len(raw) <= 3*maxNumericView {
			if p, decoded := recordArgumentKeyed(key, raw); p.family != "" {
				return recordMatch{p, off - len(raw), off, decoded}
			}
		}
		off++
		query = tail
	}
	return
}

// Split an application/x-www-form-urlencoded or query slice on '&' parameter
// boundaries without tearing apart a complete inline HTML character reference
// (e.g. &#x27;, &#39;, &amp;) inside the current parameter value.
func takeRecordPair(query []byte) (pair, tail []byte) {
	seenEq := false
	for i := 0; i < len(query); i++ {
		if query[i] == '=' {
			seenEq = true
			continue
		}
		if query[i] == '&' {
			if seenEq {
				if adv := inlineHTMLCharRefLen(query[i:]); adv > 0 {
					i += adv - 1
					continue
				}
			}
			return query[:i], query[i+1:]
		}
	}
	return query, nil
}

func inlineHTMLCharRefLen(b []byte) int {
	if len(b) < 4 || b[0] != '&' {
		return 0
	}
	if b[1] == '#' {
		j := 2
		if j < len(b) && (b[j] == 'x' || b[j] == 'X') {
			j++
			start := j
			for j < len(b) && j-start < 6 && isHexChar(b[j]) {
				j++
			}
			if j > start && j < len(b) && b[j] == ';' {
				return j + 1
			}
			return 0
		}
		start := j
		for j < len(b) && j-start < 7 && jsonDigit(b[j]) {
			j++
		}
		if j > start && j < len(b) && b[j] == ';' {
			return j + 1
		}
		return 0
	}
	for _, ent := range [...]string{"&amp;", "&apos;", "&quot;", "&lt;", "&gt;"} {
		if len(b) >= len(ent) && eqFoldASCII(b[:len(ent)], ent) {
			return len(ent)
		}
	}
	return 0
}

func recordArgument(raw []byte) (scalarProof, bool) {
	return recordArgumentKeyed(nil, raw)
}

// Bind an operation to one complete argument. The same unaltered or
// folded grammar is used for direct values and nested values.
func recordArgumentKeyed(key, raw []byte) (scalarProof, bool) {
	var decoded [3 * maxNumericView]byte
	b, ok := singlePercentDecodeUTF8(raw, true, decoded[:0])
	if !ok || len(b) > maxNumericView {
		if nulDirectoryRecordArg(raw) {
			return scalarProof{ClassNoSQLiLDAPi, "directory_nul_filter"}, true
		}
		if p := uploadFilenameProof(raw, false); p.family != "" {
			return p, true
		}
		if p := percentNulSQLProof(raw, true); p.family != "" {
			return p, true
		}
		var overlong [maxNumericView]byte
		if n, hasOverlong := decodeOverlongASCIIPercent(raw, overlong[:]); hasOverlong {
			if p, _ := evalDecodedRecordArg(key, raw, overlong[:n], true); p.family != "" {
				return p, true
			}
		}
		var iis [maxNumericView]byte
		if n, hasIIS := foldIISUnicodePercent(raw, iis[:]); hasIIS {
			if p, _ := evalDecodedRecordArg(key, raw, iis[:n], true); p.family != "" {
				return p, true
			}
			if iisActiveTagElement(iis[:n]) {
				return scalarProof{ClassXSS, "encoded_markup"}, true
			}
		}
		return scalarProof{}, false
	}
	changed := len(raw) != len(b) || findByte(raw, '+') >= 0
	if p, dec := evalDecodedRecordArg(key, raw, b, changed); p.family != "" {
		return p, dec
	}
	cur := b
	var nested [2][maxNumericView]byte
	for pass := 0; pass < 2 && findByte(cur, '%') >= 0; pass++ {
		if n, hasIIS := foldIISUnicodePercent(cur, nested[pass][:]); hasIIS {
			if p, _ := evalDecodedRecordArg(key, raw, nested[pass][:n], true); p.family != "" {
				return p, true
			}
			if iisActiveTagElement(nested[pass][:n]) {
				return scalarProof{ClassXSS, "encoded_markup"}, true
			}
		}
		nxt, ok := singlePercentDecodeUTF8(cur, true, nested[pass][:0])
		if !ok || len(nxt) >= len(cur) || len(nxt) > maxNumericView {
			break
		}
		cur = nxt
		if p, _ := evalDecodedRecordArg(key, raw, cur, true); p.family != "" {
			return p, true
		}
		if eq := findByte(cur, '='); eq >= 1 && eq <= 24 && eq+4 < len(cur) && isASCIIAlphaByte(cur[0]) {
			keyOK := true
			for _, kc := range cur[1:eq] {
				if !sqlNameByte(kc) {
					keyOK = false
					break
				}
			}
			if keyOK {
				if p, _ := evalDecodedRecordArg(cur[:eq], raw, cur[eq+1:], true); p.family != "" {
					return p, true
				}
			}
		}
	}
	if findByte(b, '\\') >= 0 {
		var ubuf [maxNumericView]byte
		n := foldUnicodeHexEscapes(b, ubuf[:])
		if n >= 4 && n < len(b) {
			if p, _ := evalDecodedRecordArg(key, raw, ubuf[:n], true); p.family != "" {
				return p, true
			}
		}
	}
	if findByte(b, '&') >= 0 && findByte(b, ';') >= 0 {
		entCur := b
		var entBuf [2][maxNumericView]byte
		for pass := 0; pass < 2 && findByte(entCur, '&') >= 0; pass++ {
			n, decEnt := decodeHTMLCharRefsASCII(entCur, entBuf[pass][:])
			if !decEnt || n < 4 {
				break
			}
			entCur = entBuf[pass][:n]
			if p, _ := evalDecodedRecordArg(key, raw, entCur, true); p.family != "" {
				return p, true
			}
		}
	}
	return scalarProof{}, false
}

func evalDecodedRecordArg(key, raw, b []byte, changed bool) (scalarProof, bool) {
	if headerTransition(b) {
		return scalarProof{ClassCRLF, "scalar_header_transition"}, changed
	}
	if cp := encodedCRLFScalarProof(raw, b, false); cp.family != "" {
		return cp, true
	}
	b = trimScalar(b)
	if len(b) < 4 {
		return scalarProof{}, false
	}
	if role := assembledProgram(b); role != "" {
		return scalarProof{ClassCMDi, role}, changed
	}
	if role, folded := scalarTemplate(b); role != "" {
		return scalarProof{ClassSSTI, role}, changed || folded
	}
	if findByte(b, '\\') >= 0 && len(b) <= maxNumericView {
		var hbuf [maxNumericView]byte
		m := copy(hbuf[:], b)
		n := foldUnicodeHexEscapes(hbuf[:m], hbuf[:m])
		if n < m {
			if role, _ := scalarTemplate(hbuf[:n]); role != "" {
				return scalarProof{ClassSSTI, role}, true
			}
		}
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
	use := navigationDestination
	if len(key) > 0 && !routingKey(key) && (eqFoldASCII(key, "url") || eqFoldASCII(key, "uri") ||
		eqFoldASCII(key, "src") || eqFoldASCII(key, "endpoint") || eqFoldASCII(key, "webhook") ||
		eqFoldASCII(key, "proxy") || eqFoldASCII(key, "fetch")) {
		use = fetchDestination
	}
	if p := destinationProof(b, use, nil); p.family != "" {
		return p, changed
	}
	if sliceHasPrefixASCII(b, "javascript:") {
		inner := trimScalar(b[11:])
		if encodedBrowserDocument(inner, false) || browserScalar(b) != "" {
			return scalarProof{ClassXSS, "script_destination"}, changed
		}
	}
	if p := concealedEndpoint(b); p.family != "" {
		return p, true
	}
	if len(b) >= 5 && b[0] == '<' && (inlineBrowserAction(b) || browserScalar(b) != "") {
		return scalarProof{ClassXSS, "active_markup_region"}, changed
	}
	return scalarProof{}, false
}

func decodeOverlongASCIIPercent(raw, dst []byte) (int, bool) {
	if len(raw) < 8 || len(raw) > 3*maxNumericView {
		return 0, false
	}
	var tmp [maxNumericView]byte
	tn := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' {
			if i+2 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) || tn >= len(tmp) {
				return 0, false
			}
			tmp[tn] = (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			tn++
			i += 2
			continue
		}
		if c == '+' {
			c = ' '
		}
		if c < 0x20 || c == 0x7f || tn >= len(tmp) {
			return 0, false
		}
		tmp[tn] = c
		tn++
	}
	n := 0
	sawOverlong := false
	for i := 0; i < tn; {
		b0 := tmp[i]
		if b0 < 0x80 {
			if b0 < 0x20 || b0 == 0x7f || n >= len(dst) {
				return 0, false
			}
			dst[n] = b0
			n++
			i++
			continue
		}
		// 2-byte overlong UTF-8 for ASCII 0x00..0x7F: 1100000x 10xxxxxx
		if (b0 == 0xc0 || b0 == 0xc1) && i+1 < tn && (tmp[i+1]&0xc0) == 0x80 {
			cp := ((b0 & 0x1f) << 6) | (tmp[i+1] & 0x3f)
			if cp < 0x20 || cp >= 0x7f || n >= len(dst) {
				return 0, false
			}
			dst[n] = cp
			n++
			i += 2
			sawOverlong = true
			continue
		}
		// 3-byte overlong UTF-8 for ASCII 0x00..0x7F: 11100000 1000000x 10xxxxxx
		if b0 == 0xe0 && i+2 < tn && (tmp[i+1] == 0x80 || tmp[i+1] == 0x81) && (tmp[i+2]&0xc0) == 0x80 {
			cp := ((tmp[i+1] & 0x3f) << 6) | (tmp[i+2] & 0x3f)
			if cp < 0x20 || cp >= 0x7f || n >= len(dst) {
				return 0, false
			}
			dst[n] = cp
			n++
			i += 3
			sawOverlong = true
			continue
		}
		return 0, false
	}
	return n, sawOverlong && n >= 4
}

func foldIISUnicodePercent(raw, dst []byte) (int, bool) {
	if len(raw) < 6 || len(raw) > 3*maxNumericView {
		return 0, false
	}
	n := 0
	saw := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') &&
			raw[i+2] == '0' && raw[i+3] == '0' && isHexChar(raw[i+4]) && isHexChar(raw[i+5]) {
			v := (decodeHexNibble(raw[i+4]) << 4) | decodeHexNibble(raw[i+5])
			if v < 0x20 || v >= 0x7f || n >= len(dst) {
				return 0, false
			}
			dst[n] = v
			n++
			i += 5
			saw = true
			continue
		}
		if raw[i] == '%' && i+2 < len(raw) && isHexChar(raw[i+1]) && isHexChar(raw[i+2]) {
			v := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			if v < 0x20 || v >= 0x7f || n >= len(dst) {
				return 0, false
			}
			dst[n] = v
			n++
			i += 2
			continue
		}
		c := raw[i]
		if c == '+' {
			c = ' '
		}
		if n >= len(dst) {
			return 0, false
		}
		dst[n] = c
		n++
	}
	return n, saw && n >= 4
}

func decodeHTMLCharRefsASCII(src, dst []byte) (int, bool) {
	n := 0
	changed := false
	for i := 0; i < len(src); i++ {
		if src[i] == '&' {
			semi := findByte(src[i+1:], ';')
			if semi >= 2 && semi <= 8 {
				ent := src[i+1 : i+1+semi]
				var repl byte
				switch {
				case eqFoldASCII(ent, "apos"):
					repl = '\''
				case eqFoldASCII(ent, "quot"):
					repl = '"'
				case eqFoldASCII(ent, "amp"):
					repl = '&'
				case eqFoldASCII(ent, "lt"):
					repl = '<'
				case eqFoldASCII(ent, "gt"):
					repl = '>'
				case len(ent) >= 3 && ent[0] == '#' && (ent[1] == 'x' || ent[1] == 'X'):
					val := 0
					valid := true
					for _, hc := range ent[2:] {
						if !isHexChar(hc) {
							valid = false
							break
						}
						val = (val << 4) | int(decodeHexNibble(hc))
					}
					if valid && val >= 0x20 && val < 0x7f {
						repl = byte(val)
					}
				case len(ent) >= 2 && ent[0] == '#':
					val := 0
					valid := true
					for _, dc := range ent[1:] {
						if !jsonDigit(dc) {
							valid = false
							break
						}
						val = val*10 + int(dc-'0')
					}
					if valid && val >= 0x20 && val < 0x7f {
						repl = byte(val)
					}
				}
				if repl != 0 {
					if n >= len(dst) {
						return 0, false
					}
					dst[n] = repl
					n++
					i += semi + 1
					changed = true
					continue
				}
			}
		}
		if n >= len(dst) {
			return 0, false
		}
		dst[n] = src[i]
		n++
	}
	return n, changed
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
	if p := requestRecordSOAPProof(raw); p.family != "" {
		return p
	}
	if len(raw) > maxProofBytes || !recordMethod(raw) {
		return resourceMultilineLogProof(raw)
	}
	line, rest, found := takeOperand(raw, '\n')
	if !found || len(line) < 12 {
		return scalarProof{}
	}
	tLine := trimScalar(line)
	// 1. Explicit HTTP/0.9 with headers
	if sliceHasSuffixASCII(tLine, " http/0.9") && containsFoldSlice(rest, "host:") {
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
	for _, ver := range [...]string{" http/1.1 ", " http/1.0 "} {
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
	case eqFoldASCII(prevHdr, "x-forwarded-for"), eqFoldASCII(prevHdr, "via"):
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

func multipartFieldScriptProof(raw []byte) scalarProof {
	if len(raw) < 40 || len(raw) > maxProofBytes || !operandStarts(raw, "--") || !containsFoldSlice(raw, "content-disposition:") {
		return scalarProof{}
	}
	rem := raw
	for parts := 0; len(rem) > 0 && parts < 12; parts++ {
		line, rest, ok := takeOperand(rem, '\n')
		if !ok {
			break
		}
		rem = rest
		line = trimScalar(line)
		if !sliceHasPrefixASCII(line, "content-disposition:") || containsFoldSlice(line, "filename=") {
			continue
		}
		for hdrs := 0; hdrs < 4 && len(rem) > 0; hdrs++ {
			hline, hrest, hok := takeOperand(rem, '\n')
			if !hok {
				return scalarProof{}
			}
			rem = hrest
			if len(trimScalar(hline)) == 0 {
				valLine, _, vok := takeOperand(rem, '\n')
				if vok {
					val := trimScalar(valLine)
					if len(val) >= 14 && sliceHasPrefixASCII(val, "javascript:") &&
						(browserScalar(val) != "" || encodedBrowserDocument(trimScalar(val[11:]), false)) {
						return scalarProof{ClassXSS, "script_destination"}
					}
				}
				break
			}
		}
	}
	return scalarProof{}
}
