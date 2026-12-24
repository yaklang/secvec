package secvec

// A field may itself be a request excerpt, for example in a gateway log.
// Its URL separators belong to the excerpt. Find their byte boundaries
// before decoding values. Never pass the excerpt back to a detector or
// use it to establish anything about the *outer* request's framing.
type requestRecord struct {
	target, body, media []byte
	targetAt            int
}

func recordMethod(raw []byte) bool {
	if len(raw) < 18 || len(raw) > 3*maxProofBytes {
		return false
	}
	i := findByte(raw[:8], ' ')
	return i >= 3 && isStandardHTTPMethodOverride(raw[:i])
}

func readRequestRecord(raw []byte) (r requestRecord, ok bool) {
	if len(raw) > maxProofBytes || !recordMethod(raw) {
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
			media, _, _ := takeOperand(value, ';')
			r.media = trimScalar(media)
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
		case eqFoldASCII(r.media, "application/json"), len(r.media) == 0 && len(trimScalar(r.body)) >= 8 && (trimScalar(r.body)[0] == '{' || trimScalar(r.body)[0] == '['):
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
		}
	}
	return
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
		return scalarProof{}, false
	}
	changed := len(raw) != len(b) || findByte(raw, '+') >= 0
	if headerTransition(b) {
		return scalarProof{ClassCRLF, "scalar_header_transition"}, changed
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
