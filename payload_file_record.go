package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// fileRecordFrame consumes exactly one metadata line and one MIME line.
func fileRecordFrame(b []byte) (ext, media, body []byte) {
	if len(b) < 30 || len(b) > 2048 || !sliceHasPrefixASCII(b, "filename=") {
		return nil, nil, nil
	}
	name, rest, ok := takeOperand(b[9:], '\n')
	if !ok || len(name) == 0 || len(name) > 144 {
		return nil, nil, nil
	}
	cr := name[len(name)-1] == '\r'
	if cr {
		name = name[:len(name)-1]
	}
	stem, ext, ok := takeOperand(name, '.')
	if !ok || len(stem) == 0 || !dataFilename(stem) {
		return nil, nil, nil
	}
	media, body, ok = takeOperand(rest, '\n')
	if !ok || !sliceHasPrefixASCII(media, "content-type:") {
		return nil, nil, nil
	}
	if cr {
		if media[len(media)-1] != '\r' || !operandStarts(body, "\r\n") {
			return nil, nil, nil
		}
		media, body = media[:len(media)-1], body[2:]
	} else {
		if len(body) == 0 || body[0] != '\n' || media[len(media)-1] == '\r' {
			return nil, nil, nil
		}
		body = body[1:]
	}
	media = trimASCIISpaceBytes(media[13:])
	if len(body) < 4 {
		return nil, nil, nil
	}
	return ext, media, body
}

// A textual file summary can contain a single MIME declaration. It is
// neither an actual multipart attachment nor a way to validate binary
// uploads. A disposition, additional header, active suffix or opaque body
// disqualifies it. Only the CRLF interpretation can be resolved here.
func plainFileRecord(b []byte) bool {
	ext, media, body := fileRecordFrame(b)
	if body == nil {
		return false
	}
	switch string(ext) {
	case "txt":
		return eqFoldASCII(media, "text/plain") && dataDescription(body)
	case "csv":
		return eqFoldASCII(media, "text/csv") && plainCSV(body)
	case "json":
		return eqFoldASCII(media, "application/json") && dataJSONRecord(body, nil, 0)
	case "pdf":
		if !eqFoldASCII(media, "application/pdf") || len(body) < 11 || !operandStarts(body, "%PDF-") ||
			!jsonDigit(body[5]) || body[6] != '.' || !jsonDigit(body[7]) {
			return false
		}
		body = body[8:]
		if operandStarts(body, "\r\n") {
			body = body[2:]
		} else if len(body) > 0 && body[0] == '\n' {
			body = body[1:]
		}
	case "png":
		if !eqFoldASCII(media, "image/png") || !operandStarts(body, "\u0089PNG\r\n\x1a\n") {
			return false
		}
		body = body[len("\u0089PNG\r\n\x1a\n"):]
	case "jpg", "jpeg":
		const start = "\u00ff\u00d8\u00ff\u00e0 JFIF"
		const end = "\u00ff\u00d9"
		if !eqFoldASCII(media, "image/jpeg") || !operandStarts(body, start) {
			return false
		}
		body = body[len(start):]
		if len(body) >= len(end) && string(body[len(body)-len(end):]) == end {
			body = body[:len(body)-len(end)]
		}
	case "mp4":
		if !eqFoldASCII(media, "video/mp4") || !operandStarts(body, "ftypmp4") || len(body) < 8 || !jsonDigit(body[7]) {
			return false
		}
		body = body[8:]
	case "docx", "xlsx", "pptx":
		const office = "application/vnd.openxmlformats-officedocument."
		kind := "wordprocessingml.document"
		if string(ext) == "xlsx" {
			kind = "spreadsheetml.sheet"
		} else if string(ext) == "pptx" {
			kind = "presentationml.presentation"
		}
		if !sliceHasPrefixASCII(media, office) || !eqFoldASCII(media[len(office):], kind) || !operandStarts(body, "PK\x03\x04") {
			return false
		}
		body = body[4:]
	default:
		return false
	}
	return dataDescription(body)
}

func dataFilename(b []byte) bool {
	for len(b) > 0 {
		if b[0] == '-' || b[0] == '_' {
			b = b[1:]
			continue
		}
		n := cellGlyph(b, true)
		if n == 0 {
			return false
		}
		b = b[n:]
	}
	return true
}

// Require a short prose description. The whitelist excludes markup,
// formulas, encoded separators, paths, additional fields and controls.
func dataDescription(b []byte) bool {
	if len(b) > 512 {
		return false
	}
	words := 0
	letter := false
	for len(b) > 0 {
		if b[0] == ' ' || b[0] == ',' || b[0] == '.' || b[0] == '-' || b[0] == '_' {
			letter = false
			b = b[1:]
			continue
		}
		n := cellGlyph(b, true)
		if n == 0 {
			return false
		}
		if !letter && !jsonDigit(b[0]) {
			words++
		}
		letter = true
		b = b[n:]
	}
	return words >= 2
}

// Literal quotes use the same key, label and object stack as entity
// records. Only the delimiter and primitive reader differ. A partial
// field, second record or duplicate key cannot certify a file summary.
func dataJSONRecord(b []byte, tokens []morpheme.Atom, base int) bool {
	if len(b) < 6 || len(b) > maxEntityRecord || b[0] != '{' || b[1] != '"' || b[len(b)-1] != '}' {
		return false
	}
	var s entityRecordState
	s.Reset()
	for i := 2; i < len(b); {
		c := b[i]
		if s.depth == 0 || c == '&' {
			return false
		}
		switch {
		case c == '"':
			if s.width != 0 || s.quoted && s.key && !fileProperty(b[i-s.size:i]) || !s.quote() {
				return false
			}
			// A fully delimited asset name is also a data leaf. Only
			// the sidecar can attest the end, never search for a quote.
			if s.quoted && !s.key && len(tokens) > 0 {
				for len(tokens) > 0 && int(tokens[0].RawStart) < base+i {
					tokens = tokens[1:]
				}
				if len(tokens) > 0 && int(tokens[0].RawStart) == base+i && tokens[0].Kind == morpheme.AtomStringLiteralCandidate {
					end := int(tokens[0].RawEnd) - base - 1
					if end > i+1 && end < len(b) && b[end] == '"' && passiveAsset(b[i+1:end]) {
						i = end - 1
					}
				}
			}
		case !s.quoted && c == ' ':
		case !s.quoted && (jsonDigit(c) || c == '-' || c == 't' || c == 'f' || c == 'n'):
			i = s.g.readScalar(b, i)
			if s.g.bad {
				return false
			}
			continue
		default:
			if !s.consume(c) {
				return false
			}
		}
		i++
	}
	return s.depth == 0 && !s.g.bad && s.g.state.AfterValue()
}

func fileProperty(b []byte) bool {
	switch argumentMember(b) {
	case vecplan.MemberUser, vecplan.MemberUserName:
		return true
	case vecplan.MemberIdentity:
		return eqFoldASCII(b, "id")
	case vecplan.MemberOther:
		return dataProperty(b) && !eqFoldASCII(b, "script") && !eqFoldASCII(b, "eval")
	}
	return false
}

// plainHTTPMessageKind verifies a complete, closed RFC 9112 HTTP/1.1 request
// or status-response record with unique RFC 9110 headers, explicit body
// framing on requests, and a closed passive payload grammar. It returns ""
// when unverified, or one of "request", "response", "redirect", "html_response".
func plainHTTPMessageKind(b []byte) string {
	if len(b) < 24 || len(b) > 1024 {
		return ""
	}
	var fields [8]ragel.RecordHTTPLine
	isReq := string(b[:5]) != "HTTP/"
	f := plainRecordPlan.Read(b, !isReq, fields[:], nil)
	if !f.Separated || f.BareBreak || f.Status&ragel.Overflow != 0 || f.Lines == 0 {
		return ""
	}
	body := b[f.BodyStart:]
	var e plans.StartLine
	e.Project(&f.First, !isReq)
	readOnlyMethod := false
	statusCode := 0
	if isReq {
		if e.End <= 14 || !e.RecordValid || !e.HTTP1 || e.Unusual || e.RecordLower || e.RecordVersion != "HTTP/1.1" {
			return ""
		}
		readOnlyMethod = e.RecordMethod == "GET" || e.RecordMethod == "HEAD"
		if (!readOnlyMethod && e.RecordMethod != "POST") || !validPlainOriginPath(b[e.Record.Start:e.Record.End]) {
			return ""
		}
	} else {
		statusCode = e.Code
		if !plainStatusReason(b[:e.End], statusCode) {
			return ""
		}
	}

	const (
		hdrHost uint32 = 1 << iota
		hdrContentLength
		hdrTransferEncoding
		hdrContentType
		hdrAuthorization
		hdrProxyAuthorization
		hdrXRequestID
		hdrXMethodOverride
		hdrCacheControl
		hdrConnection
		hdrUserAgent
		hdrAccept
		hdrLocation
	)
	var seen uint32
	clVal := -1
	ctype := ""
	var boundary []byte
	prevXReqID := false
	for i := range fields[:f.Lines] {
		h := &fields[i]
		if h.Empty() {
			return ""
		}
		line := b[h.Start:h.End]
		if line[0] == ' ' {
			if !prevXReqID || len(body) != 0 || !plainASCIITokenRange(line[1:], 1, 32, false) {
				return ""
			}
			prevXReqID = false
			continue
		}
		prevXReqID = false
		// The closed vocabulary contains only canonical token names.
		if !h.Valid || h.ID == 0 || h.Delimiter+2 > h.End || b[h.Delimiter+1] != ' ' {
			return ""
		}
		val := b[h.Delimiter+2 : h.End]
		trimmed := h.ValueStart == h.Delimiter+2 && h.ValueEnd == h.End
		var bit uint32
		switch recordHeaders.Name(h.ID) {
		case "host":
			if !isReq || !plainDottedAuthority(val) {
				return ""
			}
			bit = hdrHost
		case "content-length":
			if !trimmed || !h.Numeric || len(val) > 5 || len(val) > 1 && val[0] == '0' || h.Decimal > 4096 {
				return ""
			}
			clVal = h.Decimal
			bit = hdrContentLength
		case "transfer-encoding":
			if !trimmed || h.ValueClass&recordChunked == 0 {
				return ""
			}
			bit = hdrTransferEncoding
		case "content-type":
			if !trimmed {
				return ""
			}
			kind, bnd := plainRecordType(b, h, isReq)
			if kind == "" {
				return ""
			}
			ctype, boundary = kind, bnd
			bit = hdrContentType
		case "authorization":
			if !plainBearerToken(val) {
				return ""
			}
			bit = hdrAuthorization
		case "proxy-authorization":
			if !plainBearerToken(val) {
				return ""
			}
			bit = hdrProxyAuthorization
		case "x-request-id":
			if !plainASCIITokenRange(val, 1, 64, true) {
				return ""
			}
			prevXReqID = true
			bit = hdrXRequestID
		case "x-http-method-override":
			if string(val) != "GET" && string(val) != "HEAD" {
				return ""
			}
			bit = hdrXMethodOverride
		case "cache-control":
			if !plainCacheControlValue(val) {
				return ""
			}
			bit = hdrCacheControl
		case "connection":
			if !eqFoldASCII(val, "close") && !eqFoldASCII(val, "keep-alive") {
				return ""
			}
			bit = hdrConnection
		case "user-agent":
			if !plainClientHeaderValue(val) {
				return ""
			}
			bit = hdrUserAgent
		case "accept":
			if !plainClientHeaderValue(val) {
				return ""
			}
			bit = hdrAccept
		case "location":
			if isReq || (statusCode != 301 && statusCode != 302) || !plainHTTPSLocation(val) {
				return ""
			}
			bit = hdrLocation
		default:
			return ""
		}
		if seen&bit != 0 {
			return ""
		}
		seen |= bit
	}
	if isReq && seen&hdrHost == 0 {
		return ""
	}
	hasCL, hasTE := seen&hdrContentLength != 0, seen&hdrTransferEncoding != 0
	if hasCL && hasTE {
		return ""
	}
	if readOnlyMethod && (len(body) != 0 || hasTE || (hasCL && clVal != 0)) {
		return ""
	}
	if isReq && len(body) > 0 && ctype != "multipart" && !hasCL && !hasTE {
		return ""
	}
	var chunkBuf [1024]byte
	if hasTE {
		ub, ok := decodePlainChunkedBody(body, chunkBuf[:0])
		if !ok {
			return ""
		}
		body = ub
	} else if hasCL && isReq {
		if (clVal == 0) != (len(body) == 0) {
			return ""
		}
	}
	if len(body) == 0 {
		if seen&hdrLocation != 0 {
			return "redirect"
		}
		if isReq {
			return "request"
		}
		return "response"
	}
	switch ctype {
	case "json":
		if !plainFlatJSONObject(body) {
			return ""
		}
	case "form":
		if !plainFlatFormBody(body) {
			return ""
		}
	case "text":
		if !plainSingleLineText(body) {
			return ""
		}
	case "":
		if !hasTE || !(plainSingleLineText(body) || plainFlatJSONObject(body) || plainFlatFormBody(body)) {
			return ""
		}
	case "html":
		if isReq || !plainStatusHeadingHTML(body) {
			return ""
		}
		return "html_response"
	case "multipart":
		if !plainSingleTextMultipart(body, boundary) {
			return ""
		}
	default:
		return ""
	}
	if isReq {
		return "request"
	}
	return "response"
}

func hasBareCROrLF(b []byte) bool {
	for _, c := range b {
		if c == '\r' || c == '\n' {
			return true
		}
	}
	return false
}

func plainStatusReason(line []byte, code int) bool {
	if len(line) < 14 || string(line[:9]) != "HTTP/1.1 " || line[12] != ' ' {
		return false
	}
	reason := string(line[13:])
	switch code {
	case 200:
		return reason == "OK"
	case 204:
		return reason == "No Content"
	case 301:
		return reason == "Moved Permanently"
	case 302:
		return reason == "Found"
	case 304:
		return reason == "Not Modified"
	case 404:
		return reason == "Not Found"
	}
	return false
}

func validPlainOriginPath(p []byte) bool {
	if len(p) == 0 || len(p) > 128 || p[0] != '/' {
		return false
	}
	if len(p) == 1 {
		return true
	}
	rest := p[1:]
	for len(rest) > 0 {
		slash := findByte(rest, '/')
		var seg []byte
		last := slash < 0
		if last {
			seg, rest = rest, nil
		} else {
			seg, rest = rest[:slash], rest[slash+1:]
			if len(rest) == 0 {
				return false
			}
		}
		if len(seg) == 0 || seg[0] == '.' {
			return false
		}
		if last {
			if dot := findByte(seg, '.'); dot >= 0 {
				ext := string(seg[dot+1:])
				if dot == 0 || (ext != "html" && ext != "txt") {
					return false
				}
				seg = seg[:dot]
			}
		}
		if !plainASCIITokenRange(seg, 1, 64, false) {
			return false
		}
	}
	return true
}

func plainASCIITokenRange(b []byte, minLen, maxLen int, allowDot bool) bool {
	if len(b) < minLen || len(b) > maxLen {
		return false
	}
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' && c != '_' && (!allowDot || c != '.') {
			return false
		}
	}
	return true
}

func plainDottedAuthority(b []byte) bool {
	if len(b) < 4 || len(b) > 96 {
		return false
	}
	host := b
	if colon := findByte(b, ':'); colon >= 0 {
		port, ok := plainBoundedDecimal(b[colon+1:], 65535)
		if !ok || port < 10 {
			return false
		}
		host = b[:colon]
	}
	dots, hasAlpha, segLen := 0, false, 0
	for _, c := range host {
		if c == '.' {
			if segLen == 0 {
				return false
			}
			dots++
			segLen = 0
			continue
		}
		if isASCIIAlphaByte(c) {
			hasAlpha = true
			segLen++
		} else if jsonDigit(c) || c == '-' {
			segLen++
		} else {
			return false
		}
	}
	return dots >= 1 && segLen > 0 && hasAlpha
}

func plainBoundedDecimal(b []byte, maxVal int) (int, bool) {
	if len(b) == 0 || len(b) > 5 || (len(b) > 1 && b[0] == '0') {
		return 0, false
	}
	n := 0
	for _, c := range b {
		if !jsonDigit(c) {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n <= maxVal
}

func plainRecordType(b []byte, h *ragel.RecordHTTPLine, isReq bool) (string, []byte) {
	switch c := h.ValueClass; {
	case c&recordTextType != 0:
		return "text", nil
	case c&recordJSON != 0:
		return "json", nil
	case c&recordForm != 0:
		return "form", nil
	case !isReq && c&recordHTML != 0:
		return "html", nil
	case c&recordFormData != 0:
		a := h.Parameter
		if a.Role == plans.MIMEBoundary && !a.Quoted && a.ValueStart == h.ValueStart+len(recordBoundaryPrefix) && a.ValueEnd == h.ValueEnd {
			bnd := b[a.ValueStart:a.ValueEnd]
			if plainASCIITokenRange(bnd, 3, 40, false) {
				return "multipart", bnd
			}
		}
	}
	return "", nil
}

func plainBearerToken(val []byte) bool {
	const prefix = "Bearer "
	return len(val) > len(prefix) && string(val[:len(prefix)]) == prefix &&
		plainASCIITokenRange(val[len(prefix):], 4, 128, true)
}

func plainCacheControlValue(val []byte) bool {
	if len(val) == 0 || len(val) > 48 {
		return false
	}
	for _, c := range val {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' && c != '=' && c != ',' && c != ' ' {
			return false
		}
	}
	return true
}

func plainClientHeaderValue(val []byte) bool {
	if len(val) == 0 || len(val) > 96 {
		return false
	}
	for i, c := range val {
		if i+1 < len(val) && ((c == '.' && val[i+1] == '.') || (c == '/' && val[i+1] == '/')) {
			return false
		}
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '/' && c != '*' && c != '+' &&
			c != ',' && c != ';' && c != '=' && c != '_' && c != ' ' && c != '(' && c != ')' && c != '-' {
			return false
		}
	}
	return true
}

func plainHTTPSLocation(val []byte) bool {
	const scheme = "https://"
	if len(val) <= len(scheme) || len(val) > 160 || string(val[:len(scheme)]) != scheme {
		return false
	}
	rest := val[len(scheme):]
	slash := findByte(rest, '/')
	if slash < 0 {
		return plainDottedAuthority(rest)
	}
	return plainDottedAuthority(rest[:slash]) && validPlainOriginPath(rest[slash:])
}

func decodePlainChunkedBody(b, dst []byte) ([]byte, bool) {
	var r ragel.ChunkReader
	if r.Reset(plans.RequestChunks(), 0, 1024-len(dst)) != nil {
		return nil, false
	}
	var e ragel.ChunkEvent
	for pos := 0; !r.Done(); {
		n, ok, err := r.Next(b[pos:], true, &e)
		if err != nil {
			return nil, false
		}
		pos += n
		if !ok {
			continue
		}
		switch e.Kind {
		case ragel.ChunkSize:
			if e.Status != 0 || e.Line.Extension || e.Line.Digits > 4 || e.Line.Size > 512 {
				return nil, false
			}
		case ragel.ChunkData:
			dst = append(dst, b[e.Data.RawStart:e.Data.RawEnd]...)
		case ragel.ChunkTrailer:
			return nil, false
		}
	}
	f := r.Facts()
	if f.Status != 0 || !f.Complete || f.Trailers != 0 || f.Next != len(b) {
		return nil, false
	}
	return dst, true
}

func httpExcerptSensitiveKey(k []byte) bool {
	if len(k) == 0 || len(k) > 32 || !isASCIIAlphaByte(k[0]) {
		return true
	}
	for _, c := range k[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' {
			return true
		}
	}
	switch {
	case eqFoldASCII(k, "role"), eqFoldASCII(k, "roles"), eqFoldASCII(k, "admin"),
		eqFoldASCII(k, "is_admin"), eqFoldASCII(k, "isadmin"), eqFoldASCII(k, "privilege"),
		eqFoldASCII(k, "permissions"), eqFoldASCII(k, "otp"), eqFoldASCII(k, "replay"),
		eqFoldASCII(k, "token"), eqFoldASCII(k, "jwt"), eqFoldASCII(k, "cmd"),
		eqFoldASCII(k, "command"), eqFoldASCII(k, "exec"), eqFoldASCII(k, "query"),
		eqFoldASCII(k, "sql"), eqFoldASCII(k, "url"), eqFoldASCII(k, "uri"),
		eqFoldASCII(k, "redirect"), eqFoldASCII(k, "callback"), eqFoldASCII(k, "template"),
		eqFoldASCII(k, "proto"), eqFoldASCII(k, "constructor"), eqFoldASCII(k, "prototype"),
		eqFoldASCII(k, "script"), eqFoldASCII(k, "eval"), eqFoldASCII(k, "tenant"),
		eqFoldASCII(k, "org"), eqFoldASCII(k, "account_id"):
		return true
	}
	return false
}

func plainFlatJSONObject(b []byte) bool {
	if len(b) < 6 || len(b) > 512 || b[0] != '{' || b[len(b)-1] != '}' || hasBareCROrLF(b) || findByte(b, '\\') >= 0 {
		return false
	}
	var keys [6][]byte
	nkeys := 0
	i := 1
	skipSpace := func() {
		for i < len(b)-1 && b[i] == ' ' {
			i++
		}
	}
	for {
		skipSpace()
		if i >= len(b)-1 || b[i] != '"' || nkeys >= len(keys) {
			return false
		}
		i++
		kStart := i
		for i < len(b)-1 && b[i] != '"' {
			i++
		}
		if i >= len(b)-1 {
			return false
		}
		key := b[kStart:i]
		if httpExcerptSensitiveKey(key) {
			return false
		}
		for _, prev := range keys[:nkeys] {
			if sameFoldBytes(prev, key) {
				return false
			}
		}
		keys[nkeys] = key
		nkeys++
		i++
		skipSpace()
		if i >= len(b)-1 || b[i] != ':' {
			return false
		}
		i++
		skipSpace()
		if i >= len(b)-1 {
			return false
		}
		switch c := b[i]; {
		case c == '"':
			i++
			vStart := i
			for i < len(b)-1 && b[i] != '"' {
				i++
			}
			if i >= len(b)-1 || !plainJSONStringScalar(b[vStart:i]) {
				return false
			}
			i++
		case operandStarts(b[i:], "true"):
			i += 4
		case operandStarts(b[i:], "false"):
			i += 5
		case jsonDigit(c):
			dStart := i
			for i < len(b)-1 && jsonDigit(b[i]) {
				i++
			}
			if i-dStart > 1 && b[dStart] == '0' {
				return false
			}
			if i < len(b)-1 && b[i] == '.' {
				i++
				fStart := i
				for i < len(b)-1 && jsonDigit(b[i]) {
					i++
				}
				if i == fStart {
					return false
				}
			}
			if i-dStart > 12 {
				return false
			}
		default:
			return false
		}
		skipSpace()
		if i == len(b)-1 {
			return nkeys >= 1
		}
		if b[i] != ',' {
			return false
		}
		i++
	}
}

func plainJSONStringScalar(b []byte) bool {
	if len(b) > 64 {
		return false
	}
	for len(b) > 0 {
		c := b[0]
		if c == ' ' || c == '.' || c == '_' || c == '-' || c == '!' || c == '?' || c == ',' {
			b = b[1:]
			continue
		}
		n := cellGlyph(b, true)
		if n == 0 {
			return false
		}
		b = b[n:]
	}
	return true
}

func sameFoldBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

func plainFlatFormBody(b []byte) bool {
	if len(b) < 3 || len(b) > 256 || hasBareCROrLF(b) {
		return false
	}
	var keys [6][]byte
	nkeys := 0
	rest := b
	for len(rest) > 0 {
		if nkeys >= len(keys) {
			return false
		}
		var pair []byte
		if amp := findByte(rest, '&'); amp >= 0 {
			pair, rest = rest[:amp], rest[amp+1:]
			if len(rest) == 0 {
				return false
			}
		} else {
			pair, rest = rest, nil
		}
		eq := findByte(pair, '=')
		if eq <= 0 || eq+1 >= len(pair) {
			return false
		}
		key, val := pair[:eq], pair[eq+1:]
		if httpExcerptSensitiveKey(key) || len(val) > 64 {
			return false
		}
		for _, prev := range keys[:nkeys] {
			if sameFoldBytes(prev, key) {
				return false
			}
		}
		for _, c := range val {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '+' && c != '.' && c != '_' && c != '-' {
				return false
			}
		}
		keys[nkeys] = key
		nkeys++
	}
	return nkeys >= 1
}

func plainSingleLineText(b []byte) bool {
	if len(b) == 0 || len(b) > 128 {
		return false
	}
	hasAlpha := false
	for _, c := range b {
		if isASCIIAlphaByte(c) {
			hasAlpha = true
		} else if !jsonDigit(c) && c != ' ' && c != ',' && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return hasAlpha
}

func plainStatusHeadingHTML(b []byte) bool {
	if len(b) < 10 || len(b) > 57 || !operandStarts(b, "<h1>") || string(b[len(b)-5:]) != "</h1>" {
		return false
	}
	inner := b[4 : len(b)-5]
	for _, c := range inner {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != ' ' {
			return false
		}
	}
	return true
}
