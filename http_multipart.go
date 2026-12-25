package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"mime/quotedprintable"
	"strconv"
	"strings"
)

// MIME parameter names are insensitive to ASCII case. Boundary values are
// not. Parse each parameter once and keep quoted semicolons inside the value.
type mimeParams struct {
	boundary, altBoundary, name, filename, altFilename, extended, charset []byte
	cont                                                                  [4][]byte
	hasCont, malformed                                                    bool
}

func parseMIMEParams(line []byte) mimeParams {
	var p mimeParams
	_, rest, _ := bytes.Cut(line, []byte(";"))
	for len(rest) > 0 {
		rest = bytes.TrimLeft(rest, " \t")
		end := bytes.IndexAny(rest, "=;")
		if end <= 0 || rest[end] != '=' {
			p.malformed = true
			if end < 0 {
				break
			}
			rest = rest[end+1:]
			continue
		}
		key := bytes.TrimRight(rest[:end], " \t")
		rest = bytes.TrimLeft(rest[end+1:], " \t")
		var val []byte
		quoted := false
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			quoted = true
			q := rest[0]
			if len(rest) >= 4 && rest[1] == q && rest[2] != ';' {
				j := 2
				for j+1 < len(rest) && !(rest[j] == q && rest[j+1] == q) {
					j++
				}
				if j+1 < len(rest) && j > 2 {
					p.malformed = true
					val = rest[1 : j+1]
					var extra []byte
					extra, rest, _ = bytes.Cut(rest[j+2:], []byte(";"))
					if len(bytes.Trim(extra, " \t")) != 0 {
						p.malformed = true
					}
					goto assignParam
				}
			}
			rest = rest[1:]
			i := 0
			for i < len(rest) && rest[i] != q {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				i++
			}
			val = rest[:i]
			if i == len(rest) {
				p.malformed = true
				rest = nil
			} else {
				var extra []byte
				extra, rest, _ = bytes.Cut(rest[i+1:], []byte(";"))
				if len(bytes.Trim(extra, " \t")) != 0 {
					p.malformed = true
				}
			}
		} else {
			val, rest, _ = bytes.Cut(rest, []byte(";"))
			val = bytes.TrimRight(val, " \t")
		}
	assignParam:
		var dest *[]byte
		switch {
		case httpEqualFold(key, "boundary"):
			// Split comma-chained media types (e.g., "boundary=B1, multipart/form-data; boundary=B2")
			if cIdx := bytes.IndexByte(val, ','); !quoted && cIdx > 0 {
				p.malformed = true
				val = bytes.TrimRight(val[:cIdx], " \t\"'")
			}
			dest = &p.boundary
		case httpEqualFold(key, "name"):
			dest = &p.name
		case httpEqualFold(key, "filename"):
			dest = &p.filename
		case httpEqualFold(key, "filename*"):
			dest = &p.extended
		case len(key) >= 10 && len(key) <= 11 && httpHasPrefixFold(key, "filename*"):
			d := key[9] - '0'
			if d < 4 && (len(key) == 10 || key[10] == '*') {
				p.cont[d] = val
				p.hasCont = true
			}
			continue
		case httpEqualFold(key, "charset"):
			dest = &p.charset
		default:
			continue
		}
		if *dest != nil {
			p.malformed = true
			if dest == &p.boundary && len(val) > 0 && !bytes.Equal(p.boundary, val) {
				p.altBoundary = val
			} else if dest == &p.filename && len(val) > 0 && !bytes.Equal(p.filename, val) {
				p.altFilename = val
			}
			continue
		}
		*dest = val
	}
	return p
}

// splitMIMEPart accepts a whole boundary line only. A matching string in
// the middle of a field or at the start of a longer token is part of it.
func splitMIMEPart(b, delim []byte) (part, rest []byte, closed, found bool) {
	for from := 0; from < len(b); {
		offset := bytes.Index(b[from:], delim)
		if offset < 0 {
			break
		}
		i := from + offset
		from = i + 1
		if i != 0 && b[i-1] != '\n' {
			continue
		}
		tail := b[i+len(delim):]
		last := bytes.HasPrefix(tail, []byte("--"))
		if last {
			tail = tail[2:]
		}
		tail = bytes.TrimLeft(tail, " \t")
		switch {
		case bytes.HasPrefix(tail, []byte("\r\n")):
			tail = tail[2:]
		case bytes.HasPrefix(tail, []byte("\n")):
			tail = tail[1:]
		case last && len(tail) == 0:
		default:
			continue
		}
		if i > 0 {
			i--
			if i > 0 && b[i-1] == '\r' {
				i--
			}
		}
		return b[:i], tail, last, true
	}
	return b, nil, false, false
}

func (pb *httpParamBatch) multipartIssue() {
	if pb.regions != nil && pb.regions.screen {
		pb.stats.mark(HTTPMultipartFraming)
	}
}

func dissectMultipartBody2x(body, rawCT []byte, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (int, bool) {
	params := parseMIMEParams(rawCT)
	if params.malformed {
		pb.multipartIssue()
	}
	// A form-data part needs a named field. Other MIME containers
	// identify parts by their position, and may omit Content-Disposition.
	media, _, _ := bytes.Cut(rawCT, []byte(";"))
	media = trimASCIISpaceBytes(media)
	requireName := !(httpEqualFold(media, "multipart/mixed") || httpEqualFold(media, "multipart/related") || httpEqualFold(media, "multipart/alternative"))
	slotStart := len(pb.slots)
	added, ok := dissectMultipartWithBoundary(body, params.boundary, pb, sketch, limit, false, requireName)
	if len(params.altBoundary) > 0 && added < limit {
		// Dual-boundary parser-differential defense (e.g., boundary=Safe; boundary=Evil):
		// dissect under the secondary boundary as well so neither backend view can smuggle unseen parts.
		altAdded, altOK := dissectMultipartWithBoundary(body, params.altBoundary, pb, sketch, limit-added, true, requireName)
		added += altAdded
		ok = ok || altOK
		if altOK && pb.regions != nil && pb.regions.screen && pb.regions.members.proof.family == "" && len(pb.slots) > slotStart {
			pb.regions.members = memberObservation{proof: scalarProof{ClassFileUpload, "dual_boundary_conflict"}, slot: slotStart}
		}
	}
	return added, ok
}

func dissectMultipartWithBoundary(body, boundaryParam []byte, pb *httpParamBatch, sketch *httpTokenSketch, limit int, isAlt, requireName bool) (int, bool) {
	var buf [maxMultipartBoundaryBytes + 2]byte
	var delim, rem []byte
	var closed, ok bool
	if len(boundaryParam) > 0 && len(boundaryParam) <= len(buf)-2 {
		delim = append(append(buf[:0], '-', '-'), boundaryParam...)
	}
	if !isAlt {
		// Inspect the opening line before looking for later delimiters. A
		// malformed opener must not turn the first part into a preamble.
		first, tail := nextHTTPLine(body[:min(len(body), 1024)])
		first = bytes.TrimRight(first, " \t")
		if !bytes.Equal(first, delim) && isMIMEPartHeaderStart(tail) {
			switch {
			case len(delim) > 0 && bytes.HasSuffix(first, delim):
				pb.multipartIssue()
				_, rem = nextHTTPLine(body)
				ok = true
			case len(first) >= 3 && len(first) <= len(buf) && bytes.HasPrefix(first, []byte("--")):
				pb.multipartIssue()
				delim = first
			}
		}
	}
	if !ok && len(delim) > 0 {
		_, rem, closed, ok = splitMIMEPart(body, delim)
	}
	if !ok {
		if !isAlt {
			pb.multipartIssue()
		}
		return 0, false
	}
	partCap := 64
	if pb.regions != nil && pb.regions.screen {
		partCap = 256
	}
	added, parts := 0, 0
	for !closed && len(rem) > 0 && added < limit && parts < partCap {
		var part []byte
		part, rem, closed, ok = splitMIMEPart(rem, delim)
		parts++
		if !ok {
			pb.stats.mark(HTTPMultipartFraming)
		}
		if len(part) == 0 {
			pb.multipartIssue()
			continue
		}
		added += pb.addMIMEPart(part, sketch, parts-1, limit-added, requireName)
	}
	if !closed {
		if ok && len(rem) > 0 && (added >= limit || parts >= partCap) {
			pb.stats.mark(HTTPFieldLimit)
		} else {
			pb.stats.mark(HTTPMultipartFraming)
		}
	}
	return added, parts > 0
}

func (pb *httpParamBatch) partName(name, suffix string) string {
	if pb.regions == nil || len(name)+len(suffix) > len(pb.arena)-pb.arenaUsed {
		return name + suffix
	}
	dst := pb.allocScratch(len(name) + len(suffix))
	copy(dst, name)
	copy(dst[len(name):], suffix)
	return pb.fieldString(dst)
}

func (pb *httpParamBatch) partValue(name string, b []byte, legacyLimit int) {
	value := b
	if pb.regions == nil || !pb.regions.screen {
		value = b[:min(len(b), legacyLimit)]
	}
	pb.addBytes(LocBody, name, pb.fieldString(value), b)
}

func pageFile(name, media []byte) bool {
	if len(name) > 255 || !httpEqualFold(media, "application/octet-stream") && !httpEqualFold(media, "text/html") {
		return false
	}
	base, ext, ok := bytes.Cut(name, []byte("."))
	return ok && len(base) > 0 && (httpEqualFold(ext, "html") || httpEqualFold(ext, "htm")) && dataFilename(base)
}

func (pb *httpParamBatch) addMIMEPart(part []byte, sketch *httpTokenSketch, ordinal, limit int, requireName bool) int {
	head, body := splitHTTPHeadBody(part)
	if body == nil {
		pb.multipartIssue()
	}
	var disp mimeParams
	var ct, cte []byte
	var disposition, foldedDisp bool
	added := 0
	for len(head) > 0 {
		var ln []byte
		ln, head = nextHTTPLine(head)
		if len(head) > 0 && (head[0] == ' ' || head[0] == '\t') {
			pb.multipartIssue()
			unfolded := pb.decodeSpace(min(len(ln)+len(head)+4, 512))
			unfolded = append(unfolded, ln...)
			for len(head) > 0 && (head[0] == ' ' || head[0] == '\t') {
				var cont []byte
				cont, head = nextHTTPLine(head)
				cont = trimASCIISpaceBytes(cont)
				if len(unfolded)+1+len(cont) <= 512 {
					unfolded = append(unfolded, ' ')
					unfolded = append(unfolded, cont...)
				}
			}
			ln = unfolded
			foldedDisp = true
		}
		key, v, ok := bytes.Cut(ln, []byte(":"))
		if !ok || !httpFieldName(key) {
			pb.multipartIssue()
			continue
		}
		v = trimASCIISpaceBytes(v)
		switch {
		case httpEqualFold(key, "content-disposition"):
			if disposition {
				pb.multipartIssue()
			}
			disp = parseMIMEParams(v)
			if disp.malformed {
				pb.multipartIssue()
			}
			disposition = true
		case httpEqualFold(key, "content-type"):
			if ct != nil {
				pb.multipartIssue()
			}
			ct = v
			if bytes.IndexAny(v, "<>'\"\x60${}();|\\") >= 0 && added < limit {
				pb.partValue("multipart@content-type", v, 256)
				added++
			}
		case httpEqualFold(key, "content-transfer-encoding"):
			if cte != nil {
				pb.multipartIssue()
			}
			cte = v
		}
	}
	name := pb.fieldString(disp.name)
	if name == "" {
		if requireName {
			pb.multipartIssue()
		}
		name = "part_" + strconv.Itoa(ordinal)
	} else if pb.regions == nil {
		sketch.addPrefixLowerBytes("MP:", disp.name)
	}
	screen := pb.regions != nil && pb.regions.screen
	if screen && disp.extended == nil && disp.hasCont {
		total := 0
		for _, seg := range disp.cont {
			total += len(seg)
		}
		if total > 0 && total <= 512 {
			joined := pb.decodeSpace(total)
			for _, seg := range disp.cont {
				joined = append(joined, seg...)
			}
			disp.extended = joined
		}
	}
	if screen && (disp.filename != nil || disp.extended != nil || cte != nil) {
		pb.regions.timingHost = nil
	}
	if screen && added < limit && (isSuspiciousParamKeyBytes(disp.name) || bytes.IndexByte(disp.name, '%') >= 0) {
		pb.current.component = httpNameOnly
		pb.partValue("multipart@name", disp.name, 256)
		pb.current.component = httpValueOnly
		added++
	}
	fnSlot := -1
	pb.current.filename = true
	if len(disp.filename) > 0 && added < limit {
		prevSlots := len(pb.slots)
		pb.partValue(pb.partName(name, "@filename"), disp.filename, 256)
		if len(pb.slots) > prevSlots {
			fnSlot = prevSlots
		}
		added++
		if screen && added < limit {
			if dec2047, ok := decodeRFC2047Word(disp.filename, pb); ok && len(dec2047) > 0 {
				pb.partValue(pb.partName(name, "@filename_decoded"), dec2047, 256)
				added++
			}
		}
	}
	if screen && len(disp.altFilename) > 0 && added < limit {
		prevSlots := len(pb.slots)
		pb.partValue(pb.partName(name, "@filename_alt"), disp.altFilename, 256)
		if len(pb.slots) > prevSlots && pb.regions.members.proof.family == "" {
			pb.regions.members = memberObservation{proof: scalarProof{ClassFileUpload, "double_filename_spoof"}, slot: prevSlots}
		}
		added++
	}
	if len(disp.extended) > 0 && added < limit && (len(disp.filename) == 0 || screen) {
		suffix := "@filename"
		if len(disp.filename) > 0 {
			suffix += "*"
		}
		prevSlots := len(pb.slots)
		pb.partValue(pb.partName(name, suffix), disp.extended, 256)
		if fnSlot < 0 && len(pb.slots) > prevSlots {
			fnSlot = prevSlots
		}
		added++
		if screen && added < limit {
			if dec2231, ok := decodeRFC2231Value(disp.extended, pb); ok && len(dec2231) > 0 {
				prevDec := len(pb.slots)
				pb.partValue(pb.partName(name, suffix+"_decoded"), dec2231, 256)
				if len(pb.slots) > prevDec {
					fnSlot = prevDec
				}
				added++
			}
		}
	}
	pb.current.filename = false
	checkMultipartUploadMeta := func(partBody []byte) {
		if !screen || fnSlot < 0 || pb.regions.members.proof.family != "" {
			return
		}
		fn := disp.filename
		if len(fn) == 0 {
			fn = disp.extended
		}
		if foldedDisp {
			if dot := findLastByte(fn, '.'); dot > 0 && isExecExt(fn[dot+1:]) {
				pb.regions.members = memberObservation{proof: scalarProof{ClassFileUpload, "folded_disposition_script_upload"}, slot: fnSlot}
				return
			}
		}
		if len(partBody) >= 30 {
			if p := archiveStructuralProof(partBody); p.family != "" {
				pb.regions.members = memberObservation{proof: p, slot: fnSlot}
				return
			}
		}
		if len(ct) > 0 && len(fn) >= 5 && fn[0] != '.' {
			if dot := findLastByte(fn, '.'); dot > 0 && isSafePathStem(fn[:dot]) {
				ext := fn[dot+1:]
				if isPrimaryScriptExt(ext) {
					if httpHasPrefixFold(ct, "image/") ||
						(httpHasPrefixFold(ct, "text/plain") && !(eqFoldASCII(ext, "asp") && isPassiveASPTemplateBody(partBody))) {
						fam := ClassFileUpload
						if eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "asmx") {
							fam = ClassCodeWebShell
						}
						pb.regions.members = memberObservation{proof: scalarProof{fam, "mime_disguised_script_upload"}, slot: fnSlot}
						return
					}
					if httpHasPrefixFold(ct, "application/octet-stream") && eqFoldASCII(ext, "asp") && hasToken(partBody, "<%@ page") {
						pb.regions.members = memberObservation{proof: scalarProof{ClassFileUpload, "octet_stream_script_upload"}, slot: fnSlot}
						return
					}
				} else if isSafeTailExt(ext) && !isExecExt(ext) && isExecMIMEToken(ct) {
					pb.regions.members = memberObservation{proof: scalarProof{ClassFileUpload, "mime_extension_mismatch"}, slot: fnSlot}
					return
				}
			}
		}
	}
	if len(body) == 0 {
		checkMultipartUploadMeta(nil)
		return added
	}
	if added >= limit {
		pb.stats.mark(HTTPFieldLimit)
		return added
	}
	maxBytes := maxDeobfuscatedHTTPBodyBytes
	if screen {
		maxBytes = pb.regions.decodeBytes
	}
	if httpEqualFold(cte, "base64") {
		body = pb.decodeMIMEBase64(body, maxBytes)
	} else if screen && httpEqualFold(cte, "quoted-printable") {
		result := readAllBounded(quotedprintable.NewReader(bytes.NewReader(body)), maxBytes)
		if result.issue != 0 {
			pb.stats.mark(result.issue)
		}
		if result.usable() {
			body = result.data
		}
	} else if len(cte) > 0 && !httpEqualFold(cte, "binary") && !httpEqualFold(cte, "7bit") && !httpEqualFold(cte, "8bit") {
		pb.multipartIssue()
	}
	if screen && httpHasPrefixFold(ct, "multipart/") {
		pb.multipartIssue()
	}
	if screen {
		var dec []byte
		var changed bool
		var issue HTTPScanIssue
		switch {
		case containsMIMEFoldASCII(ct, "utf-16") || containsMIMEFoldASCII(ct, "utf-7"):
			dec, changed, issue = pb.normalizeCharset(body, internLowerContentType(ct), maxBytes, true)
		case httpHasPrefixFold(ct, "text/") && containsMIMEFoldASCII(ct, "charset"):
			dec, changed, issue = pb.declaredText(body, internLowerContentType(ct), maxBytes)
		}
		if issue != 0 {
			pb.stats.mark(issue)
		}
		if changed {
			body = dec
			pb.regions.timingHost = nil
		}
	}
	checkMultipartUploadMeta(body)
	if screen && pb.screenMedia(body) || !screen && pb.isPureBinaryMediaWithoutPolyglot(body) {
		return added
	}
	trim := trimASCIISpaceBytes(body)
	declaredJSON := containsMIMEFoldASCII(ct, "json")
	format := jsonSingle
	if screen {
		if declaredJSON {
			media, _, _ := strings.Cut(pb.fieldString(ct), ";")
			declaredJSON, format = jsonMedia(strings.ToLower(media))
		}
		if !declaredJSON {
			format = jsonInText
		}
	}
	if len(trim) == 0 {
		if screen && declaredJSON {
			pb.stats.mark(HTTPJSONFraming)
		}
		return added
	}
	if declaredJSON || screen && looksLikeJSONContainer(trim) || !screen && (trim[0] == '{' || trim[0] == '[') {
		if screen {
			pb.regions.memberPart = disp.filename == nil && disp.extended == nil && len(disp.name) > 0
		}
		c, _ := scanJSONLeaves2x(trim, nil, "", pb, sketch, limit-added, format)
		if screen {
			pb.regions.memberPart = false
		}
		return added + c
	}
	if screen {
		// An oversized attachment must not consume the entire remaining
		// field budget. Keep a bounded prefix and leave room for siblings.
		r := pb.regions
		maxBytes = max(maxBytes, r.bulkField)
		if remaining := r.maxBytes - r.used; r.maxBytes > 0 && len(body) > remaining {
			maxBytes = min(maxBytes, remaining/2)
			pb.stats.mark(HTTPPayloadLimit)
		}
	}
	if len(body) > maxBytes {
		if maxBytes == 0 {
			pb.stats.OmittedFields++
			return added
		}
		if !screen || len(body) > pb.regions.decodeBytes {
			pb.stats.mark(HTTPBodyDecodeLimit)
		}
		body = body[:maxBytes]
		pb.current.truncated = true
	}
	pb.current.fileContent = len(disp.filename) > 0 || len(disp.extended) > 0
	// Bind the declared file role before releasing this part. A sibling
	// filename, an alternate disposition or a transfer codec cannot confer it.
	pb.current.pagePart = screen && requireName && disp.extended == nil && cte == nil &&
		len(disp.name) > 0 && len(disp.filename) > 0 && len(body) <= maxHTMLExampleBytes &&
		pagePrefix(body) && pageFile(disp.filename, ct)
	pb.partValue(name, body, 512)
	pb.current.fileContent, pb.current.pagePart = false, false
	pb.current.truncated = false
	return added + 1
}

// Bound output, not the number of input bytes before whitespace removal.
// A malformed or partial transfer coding cannot silently clear a request.
func (pb *httpParamBatch) decodeMIMEBase64(b []byte, maxBytes int) []byte {
	capacity := min(base64.StdEncoding.DecodedLen(len(b)), maxBytes)
	dec := make([]byte, 0, capacity)
	var group [4]byte
	var buf [3]byte
	j := 0
	padded := false
	for _, c := range b {
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if padded {
			pb.multipartIssue()
			return b
		}
		group[j] = c
		j++
		if j == 4 {
			n, err := base64.StdEncoding.Decode(buf[:], group[:])
			if err != nil {
				pb.multipartIssue()
				return b
			}
			if n > maxBytes-len(dec) {
				pb.stats.mark(HTTPBodyDecodeLimit)
				return append(dec, buf[:maxBytes-len(dec)]...)
			}
			dec = append(dec, buf[:n]...)
			j, padded = 0, n < 3
		}
	}
	if j != 0 {
		pb.multipartIssue()
		return b
	}
	return dec
}

// Match both ends of the binary envelope. A MIME label or filename is
// insufficient. Unrecognized files still take the regular payload path.
// This is a dispatch hint, not image validation or content sanitization.
func mediaEnvelope(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	switch b[0] {
	case 0x89:
		return len(b) >= 45 && bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")) &&
			bytes.HasSuffix(b, []byte("\x00\x00\x00\x00IEND\xaeB\x60\x82"))
	case 0xff:
		return b[1] == 0xd8 && b[2] == 0xff && b[len(b)-2] == 0xff && b[len(b)-1] == 0xd9
	case 'G':
		return (bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a"))) && b[len(b)-1] == ';'
	case 'R':
		return bytes.HasPrefix(b, []byte("RIFF")) && uint64(binary.LittleEndian.Uint32(b[4:])) == uint64(len(b)-8) &&
			bytes.Equal(b[8:12], []byte("WEBP")) && bytes.HasPrefix(b[12:], []byte("VP8"))
	}
	return false
}

// An ordinary image needs no text embedding. Cover every admitted byte in
// one protocol pass. The media budget is shared by all parts of a request.
func (pb *httpParamBatch) screenMedia(b []byte) bool {
	if !mediaEnvelope(b) {
		return false
	}
	r := pb.regions
	n := min(len(b), r.decodeBytes-pb.stats.MediaBytes)
	if n < len(b) {
		pb.stats.mark(HTTPMediaLimit)
	}
	pb.stats.MediaParts++
	if n == 0 {
		return true
	}
	pb.stats.MediaBytes += n
	hr := getRulesEngine().http()
	sc := pb.wire.scanWire(hr.httpWireProg, b[:n], &pb.stats)
	f := &hr.httpWireFlags
	script := sc.HasFlag(f.mediaScript)
	if sc.HasFlag(f.mediaActive) || script && sc.HasFlag(f.mediaEndScript) || hasPharPolyglotArchive(b[:n]) {
		r.activeUpload = true
	} else if script || sc.HasFlag(f.mediaMarkup) {
		r.uploadMarkup = true
	}
	return true
}
