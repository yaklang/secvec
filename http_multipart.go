package secvec

import (
	"bytes"
	"encoding/base64"
	"mime/quotedprintable"
	"strconv"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func (pb *httpParamBatch) multipartIssue() {
	if pb.regions != nil && pb.regions.screen {
		pb.stats.mark(HTTPMultipartFraming)
	}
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
	pb.addPrefixValue(LocBody, name, pb.fieldString(value), b)
}

func pageFile(name []byte, media plans.PartMedia) bool {
	if len(name) > 255 || !media.Has(plans.PartPage) {
		return false
	}
	base, ext, ok := bytes.Cut(name, []byte("."))
	return ok && len(base) > 0 && (httpEqualFold(ext, "html") || httpEqualFold(ext, "htm")) && dataFilename(base)
}

func (pb *httpParamBatch) addMIMEPart(body []byte, h *partProjection, sketch *httpTokenSketch, ordinal, limit int, requireName bool) int {
	disp, ct, cte := h.disp, h.ct, h.cte
	added := 0
	if h.marked != nil && added < limit {
		pb.partValue("multipart@content-type", h.marked, 256)
		added++
		for _, value := range h.more {
			if added >= limit {
				break
			}
			pb.partValue("multipart@content-type", value, 256)
			added++
		}
	}
	name := pb.fieldString(disp.Name)
	if name == "" {
		if requireName {
			pb.multipartIssue()
		}
		name = "part_" + strconv.Itoa(ordinal)
	} else if pb.regions == nil {
		if disp.NameSpelling.Present {
			sketch.recordHash(disp.NameFoldedHash)
		} else {
			pb.stats.mark(HTTPMultipartFraming)
			pb.pool.unavailable = true
		}
	}
	screen := pb.regions != nil && pb.regions.screen
	if screen && disp.Extended == nil && disp.HasCont {
		total := 0
		for _, seg := range disp.Cont {
			total += len(seg)
		}
		if total > 0 && total <= 512 {
			joined := pb.decodeSpace(total)
			for _, seg := range disp.Cont {
				joined = append(joined, seg...)
			}
			disp.Extended = joined
		}
	}
	if screen && (disp.Filename != nil || disp.Extended != nil || cte != nil) {
		pb.regions.timingHost = nil
	}
	if screen && added < limit && disp.ProjectName {
		pb.current.component = httpNameOnly
		pb.partValue("multipart@name", disp.Name, 256)
		pb.current.component = httpValueOnly
		added++
	}
	fnSlot := -1
	bindUpload := pb.current.container != httpEmbeddedParts
	pb.current.filename = bindUpload
	pb.current.partShape = modelPartName
	if len(disp.Filename) > 0 && added < limit {
		prevSlots := len(pb.slots)
		pb.partValue(pb.partName(name, "@filename"), disp.Filename, 256)
		if len(pb.slots) > prevSlots {
			fnSlot = prevSlots
		}
		added++
		if screen && added < limit {
			if dec2047, ok := decodeRFC2047Word(disp.Filename, pb); ok && len(dec2047) > 0 {
				pb.partValue(pb.partName(name, "@filename_decoded"), dec2047, 256)
				added++
			}
		}
	}
	if screen && len(disp.AltFilename) > 0 && added < limit {
		prevSlots := len(pb.slots)
		pb.partValue(pb.partName(name, "@filename_alt"), disp.AltFilename, 256)
		if len(pb.slots) > prevSlots && pb.regions.members.proof.family == "" {
			pb.regions.members = memberObservation{proof: scalarProof{ClassFileUpload, "double_filename_spoof"}, slot: prevSlots}
		}
		added++
	}
	if len(disp.Extended) > 0 && added < limit && (len(disp.Filename) == 0 || screen) {
		suffix := "@filename"
		if len(disp.Filename) > 0 {
			suffix += "*"
		}
		prevSlots := len(pb.slots)
		pb.partValue(pb.partName(name, suffix), disp.Extended, 256)
		if fnSlot < 0 && len(pb.slots) > prevSlots {
			fnSlot = prevSlots
		}
		added++
		if screen && added < limit {
			if dec2231, ok := decodeRFC2231Value(disp.Extended, pb); ok && len(dec2231) > 0 {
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
	pb.current.partShape = 0
	checkMultipartUploadMeta := func(partBody []byte) {
		if !screen || !bindUpload || fnSlot < 0 || pb.regions.members.proof.family != "" {
			return
		}
		fn := disp.Filename
		if len(fn) == 0 {
			fn = disp.Extended
		}
		if h.folded {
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
					if h.media.Has(plans.PartImage) ||
						(h.media.Has(plans.PartPlain) && !(eqFoldASCII(ext, "asp") && isPassiveASPTemplateBody(partBody))) {
						fam := ClassFileUpload
						if eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "asmx") {
							fam = ClassCodeWebShell
						}
						pb.regions.members = memberObservation{proof: scalarProof{fam, "mime_disguised_script_upload"}, slot: fnSlot}
						return
					}
					if h.media.Has(plans.PartBinary) && eqFoldASCII(ext, "asp") && hasToken(partBody, "<%@ page") {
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
	if h.transfer == plans.PartBase64 {
		body = pb.decodeMIMEBase64(body, maxBytes)
	} else if screen && h.transfer == plans.PartQuotedPrintable {
		result := readAllBounded(quotedprintable.NewReader(bytes.NewReader(body)), maxBytes)
		if result.issue != 0 {
			pb.stats.mark(result.issue)
		}
		if result.usable() {
			body = result.data
		}
	} else if len(cte) > 0 && h.transfer == 0 {
		pb.multipartIssue()
	}
	if screen && h.media.Has(plans.PartNested) {
		pb.multipartIssue()
	}
	if screen {
		var dec []byte
		var changed bool
		var issue HTTPScanIssue
		switch {
		case h.media.Has(plans.PartUTF):
			dec, changed, issue = pb.normalizeCharset(body, ragel.FoldASCIIString(pb.fieldString(ct), false), maxBytes, true)
		case h.media.Has(plans.PartText) && h.media.Has(plans.PartCharset):
			dec, changed, issue = pb.declaredText(body, ragel.FoldASCIIString(pb.fieldString(ct), false), maxBytes)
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
	declaredJSON := h.media.Has(plans.PartRawJSON)
	format := jsonSingle
	if screen {
		if declaredJSON {
			declaredJSON = h.media.Has(plans.PartJSON | plans.PartJSONLines)
			if h.media.Has(plans.PartJSONLines) {
				format = jsonLines
			}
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
			pb.regions.memberPart = disp.Filename == nil && disp.Extended == nil && len(disp.Name) > 0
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
	if len(disp.Filename) > 0 || len(disp.Extended) > 0 {
		pb.current.partShape = modelPartContent
	}
	pb.current.fileContent = bindUpload && pb.current.partShape == modelPartContent
	// Bind the declared file role before releasing this part. A sibling
	// filename, an alternate disposition or a transfer codec cannot confer it.
	pb.current.pagePart = bindUpload && screen && requireName && disp.Extended == nil && cte == nil &&
		len(disp.Name) > 0 && len(disp.Filename) > 0 && len(body) <= maxHTMLExampleBytes &&
		pagePrefix(body) && pageFile(disp.Filename, h.media)
	// Part names have independent physical lifetimes. Bind their committed
	// role to this part only. A decoded transfer body is the actual operand.
	prior := pb.current.keyFacts
	if len(disp.Name) > 0 && disp.NameSpelling.Present {
		key := disp.NameSpelling
		pb.current.keyFacts = committedKey(len(name), key.Classes, key.Forms, key.Hash)
		if pb.regions == nil {
			pb.commitHints(vecplan.AssignmentEvidence(key.Forms, 0, 0), false)
			if vecplan.NeedsCount(key, len(body)) {
				pb.countSlots = append(pb.countSlots, len(pb.slots))
			}
		}
	}
	pb.partValue(name, body, 512)
	pb.current.keyFacts = prior
	pb.current.fileContent, pb.current.pagePart = false, false
	pb.current.partShape = 0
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

var mediaEnvelopePlan = func() *ragel.BinaryEnvelopePlan {
	p, err := ragel.CompileBinaryEnvelopePlan(ragel.BinaryEnvelopeSpec{
		Rules: []ragel.BinaryEnvelopeRule{
			{ID: 1, MinLen: 45, Prefix: []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), Suffix: []byte("\x00\x00\x00\x00IEND\xaeB\x60\x82")},
			{ID: 2, MinLen: 16, Prefix: []byte{0xff, 0xd8, 0xff}, Suffix: []byte{0xff, 0xd9}},
			{ID: 3, MinLen: 16, Prefix: []byte("GIF87a"), Suffix: []byte(";")},
			{ID: 4, MinLen: 16, Prefix: []byte("GIF89a"), Suffix: []byte(";")},
			{ID: 5, MinLen: 16, Prefix: []byte("RIFF"), HasLEUint32Len: true, LEUint32LenOffset: 4, LEUint32LenDelta: 8, OffsetChecks: []ragel.OffsetCheck{{Offset: 8, Bytes: []byte("WEBP")}, {Offset: 12, Bytes: []byte("VP8")}}},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Match both ends of the binary envelope. A MIME label or filename is
// insufficient. Unrecognized files still take the regular payload path.
// This is a dispatch hint, not image validation or content sanitization.
func mediaEnvelope(b []byte) bool {
	_, ok := mediaEnvelopePlan.Match(b)
	return ok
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
