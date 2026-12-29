//go:build minirehs_regions

package secvec

import (
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// A path is not form data. A filename is not a document body. Each
// has its own grammar and must be seen in full before assigning a role.
func (w *HTTPRegionWorkspace) captureLocationProof(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) {
	if f.loc == LocPath && !m.truncated && !m.overflow && !m.broken {
		if reqPath := w.frame.batch.wireIntegrity.reqPath; len(reqPath) >= 4 && len(reqPath) <= 576 {
			if p := w.frame.batch.wireIntegrity.path.normal; p.family != "" {
				tr := ragel.TrackRaw
				if st.URLEncBytes != 0 || w.frame.batch.wireIntegrity.path.facts.Seen&(1<<vecplan.PathWirePercent) != 0 {
					tr = ragel.TrackDecoded
				}
				w.recordFieldProof(index, f.loc, p.behavior(), tr)
				return
			}
		}
		if f.name == "_uri_path" {
			return
		}
	}
	width := out.Width()
	if !m.semanticValue() || m.fileContent || (m.invalidEscapes != 0 && !(m.filename && m.container == httpMultipart && st.URLEncBytes == 0)) || !isFullFieldScanMeta(width, f, m, st) {
		return
	}
	if m.filename {
		if f.loc == LocBody && m.container == httpMultipart {
			if st.NullBytes == 0 && m.preCleanFlags&preCleanFilenameLaunch != 0 {
				w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackRaw)
				return
			}
			if m.preFilenameBeh != 0 {
				tr := ragel.TrackRaw
				if st.URLEncBytes != 0 || m.preCleanFlags&preCleanFilenamePercent != 0 {
					tr = ragel.TrackDecoded
				}
				w.recordFieldProof(index, f.loc, HTTPBehavior(m.preFilenameBeh), tr)
				return
			}
			if st.NullBytes == 0 && !st.HasFences {
				if m.preFilenameCleanBeh != 0 {
					w.recordFieldProof(index, f.loc, HTTPBehavior(m.preFilenameCleanBeh), ragel.TrackRaw)
					return
				}
				if st.HasDecoded && st.NormLen > 0 && acts.Available(ragel.TrackDecoded) {
					lexDec := outLexBits(out, ragel.TrackDecoded)
					if lexDec&(1<<lexServerScript) != 0 {
						w.recordFieldProof(index, f.loc, HTTPBehaviorServerScript, ragel.TrackDecoded)
						return
					}
					if lexDec&(1<<lexUploadConfig) != 0 {
						w.recordFieldProof(index, f.loc, HTTPBehaviorFileUpload, ragel.TrackDecoded)
						return
					}
				}
			}
		}
		return
	}
	if st.NullBytes != 0 || f.loc != LocPath || f.name == "_uri_path" || width > 576 {
		return
	}
	if m.preCleanFlags&preCleanPathInterrupted != 0 {
		w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackRaw)
		return
	}
	pathTailSpec := ragel.SplitTailSpec{
		MaxBytes:       576,
		MinPrefixLen:   1,
		WordClassifier: httpCmdOpWords,
		Percent:        viewPctLitUTF8,
		DecodeForm:     st.URLEncBytes > 0,
	}
	if sf, ok := pathTailSpec.EvalOn(out, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 576}); ok &&
		sf.HasShellSep && !sf.HasLeadingNewline && !sf.HasNUL && sf.TailWordExact && sf.TailWordBits != 0 {
		tr := ragel.TrackRaw
		if st.URLEncBytes > 0 {
			tr = ragel.TrackDecoded
		}
		w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, tr)
		return
	}
	if st.HasDecoded && st.URLEncBytes > 0 && st.NestedLayers <= 1 && !st.QueryPlusDecoded && st.NormLen > 0 &&
		acts.Available(ragel.TrackDecoded) {
		if sf, ok := out.RescanViews().EvalScalarView(ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 576}, ragel.ScalarViewSpec{
			MaxBytes: 576,
			Literals: httpScalarProofMask,
		}); ok && sf.LiteralHitsLo&(1<<scBitCMD) != 0 {
			w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackDecoded)
		}
	}
}

func (w *HTTPRegionWorkspace) prepareUploadContext(fd *FlowDissection, b *httpParamBatch) {
	w.preUploadSlot, w.preUploadBeh, w.preUploadReady = 0, 0, false
	if !w.context.screen {
		return
	}
	if (fd.Method == "GET" || fd.Method == "HEAD" || fd.Method == "POST") && len(fd.RawPath) >= 10 && w.budget.pathField > 0 {

		// A form handler under an upload directory is a destination. On
		// submission the script extension alone says nothing about what
		// the client sent. Preserve filename, content and stronger path
		// evidence, including double extensions.
		if p := b.wireIntegrity.path.upload; p.family != "" && !(fd.Method == "POST" && p.chain == "uploaded_script_path") {
			slot := w.budget.pathField - 1
			if uint(slot) < uint(len(b.slots)) && b.slots[slot].loc == LocPath {
				w.preUploadSlot, w.preUploadBeh, w.preUploadReady = slot, p.behavior(), true
				return
			}
		}
	}
	n := len(b.slots)
	if n < 2 || n > 16 || len(w.views.fields) < n || len(b.rawSlices) < n {
		return
	}
	for locIdx := 0; locIdx < 2; locIdx++ {
		targetLoc := LocQuery
		if locIdx == 1 {
			targetLoc = LocBody
		}
		fnSlot, ctSlot, bodySlot := -1, -1, -1
		var fnPrefix, ctPrefix string
		var fnContainer uint8
		for i := 0; i < n; i++ {
			f := &b.slots[i]
			if f.loc != targetLoc {
				continue
			}
			m := &w.views.fields[i]
			if !m.semanticValue() || m.identifier || m.broken || m.truncated || m.container == httpMultipart {
				continue
			}
			prefix, leaf := splitJSONKeyLeaf(f.name)
			switch {
			case isUploadFilenameKey(leaf) && fnSlot < 0:
				fnSlot, fnPrefix, fnContainer = i, prefix, m.container
			case isUploadContentTypeKey(leaf) && ctSlot < 0 && (fnSlot < 0 || prefix == fnPrefix && m.container == fnContainer):
				ctSlot, ctPrefix = i, prefix
				if fnSlot < 0 {
					fnContainer = m.container
				}
			case isUploadBodyKey(leaf) && bodySlot < 0:
				bodySlot = i
			}
		}
		if fnSlot < 0 || ctSlot < 0 || fnPrefix != ctPrefix || w.views.fields[fnSlot].container != w.views.fields[ctSlot].container {
			continue
		}
		var fnBuf, ctBuf [256]byte
		fn := decodeUploadTupleScalar(b.rawSlices[fnSlot], targetLoc, w.views.fields[fnSlot].container, fnBuf[:0])
		ct := decodeUploadTupleScalar(b.rawSlices[ctSlot], targetLoc, w.views.fields[ctSlot].container, ctBuf[:0])
		if len(fn) < 5 || len(ct) < 6 || fn[0] == '.' {
			continue
		}
		dot := findLastByte(fn, '.')
		if dot <= 0 || !isSafePathStem(fn[:dot]) {
			continue
		}
		ext := fn[dot+1:]
		if isPrimaryScriptExt(ext) {
			var bBuf [512]byte
			var bodyDec []byte
			if bodySlot >= 0 {
				bodyDec = decodeUploadTupleScalar(b.rawSlices[bodySlot], targetLoc, w.views.fields[bodySlot].container, bBuf[:0])
			}
			if sliceHasPrefixASCII(ct, "image/") ||
				(sliceHasPrefixASCII(ct, "text/plain") && !(eqFoldASCII(ext, "asp") && isPassiveASPTemplateBody(bodyDec))) {
				beh := HTTPBehaviorFileUpload
				if eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "asmx") {
					beh = HTTPBehaviorServerScript
				}
				w.preUploadSlot, w.preUploadBeh, w.preUploadReady = fnSlot, beh, true
				return
			}
			if sliceHasPrefixASCII(ct, "application/octet-stream") {
				allowOctet := !eqFoldASCII(ext, "asp") && !eqFoldASCII(ext, "ashx")
				if !allowOctet && len(bodyDec) > 0 {
					allowOctet = hasToken(bodyDec, "<%@ page")
				}
				if allowOctet {
					w.preUploadSlot, w.preUploadBeh, w.preUploadReady = fnSlot, HTTPBehaviorFileUpload, true
					return
				}
			}
		} else if isSafeTailExt(ext) && !isExecExt(ext) && isExecMIMEToken(ct) {
			w.preUploadSlot, w.preUploadBeh, w.preUploadReady = ctSlot, HTTPBehaviorFileUpload, true
			return
		}
	}
}

func (w *HTTPRegionWorkspace) commitUploadContext(b *httpParamBatch) {
	if !w.preUploadReady || !w.context.screen || w.context.evidence.Kind != 0 ||
		w.context.telemetry.active || w.context.securityReport.active {
		return
	}
	if uint(w.preUploadSlot) < uint(len(b.slots)) {
		w.recordFieldProof(w.preUploadSlot, b.slots[w.preUploadSlot].loc, w.preUploadBeh, ragel.TrackRaw)
	}
}

func splitJSONKeyLeaf(name string) (prefix, leaf string) {
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '.' {
			return name[:i], name[i+1:]
		}
	}
	return "", name
}

func isUploadFilenameKey(k string) bool {
	b := unsafe.Slice(unsafe.StringData(k), len(k))
	return eqFoldASCII(b, "filename") || eqFoldASCII(b, "file") || eqFoldASCII(b, "file_name") || eqFoldASCII(b, "upload_file")
}

func isUploadContentTypeKey(k string) bool {
	b := unsafe.Slice(unsafe.StringData(k), len(k))
	return eqFoldASCII(b, "content_type") || eqFoldASCII(b, "contenttype") || eqFoldASCII(b, "content-type") ||
		eqFoldASCII(b, "mime") || eqFoldASCII(b, "mime_type") || eqFoldASCII(b, "mimetype")
}

func isUploadBodyKey(k string) bool {
	b := unsafe.Slice(unsafe.StringData(k), len(k))
	return eqFoldASCII(b, "content") || eqFoldASCII(b, "body") || eqFoldASCII(b, "data")
}

func decodeUploadTupleScalar(raw []byte, loc ParamLocation, c uint8, dst []byte) []byte {
	raw = trimScalar(raw)
	if len(raw) == 0 || len(raw) > cap(dst) {
		return raw
	}
	if (loc == LocQuery || c == httpForm) && (findByte(raw, '%') >= 0 || findByte(raw, '+') >= 0) {
		if dec, ok := singlePercentDecodeKeepNul(raw, true, dst); ok {
			return trimScalar(dec)
		}
	}
	if c == httpJSON && findByte(raw, '\\') >= 0 {
		if dec, ok := decodeJSONField(raw, dst, false); ok {
			return trimScalar(dec)
		}
	}
	return raw
}

// The substitution must close before the file extension. Never remove
// a suffix from a bare word: it could be part of the executable name.
func filenameLaunch(raw []byte) bool {
	if len(raw) < 5 || len(raw) > 255 {
		return false
	}
	i := 0
	for i < len(raw) && (sqlNameByte(raw[i]) || raw[i] == '-' || raw[i] == '.') {
		i++
	}
	if i == len(raw) {
		return false
	}
	v := raw[i:]
	stop := byte(0x60)
	if v[0] == '$' && len(v) > 1 && v[1] == '(' {
		stop = ')'
	} else if v[0] != 0x60 {
		return false
	}
	z := findByte(v[1:], stop)
	if z < 1 || !processOutput(v[:z+2]) {
		return false
	}
	tail := v[z+2:]
	if len(tail) > 0 && (len(tail) == 1 || tail[0] != '.') {
		return false
	}
	for _, ch := range tail {
		if !sqlNameByte(ch) && ch != '-' && ch != '.' {
			return false
		}
	}
	return true
}
