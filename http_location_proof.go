//go:build minirehs_regions

package secvec

import (
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

// A path is not form data. A filename is not a document body. Each
// has its own grammar and must be seen in full before assigning a role.
func (w *HTTPRegionWorkspace) captureLocationProof(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	var norm []byte
	if sc.Stats.HasDecoded {
		norm = sc.NormBytes()
	}
	w.captureLocationProofStats(index, f, m, &sc.Stats, norm)
}

func (w *HTTPRegionWorkspace) captureLocationProofStats(index int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, norm []byte) {
	raw := w.frame.batch.rawSlices[index]
	if f.loc == LocPath && !m.truncated && !m.overflow && !m.broken {
		if reqPath := w.frame.batch.wireIntegrity.reqPath; len(reqPath) >= 4 && len(reqPath) <= 576 {
			if p := pathNormalizationProof(reqPath, true); p.family != "" {
				tr := ragel.TrackRaw
				if st.URLEncBytes != 0 || findByte(reqPath, '%') >= 0 {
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
	if !m.semanticValue() || m.fileContent || (m.invalidEscapes != 0 && !(m.filename && m.container == httpMultipart && st.URLEncBytes == 0)) || !isFullFieldScan(raw, f, m, st) {
		return
	}
	if m.filename {
		if f.loc == LocBody && m.container == httpMultipart {
			if st.NullBytes == 0 && filenameLaunch(raw) {
				w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackRaw)
				return
			}
			if p := uploadFilenameProof(raw, true); p.family != "" {
				tr := ragel.TrackRaw
				if st.URLEncBytes != 0 {
					tr = ragel.TrackDecoded
				}
				w.recordFieldProof(index, f.loc, p.behavior(), tr)
				return
			}
			if st.URLEncBytes != 0 && len(raw) <= 512 {
				var decBuf [512]byte
				if dec, ok := singlePercentDecodeKeepNul(raw, false, decBuf[:0]); ok {
					if p := uploadFilenameProof(dec, true); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackDecoded)
						return
					}
				}
			}
			if st.NullBytes == 0 && !st.HasFences {
				if p := serverScriptProof(raw); p.family != "" {
					w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
					return
				}
				if p := uploadConfigProof(raw); p.family != "" {
					w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
					return
				}
				if len(raw) >= 5 && raw[0] != '.' {
					fn := raw
					if q1 := findByte(fn, '\''); q1 >= 0 {
						if q2 := findByte(fn[q1+1:], '\''); q2 >= 0 {
							fn = fn[q1+1+q2+1:]
						}
					}
					if dot := findLastByte(fn, '.'); dot > 0 && isSafePathStem(fn[:dot]) {
						ext := fn[dot+1:]
						switch {
						case eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "asmx") || eqFoldASCII(ext, "asax"):
							w.recordFieldProof(index, f.loc, HTTPBehaviorServerScript, ragel.TrackRaw)
							return
						case eqFoldASCII(ext, "php") || eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "jspx") ||
							eqFoldASCII(ext, "jspf") || eqFoldASCII(ext, "cgi") || eqFoldASCII(ext, "pl") ||
							eqFoldASCII(ext, "sh") || eqFoldASCII(ext, "vsi") || eqFoldASCII(ext, "cfm") ||
							eqFoldASCII(ext, "cfc") || eqFoldASCII(ext, "war"):
							w.recordFieldProof(index, f.loc, HTTPBehaviorFileUpload, ragel.TrackRaw)
							return
						}
					}
				}
				if st.HasDecoded && st.NormLen > 0 && len(norm) > 0 {
					nb := norm
					if p := serverScriptProof(nb); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackDecoded)
						return
					}
					if p := uploadConfigProof(nb); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackDecoded)
						return
					}
				}
			}
		}
		return
	}
	if st.NullBytes != 0 || f.loc != LocPath || f.name == "_uri_path" || len(raw) > 576 {
		return
	}
	if interruptedOperation(raw) {
		w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackRaw)
		return
	}
	if st.HasDecoded && st.URLEncBytes > 0 && st.NestedLayers <= 1 && !st.QueryPlusDecoded &&
		st.NormLen > 0 && len(norm) > 0 && interruptedOperation(norm) {
		w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackDecoded)
	}
}

func (w *HTTPRegionWorkspace) observeUploadContext(fd *FlowDissection, b *httpParamBatch) {
	if !w.context.screen || w.context.evidence.Kind != 0 || w.context.telemetry.active || w.context.securityReport.active {
		return
	}
	if (fd.Method == "GET" || fd.Method == "HEAD" || fd.Method == "POST") && len(fd.RawPath) >= 10 && w.budget.pathField > 0 {
		rawPath := unsafe.Slice(unsafe.StringData(fd.RawPath), len(fd.RawPath))
		// A form handler under an upload directory is a destination. On
		// submission the script extension alone says nothing about what
		// the client sent. Preserve filename, content and stronger path
		// evidence, including double extensions.
		if p := uploadRequestPathProof(rawPath); p.family != "" && !(fd.Method == "POST" && p.chain == "uploaded_script_path") {
			slot := w.budget.pathField - 1
			if uint(slot) < uint(len(b.slots)) && b.slots[slot].loc == LocPath {
				w.recordFieldProof(slot, LocPath, p.behavior(), ragel.TrackRaw)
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
				w.recordFieldProof(fnSlot, targetLoc, beh, ragel.TrackRaw)
				return
			}
			if sliceHasPrefixASCII(ct, "application/octet-stream") {
				allowOctet := !eqFoldASCII(ext, "asp") && !eqFoldASCII(ext, "ashx")
				if !allowOctet && len(bodyDec) > 0 {
					allowOctet = hasToken(bodyDec, "<%@ page")
				}
				if allowOctet {
					w.recordFieldProof(fnSlot, targetLoc, HTTPBehaviorFileUpload, ragel.TrackRaw)
					return
				}
			}
		} else if isSafeTailExt(ext) && !isExecExt(ext) && isExecMIMEToken(ct) {
			w.recordFieldProof(ctSlot, targetLoc, HTTPBehaviorFileUpload, ragel.TrackRaw)
			return
		}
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
