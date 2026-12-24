//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A path is not form data. A filename is not a document body. Each
// has its own grammar and must be seen in full before assigning a role.
func (w *HTTPRegionWorkspace) captureLocationProof(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	raw := w.frame.batch.rawSlices[index]
	st := &sc.Stats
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
					if dot := findLastByte(raw, '.'); dot > 0 && isSafePathStem(raw[:dot]) &&
						(eqFoldASCII(raw[dot+1:], "php") || eqFoldASCII(raw[dot+1:], "jsp") || eqFoldASCII(raw[dot+1:], "jspx")) {
						w.recordFieldProof(index, f.loc, HTTPBehaviorFileUpload, ragel.TrackRaw)
						return
					}
				}
				if st.HasDecoded && st.NormLen > 0 {
					nb := sc.NormBytes()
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
		st.NormLen > 0 && interruptedOperation(sc.NormBytes()) {
		w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackDecoded)
	}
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
