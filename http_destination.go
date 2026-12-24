//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Resolution is field-local and uses the original container. In
// particular a header origin, telemetry or a file body isn't a fetch.
func dispatchRequestPath(reqPath []byte) bool {
	if len(reqPath) > 1 && reqPath[len(reqPath)-1] == '/' {
		reqPath = reqPath[:len(reqPath)-1]
	}
	if i := findLastByte(reqPath, '/'); i >= 0 {
		reqPath = reqPath[i+1:]
	}
	reqPath = stripNavigationExt(reqPath)
	return routingKey(reqPath) || eqFoldASCII(reqPath, "go") || eqFoldASCII(reqPath, "out") ||
		eqFoldASCII(reqPath, "jump") || eqFoldASCII(reqPath, "login") || eqFoldASCII(reqPath, "logout")
}

func (w *HTTPRegionWorkspace) captureDestination(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	st := &sc.Stats
	if st.RawByteMask[0]&(1<<'/'|1<<':'|1<<'%') == 0 && st.NormByteMask[0]&(1<<'/'|1<<':') == 0 &&
		st.NormByteMask[1]&(1<<('\\'-64)) == 0 && st.Backslashes == 0 && st.HighBytes == 0 {
		return
	}
	raw := w.frame.batch.rawSlices[index]
	opaque := f.loc == LocBody && m.container == httpOpaque && m.plainText && !m.markdown &&
		m.semanticValue() && !m.fileContent && !m.filename && isFullFieldScan(raw, f, m, st)
	if m.literal || !wholeScalarField(raw, f, m, st) && !opaque {
		return
	}
	if m.invalidEscapes != 0 {
		if (m.container == httpJSON || opaque) && hasPercentUEscape(raw) {
			if p := unicodePercentNavigation(raw); p.family == ClassOpenRedirect {
				w.recordDestination(index, f.loc, p, ragel.TrackDecoded)
			}
		}
		return
	}
	use := incidentalDestination
	if routingKey([]byte(f.name)) {
		use = navigationDestination
	} else if isNavigationOrURLTarget(f.name) {
		if dispatchRequestPath(w.frame.batch.wireIntegrity.reqPath) {
			use = navigationDestination
		} else {
			use = fetchDestination
		}
	} else if fetchKey(f.name) {
		use = fetchDestination
	}
	origin := w.frame.batch.wireIntegrity.firstHost
	// An escaped JSON backslash is one delimiter. The representation
	// inside quotes cannot establish a second separator by itself.
	if m.container == httpJSON && st.Backslashes > 0 && !w.legacyJSONStrings {
		if len(raw) > maxProofBytes {
			return
		}
		var dst [maxProofBytes]byte
		if value, ok := decodeJSONField(raw, dst[:0], false); ok {
			p := destinationProof(value, use, origin)
			if p.family == "" && len(value) != 0 && value[0] == '\\' {
				p = concealedEndpoint(value)
			}
			if p.family == "" && findByte(value, '%') >= 0 {
				p = obscuredPercentNavigation(value, false, use, origin)
			}
			if p.family != "" && (!opaque || p.family == ClassOpenRedirect) {
				w.recordDestination(index, f.loc, p, ragel.TrackDecoded)
			}
		}
		return
	}
	urlCarrier := f.loc == LocQuery || m.container == httpForm
	p, tr := destinationTrack(raw, sc, use, origin, urlCarrier)
	if p.family == "" || opaque && p.family != ClassOpenRedirect {
		return
	}
	if p.family == ClassOpenRedirect || tr == ragel.TrackRaw || !st.QueryPlusDecoded && (st.URLEncBytes == 0 || urlCarrier) {
		w.recordDestination(index, f.loc, p, tr)
	}
}

func (w *HTTPRegionWorkspace) recordDestination(index int, loc ParamLocation, p scalarProof, tr ragel.TrackKind) {
	if p.family == ClassOpenRedirect {
		w.views.fields[index].navigationTarget = true
		if d := &w.context.navigation; d.Kind == 0 || index < d.Index {
			*d = HTTPBehaviorEvidence{Kind: HTTPBehaviorOpenRedirect, Index: index, Location: loc, Track: tr}
		}
		return
	}
	w.recordFieldProof(index, loc, p.behavior(), tr)
}

func fetchKey(name string) bool {
	var buf [32]byte
	if len(name) > len(buf) {
		return false
	}
	for i := 0; i < len(name); i++ {
		buf[i] = asciiLowerLUT[name[i]]
	}
	switch string(buf[:len(name)]) {
	case "endpoint", "target_url", "service_url", "proxy", "proxy_url", "webhook", "webhook_url", "fetch", "fetch_url", "source_url":
		return true
	}
	return false
}
