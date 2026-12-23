//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Resolution is field-local and uses the original container. In
// particular a header origin, telemetry or a file body isn't a fetch.
func (w *HTTPRegionWorkspace) captureDestination(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	st := &sc.Stats
	if st.RawByteMask[0]&(1<<'/'|1<<':'|1<<'%') == 0 && st.NormByteMask[0]&(1<<'/'|1<<':') == 0 && st.Backslashes == 0 && st.HighBytes == 0 {
		return
	}
	raw := w.frame.batch.rawSlices[index]
	if m.literal || !wholeHTTPArgument(raw, f, m, st) {
		return
	}
	use := incidentalDestination
	if isNavigationTarget(f.name) {
		use = navigationDestination
	} else if isNavigationOrURLTarget(f.name) || fetchKey(f.name) {
		use = fetchDestination
	}
	p, tr := destinationTrack(raw, sc, use)
	if p.family == "" && m.container == httpJSON && st.Backslashes >= 2 && !w.legacyJSONStrings && len(raw) > 2 && raw[0] == '\\' && raw[1] == '\\' {
		var dst [maxProofBytes]byte
		if value, ok := decodeJSONField(raw, dst[:0], false); ok {
			p, tr = concealedEndpoint(value), ragel.TrackDecoded
		}
	}
	if p.family != "" && (tr == ragel.TrackRaw || !st.QueryPlusDecoded && (st.URLEncBytes == 0 || f.loc == LocQuery || m.container == httpForm)) {
		w.recordFieldProof(index, f.loc, p.behavior(), tr)
	}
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
