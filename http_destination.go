//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

func trimRequestSegment(reqPath []byte) []byte {
	if len(reqPath) > 1 && reqPath[len(reqPath)-1] == '/' {
		reqPath = reqPath[:len(reqPath)-1]
	}
	if i := findLastByte(reqPath, '/'); i >= 0 {
		reqPath = reqPath[i+1:]
	}
	return stripNavigationExt(reqPath)
}

// Resolution is field-local and uses the original container. In
// particular a header origin, telemetry or a file body isn't a fetch.
func dispatchRequestPath(reqPath []byte) bool {
	reqPath = trimRequestSegment(reqPath)
	return routingKey(reqPath) || eqFoldASCII(reqPath, "go") || eqFoldASCII(reqPath, "out") ||
		eqFoldASCII(reqPath, "jump") || eqFoldASCII(reqPath, "login") || eqFoldASCII(reqPath, "logout") ||
		eqFoldASCII(reqPath, "signin")
}

func loginRequestPath(reqPath []byte) bool {
	reqPath = trimRequestSegment(reqPath)
	return eqFoldASCII(reqPath, "login") || eqFoldASCII(reqPath, "signin")
}

func hasRoutePrefixFold(seg []byte, prefix string) bool {
	if !sliceHasPrefixASCII(seg, prefix) {
		return false
	}
	for i := len(prefix); i < len(seg); i++ {
		c := seg[i]
		if !jsonDigit(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func fetchRequestPath(reqPath []byte) bool {
	seg := trimRequestSegment(reqPath)
	return hasRoutePrefixFold(seg, "fetch") || hasRoutePrefixFold(seg, "proxy") ||
		hasRoutePrefixFold(seg, "webhook") || eqFoldASCII(seg, "webhooks")
}

// These fields describe resources or display text. A relative CDN link
// alone does not establish a transfer. Independent routing and endpoint
// checks are evaluated before this passive-resource fallback.
func passiveResourceKey(name string) bool {
	var buf [32]byte
	if len(name) == 0 || len(name) > len(buf) {
		return false
	}
	for i := 0; i < len(name); i++ {
		buf[i] = asciiLowerLUT[name[i]]
	}
	switch string(buf[:len(name)]) {
	case "bcn", "beacon", "src", "href", "url", "uri", "u", "link", "ref", "referrer", "referer",
		"origin", "domain", "host", "name", "targeturl", "target_url", "image", "image_url", "img",
		"icon", "logo", "avatar", "asset", "resource", "script", "style", "stylesheet", "cdn",
		"media", "video", "audio", "poster", "thumb", "thumbnail", "banner", "cover", "preview",
		"caption", "description", "summary", "title", "alt", "xpath", "markdown", "code",
		"regex", "pattern":
		return true
	}
	return false
}

func nonFetchMetaKey(name string) bool {
	var buf [24]byte
	if len(name) == 0 || len(name) > len(buf) {
		return false
	}
	for i := 0; i < len(name); i++ {
		buf[i] = asciiLowerLUT[name[i]]
	}
	switch string(buf[:len(name)]) {
	case "scope", "rid", "page", "lang", "limit", "offset", "format", "mode", "type", "id", "token":
		return true
	}
	return false
}

func staticOrScriptResourceTail(tail []byte) bool {
	path, _, _ := takeOperand(tail, '?')
	path, _, _ = takeOperand(path, '#')
	dot := findLastByte(path, '.')
	if dot < 0 {
		return false
	}
	ext := path[dot+1:]
	switch len(ext) {
	case 2:
		return eqFoldASCII(ext, "js")
	case 3:
		return eqFoldASCII(ext, "mjs") || eqFoldASCII(ext, "css") || eqFoldASCII(ext, "map") ||
			eqFoldASCII(ext, "png") || eqFoldASCII(ext, "jpg") || eqFoldASCII(ext, "gif") ||
			eqFoldASCII(ext, "svg") || eqFoldASCII(ext, "ico") || eqFoldASCII(ext, "ttf") ||
			eqFoldASCII(ext, "eot") || eqFoldASCII(ext, "otf") || eqFoldASCII(ext, "mp4") ||
			eqFoldASCII(ext, "mp3") || eqFoldASCII(ext, "php") || eqFoldASCII(ext, "inc") ||
			eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "asp")
	case 4:
		return eqFoldASCII(ext, "jpeg") || eqFoldASCII(ext, "webp") || eqFoldASCII(ext, "woff") ||
			eqFoldASCII(ext, "webm") || eqFoldASCII(ext, "aspx")
	case 5:
		return eqFoldASCII(ext, "woff2")
	}
	return false
}

func protocolRelativeNavigationCandidate(raw []byte, urlCarrier bool) bool {
	b := raw
	var buf [64]byte
	if urlCarrier && len(raw) >= 10 && sliceHasPrefixASCII(raw, "%2f%2f") && !sliceHasPrefixASCII(raw, "%2f%2f%2f") {
		n := len(raw)
		if n > len(buf) {
			n = len(buf)
		}
		if dec, ok := singlePercentDecodeUTF8(raw[:n], false, buf[:0]); ok {
			b = dec
		}
	}
	if len(b) < 6 || !operandStarts(b, "//") || operandStarts(b, "///") {
		return false
	}
	if b[2] == '*' || findByte(b, '[') >= 0 || findByte(b, ' ') >= 0 || findByte(b, '\n') >= 0 {
		return false
	}
	r, ok := readNavigation(raw, navigationDestination)
	if !ok && urlCarrier && len(raw) <= 3*maxNumericView {
		var full [3 * maxNumericView]byte
		if dec, ok2 := singlePercentDecodeUTF8(raw, false, full[:0]); ok2 {
			r, ok = readNavigation(dec, navigationDestination)
		}
	}
	if !ok || !r.relative {
		return false
	}
	return !staticOrScriptResourceTail(r.tail)
}

func soleLocationParameter(slots []httpParamRef, index int, loc ParamLocation) bool {
	count := 0
	for i := range slots {
		if slots[i].loc != loc {
			continue
		}
		if slots[i].name == "@type" || slots[i].name == "@class" || slots[i].name == "$type" {
			continue
		}
		count++
		if count > 1 {
			return false
		}
	}
	return count == 1 && slots[index].loc == loc
}

func externalRedirectSchemeOrLoginProof(raw []byte, urlCarrier, onLogin, onRootSole bool, fieldName string, origin []byte) scalarProof {
	b := raw
	var buf [3 * maxNumericView]byte
	if urlCarrier && findByte(raw, '%') >= 0 && len(raw) <= len(buf) {
		if dec, ok := singlePercentDecodeUTF8(raw, false, buf[:0]); ok {
			b = dec
		}
	}
	if onRootSole {
		if eq := findByte(b, '='); eq >= 3 && eq <= 16 && (eqFoldASCII(b[:eq], "url") || routingKey(b[:eq])) &&
			(sliceHasPrefixASCII(b[eq+1:], "http://") || sliceHasPrefixASCII(b[eq+1:], "https://")) {
			b = b[eq+1:]
		}
	}
	r, ok := readNavigation(b, navigationDestination)
	if !ok || r.relative || len(origin) == 0 || sameNavigationDomain(origin, r.host) {
		return scalarProof{}
	}
	if sliceHasPrefixASCII(b, "http://") {
		return scalarProof{ClassOpenRedirect, "cleartext_redirect_authority"}
	}
	if onLogin && sliceHasPrefixASCII(b, "https://") {
		return scalarProof{ClassOpenRedirect, "login_external_redirect"}
	}
	if onRootSole && sliceHasPrefixASCII(b, "https://") &&
		(eqFoldASCII([]byte(fieldName), "next") || eqFoldASCII([]byte(fieldName), "redirect") ||
			eqFoldASCII([]byte(fieldName), "forward") || eqFoldASCII([]byte(fieldName), "goto")) {
		return scalarProof{ClassOpenRedirect, "root_dispatch_redirect"}
	}
	return scalarProof{}
}

func (w *HTTPRegionWorkspace) captureDestination(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	var norm []byte
	if sc.Stats.HasDecoded {
		norm = sc.NormBytes()
	}
	w.captureDestinationStats(index, f, m, &sc.Stats, norm)
}

func (w *HTTPRegionWorkspace) captureDestinationStats(index int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, norm []byte) {
	if st.RawByteMask[0]&(1<<'/'|1<<':'|1<<'%') == 0 && st.NormByteMask[0]&(1<<'/'|1<<':') == 0 &&
		st.NormByteMask[1]&(1<<('\\'-64)) == 0 && st.Backslashes == 0 && st.HighBytes == 0 {
		return
	}
	raw := w.frame.batch.rawSlices[index]
	textPairBody := f.loc == LocBody && m.container == httpForm && m.textPair && !m.markdown &&
		!m.truncated && !m.conflict && !m.broken && !m.overflow && !m.noTrack && !m.fileContent && !m.filename &&
		st.BytesTotal == len(raw)
	opaque := f.loc == LocBody && m.container == httpOpaque && m.plainText && !m.markdown &&
		m.semanticValue() && !m.fileContent && !m.filename && isFullFieldScan(raw, f, m, st)
	textBody := opaque || textPairBody
	if m.literal || !wholeScalarField(raw, f, m, st) && !textBody {
		return
	}
	if m.invalidEscapes != 0 {
		if (m.container == httpJSON || textBody) && hasPercentUEscape(raw) {
			if p := unicodePercentNavigation(raw); p.family == ClassOpenRedirect {
				w.recordDestination(index, f.loc, p, ragel.TrackDecoded)
			}
		}
		return
	}
	reqPath := w.frame.batch.wireIntegrity.reqPath
	origin := w.frame.batch.wireIntegrity.firstHost
	urlCarrier := f.loc == LocQuery || m.container == httpForm && !m.textPair
	use := incidentalDestination
	if routingKey([]byte(f.name)) {
		use = navigationDestination
	} else if isNavigationOrURLTarget(f.name) {
		if dispatchRequestPath(reqPath) {
			use = navigationDestination
		} else {
			use = fetchDestination
		}
	} else if fetchKey(f.name) {
		use = fetchDestination
	} else if len(origin) > 0 && fetchRequestPath(reqPath) && (textBody || !nonFetchMetaKey(f.name)) {
		use = fetchDestination
	}
	if use != navigationDestination && len(origin) > 0 && m.depth <= 1 && !m.historyURL &&
		(f.loc == LocQuery || f.loc == LocBody) && (textBody || !passiveResourceKey(f.name)) &&
		protocolRelativeNavigationCandidate(raw, urlCarrier) {
		// Version metadata on a static asset is not itself a redirect.
		// Keep the original role for destinationProof so endpoint and
		// explicit routing evidence still applies.
		assetVersion := use == incidentalDestination && f.loc == LocQuery &&
			(httpVersionKey(f.name) || httpEqualFold([]byte(f.name), "ver") || httpEqualFold([]byte(f.name), "v")) &&
			staticOrScriptResourceTail(reqPath) && !hasDynamicScriptExt(reqPath) && !dispatchRequestPath(reqPath)
		if !assetVersion {
			use = navigationDestination
		}
	}
	// An escaped JSON backslash is one delimiter. The representation
	// inside quotes cannot establish a second separator by itself.
	if m.container == httpJSON && st.Backslashes > 0 && !w.legacyJSONStrings {
		if len(raw) > maxProofBytes {
			return
		}
		var dst [maxProofBytes]byte
		if value, ok := w.fieldViews(m).json(raw, dst[:0], false); ok {
			p := destinationProof(value, use, origin)
			if p.family == "" && len(value) != 0 && value[0] == '\\' {
				p = concealedEndpoint(value)
			}
			if p.family == "" && findByte(value, '%') >= 0 {
				p = obscuredPercentNavigation(value, false, use, origin)
			}
			if p.family != "" {
				w.recordDestination(index, f.loc, p, ragel.TrackDecoded)
			}
		}
		return
	}
	p, tr := destinationWithViews(raw, st, norm, use, origin, urlCarrier, w.fieldViews(m))
	if p.family == "" && eqFoldASCII([]byte(f.name), "file") {
		bFile := raw
		var fbuf [3 * maxNumericView]byte
		if urlCarrier && findByte(raw, '%') >= 0 && len(raw) <= len(fbuf) {
			if dec, ok := singlePercentDecodeUTF8(raw, false, fbuf[:0]); ok {
				bFile = dec
			}
		}
		if rp := remoteFileInclusionProof(bFile, true); rp.family != "" {
			tFile := ragel.TrackRaw
			if urlCarrier && st.URLEncBytes != 0 {
				tFile = ragel.TrackDecoded
			}
			w.recordFieldProof(index, f.loc, rp.behavior(), tFile)
			return
		}
		if len(bFile) >= 9 && isCleanResourceToken(bFile) && sliceHasPrefixASCII(bFile, "/tmp/php") && findByte(bFile[8:], '/') < 0 {
			tFile := ragel.TrackRaw
			if urlCarrier && st.URLEncBytes != 0 {
				tFile = ragel.TrackDecoded
			}
			w.recordFieldProof(index, f.loc, HTTPBehaviorSystemPath, tFile)
			return
		}
	}
	if p.family == "" && use == navigationDestination && routingKey([]byte(f.name)) &&
		!eqFoldASCII([]byte(f.name), "redirect_uri") && !eqFoldASCII([]byte(f.name), "callback") &&
		!eqFoldASCII([]byte(f.name), "target") && len(origin) > 0 {
		onRootSole := string(reqPath) == "/" && (f.loc == LocQuery || f.loc == LocBody) &&
			soleLocationParameter(w.frame.batch.slots, index, f.loc)
		if ep := externalRedirectSchemeOrLoginProof(raw, urlCarrier, loginRequestPath(reqPath), onRootSole, f.name, origin); ep.family != "" {
			p = ep
			if urlCarrier && st.URLEncBytes != 0 {
				tr = ragel.TrackDecoded
			}
		}
	}
	if p.family == "" {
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
