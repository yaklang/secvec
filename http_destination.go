//go:build minirehs_regions

package secvec

import "github.com/yaklang/secvec/projector"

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
func passiveResourceKey(name string) bool { return hasNameUse(name, usePassive) }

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

func (v *fieldProjections) protocolRelativeNavigationCandidate(raw []byte, urlCarrier bool) bool {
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
	r, ok := v.reference(false).navigate(raw, navigationDestination)
	if !ok && urlCarrier && len(raw) <= 3*maxNumericView {
		var full [3 * maxNumericView]byte
		if dec, ok2 := v.text(raw, nil, nil, false, full[:0]); ok2 {
			r, ok = v.uriReference().navigate(dec, navigationDestination)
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

func (v *fieldProjections) externalRedirectSchemeOrLoginProof(raw []byte, urlCarrier, onLogin, onRootSole bool, fieldName string, origin []byte) scalarProof {
	var buf [3 * maxNumericView]byte
	b, ref := v.navigationText(raw, urlCarrier, urlCarrier && len(raw) <= len(buf) && findByte(raw, '%') >= 0, buf[:])
	if onRootSole {
		if eq := findByte(b, '='); eq >= 3 && eq <= 16 && (eqFoldASCII(b[:eq], "url") || routingKey(b[:eq])) &&
			(sliceHasPrefixASCII(b[eq+1:], "http://") || sliceHasPrefixASCII(b[eq+1:], "https://")) {
			b = b[eq+1:]
			ref = nil
		}
	}
	r, ok := ref.navigate(b, navigationDestination)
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
		(eqFoldASCII(unsafeStrBytes(fieldName), "next") || eqFoldASCII(unsafeStrBytes(fieldName), "redirect") ||
			eqFoldASCII(unsafeStrBytes(fieldName), "forward") || eqFoldASCII(unsafeStrBytes(fieldName), "goto")) {
		return scalarProof{ClassOpenRedirect, "root_dispatch_redirect"}
	}
	return scalarProof{}
}

func committedDestination(out ragel.RegionOutput, v ragel.ViewSpec, origin projector.Origin) (projector.Destination, bool) {
	z, ok := destinationLayout.Sections(out, v)
	if !ok {
		return projector.Destination{}, false
	}
	return projector.ProjectDestination(&z, origin), true
}

func evalReferenceDestination(rv projector.Destination, use destinationUse, hasOrigin bool, originHostHash, originDomainHash uint64) HTTPBehavior {
	if rv.DelegatedInternalIP {
		return HTTPBehaviorSSRF
	}
	if rv.HeaderSplitMatched || rv.WrapperMatched || rv.DelegatedMatched {
		return HTTPBehaviorOpenRedirect
	}
	if rv.RefFormKind == 2 {
		return HTTPBehaviorSSRF
	}
	if rv.RefFormKind == 1 {
		return HTTPBehaviorOpenRedirect
	}
	f := &rv.Facts
	if f.Status != 0 {
		return 0
	}
	// 1. Direct SSRF endpoint checks.
	if f.Direct >= 0 {
		if f.Scheme&referenceSocket != 0 && rv.HasSocketPath {
			return HTTPBehaviorSSRF
		}
		if f.Scheme&referenceFile != 0 && rv.PathPrefixHits[0]&1 != 0 {
			return HTTPBehaviorSSRF
		}
		if !f.DirectDirty && !f.Relative && f.Direct == f.Start && f.Limit > f.Start && f.Limit-f.Start <= 320 {
			web := f.Scheme&referenceWeb != 0
			dictOrGopher := f.Scheme&referenceCommand != 0
			fileTransfer := f.Scheme&referenceTransfer != 0
			if !f.PathSpace || (dictOrGopher && rv.PathPrefixHits[0]&2 != 0) {
				if f.At >= 0 && rv.UserHasInternalIP {
					return HTTPBehaviorSSRF
				}
				if dictOrGopher && rv.HostIP.HasPort && isInfraPortNum(rv.HostIP.Port) && rv.TailLen > 1 && rv.TailFirstByte == '/' {
					return HTTPBehaviorSSRF
				}
				if rv.HostIP.Valid {
					if rv.HostIP.Scope == ragel.IPScopePublic || rv.HostIP.Scope == ragel.IPScopeNone {
						if rv.HostIP.Obfuscated && !rv.HostIP.LiteralLoopback {
							return HTTPBehaviorSSRF
						}
						if fileTransfer && use == fetchDestination && rv.TailLen > 1 && rv.TailFirstByte == '/' {
							return HTTPBehaviorSSRF
						}
					} else {
						if !web || rv.HostIP.Scope == ragel.IPScopeMetadata || rv.HostIP.Scope == ragel.IPScopeCGNAT ||
							rv.HostIsLocalDomain || (rv.HostIP.Obfuscated && !rv.HostIP.LiteralLoopback) {
							return HTTPBehaviorSSRF
						}
						if rv.PathFirstSegHits != 0 || (use == fetchDestination && rv.TailLen > 0 && rv.TailFirstByte == '/') {
							return HTTPBehaviorSSRF
						}
						if rv.HostIP.HasPort && rv.HostIP.Port != 80 && rv.HostIP.Port != 443 &&
							isInfraPortNum(rv.HostIP.Port) && rv.TailLen > 0 && rv.TailFirstByte == '/' {
							return HTTPBehaviorSSRF
						}
					}
				} else {
					h := &f.Host
					if h.Final&domainMetadata != 0 ||
						(h.Final&domainGoog != 0 && h.Interior&domainMetadata != 0) ||
						(h.Final&domainIO != 0 && h.Interior&domainServiceIO != 0) ||
						(h.Final&domainME != 0 && h.Interior&domainServiceME != 0) ||
						rv.HasHexIPv4Label || rv.HostSuffixBits&(1<<2) != 0 {
						return HTTPBehaviorSSRF
					}
					nonWebPort := rv.HostIP.HasPort && rv.HostIP.Port != 80 && rv.HostIP.Port != 443
					// .consul / .service.consul / .node.consul: mgmtPath, /v1/, or non-80/443 port
					if rv.HostSuffixBits&(1<<0) != 0 && (rv.PathFirstSegHits != 0 || rv.PathStartsV1 || nonWebPort) {
						return HTTPBehaviorSSRF
					}
					// .svc.cluster.local / .svc / .kube-system: mgmtPath or non-80/443 port
					if rv.HostSuffixBits&(1<<1) != 0 && (rv.PathFirstSegHits != 0 || nonWebPort) {
						return HTTPBehaviorSSRF
					}
					// Non-web scheme (gopher/dict/ftp/etc.) against private/internal domain
					if !web && h.Final&domainPrivate != 0 {
						return HTTPBehaviorSSRF
					}
				}
			}
		} else if !f.DirectDirty && f.Relative && !f.PathSpace && rv.HostIP.Valid &&
			(rv.HostIP.Scope == ragel.IPScopeLoopback || rv.HostIP.Scope == ragel.IPScopeMetadata) {
			return HTTPBehaviorSSRF
		}
	}
	// 2. Navigation / OpenRedirect edge checks.
	if f.Dirty || rv.ViewLen-f.Begin < 5 || rv.ViewLen-f.Start < 4 || (!f.Relative && f.Scheme&referenceWeb == 0) {
		return 0
	}
	n := f.Count
	irregular := f.Gapped || f.Upper || f.Changed
	if f.Relative && n < 2 {
		return 0
	}
	sameOrigin := hasOrigin && ((originHostHash == rv.HostHash && rv.HostHash != 0) || (originDomainHash == rv.DomainHash && rv.DomainHash != 0))
	if f.LeadingDot && f.At < 0 && (f.Host.Qualified || rv.HostIP.Valid) {
		if !sameOrigin {
			return HTTPBehaviorOpenRedirect
		}
		return 0
	}
	irregular = irregular || n != 2 && (!f.Relative || use != incidentalDestination || rv.TailLen > 1 || n >= 4 && rv.TailLen == 1)
	if f.At >= 0 {
		if f.Host.Qualified || rv.HostIP.Valid {
			if sameOrigin && rv.UserHasColon {
				return 0
			}
			if !sameOrigin {
				return HTTPBehaviorOpenRedirect
			}
		}
		return 0
	}
	if !f.Host.Qualified && !rv.HostIP.Valid {
		return 0
	}
	if mixedIDN(&f.Host) || interiorDomain(&f.Host) || irregular ||
		rv.FragmentHasHostSuffix || rv.QueryHasHostSuffix ||
		rv.TailDoubleSlashHost || rv.TailAtHost ||
		(use == navigationDestination && rv.HasBracketHost) ||
		(f.Relative && (use == navigationDestination || rv.HasExplicitPort)) {
		if !sameOrigin {
			return HTTPBehaviorOpenRedirect
		}
	}
	return 0
}

func isInfraPortNum(p uint16) bool {
	switch p {
	case 22, 23, 25, 53, 110, 139, 389, 445, 636, 1433, 1521, 2181,
		2375, 2376, 2379, 2380, 3306, 5432, 5672, 5900, 6379, 6443, 8200, 8500,
		9090, 9200, 9229, 9300, 10250, 10255, 11211, 15000, 27017:
		return true
	}
	return false
}

func (w *HTTPRegionWorkspace) captureDestination(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) {
	if st.RawByteMask[0]&(1<<'/'|1<<':'|1<<'%') == 0 && st.NormByteMask[0]&(1<<'/'|1<<':') == 0 &&
		st.NormByteMask[1]&(1<<('\\'-64)) == 0 && st.Backslashes == 0 && st.HighBytes == 0 {
		return
	}
	width := out.Width()
	textPairBody := f.loc == LocBody && m.container == httpForm && m.textPair && !m.markdown &&
		!m.truncated && !m.conflict && !m.broken && !m.overflow && !m.noTrack && !m.fileContent && !m.filename &&
		st.BytesTotal == width
	opaque := f.loc == LocBody && m.container == httpOpaque && m.plainText && !m.markdown &&
		m.semanticValue() && !m.fileContent && !m.filename && isFullFieldScanMeta(width, f, m, st)
	textBody := opaque || textPairBody
	if m.literal || !wholeScalarFieldMeta(width, f, m, st) && !textBody {
		return
	}
	if m.invalidEscapes != 0 {
		if (m.container == httpJSON || textBody) && st.RawDecodeFlags&ragel.DecodeFlagPercentU != 0 {
			w.recordDestination(index, f.loc, scalarProof{ClassOpenRedirect, "unicode_percent_navigation"}, ragel.TrackDecoded)
		}
		return
	}
	reqPath := w.frame.batch.wireIntegrity.reqPath
	hasOrigin := w.originHostHash != 0
	urlCarrier := f.loc == LocQuery || m.container == httpForm && !m.textPair
	use := incidentalDestination
	if m.hasNameUse(f.name, useRoute) {
		use = navigationDestination
	} else if m.hasNameUse(f.name, useTarget) {
		if dispatchRequestPath(reqPath) {
			use = navigationDestination
		} else {
			use = fetchDestination
		}
	} else if m.hasNameUse(f.name, useFetch) {
		use = fetchDestination
	} else if hasOrigin && fetchRequestPath(reqPath) && (textBody || !m.hasNameUse(f.name, useMetadata)) {
		use = fetchDestination
	}
	ancRaw := outAnchorBits(acts, ragel.TrackRaw)
	protoRel := (ancRaw&ancSlashSlash != 0 && ancRaw&ancSlashSlashSlash == 0) ||
		((urlCarrier || m.container == httpJSON) && ancRaw&ancPct2F2F != 0 && ancRaw&ancPct2F2F2F == 0)
	if use != navigationDestination && hasOrigin && m.depth <= 1 && !m.historyURL &&
		(f.loc == LocQuery || f.loc == LocBody) && (textBody || !m.hasNameUse(f.name, usePassive)) &&
		protoRel {
		assetVersion := use == incidentalDestination && f.loc == LocQuery &&
			(httpVersionKey(f.name) || httpEqualFold(unsafeStrBytes(f.name), "ver") || httpEqualFold(unsafeStrBytes(f.name), "v")) &&
			staticOrScriptResourceTail(reqPath) && !hasDynamicScriptExt(reqPath) && !dispatchRequestPath(reqPath)
		if !assetVersion {
			use = navigationDestination
		}
	}

	origin := projector.Origin{Host: w.originHostHash, Domain: w.originDomainHash, Carrier: urlCarrier}
	if st.NullBytes != 0 {
		if st.Freq[0] == 0 && width <= 3*maxNumericView {
			if rv, ok := committedDestination(out, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3 * maxNumericView}, origin); ok && rv.RefFormKind != 0 {
				if rv.RefFormKind == 2 {
					w.recordDestinationBehavior(index, f.loc, HTTPBehaviorSSRF, ragel.TrackDecoded)
				} else {
					w.recordDestinationBehavior(index, f.loc, HTTPBehaviorOpenRedirect, ragel.TrackDecoded)
				}
			}
		}
		return
	}

	var beh HTTPBehavior
	tr := ragel.TrackRaw
	var rvBest projector.Destination
	var haveRV bool

	tryView := func(vs ragel.ViewSpec, viewTr ragel.TrackKind) {
		if beh != 0 {
			return
		}
		rv, ok := committedDestination(out, vs, origin)
		if !ok {
			if w.postCache.index == index && (vs.Kind == ragel.ViewRaw || vs.Kind == ragel.ViewDecoded) && viewTr <= ragel.TrackDecoded {
				w.postCache.pubHTTP[viewTr] = 1
			}
			return
		}
		if w.postCache.index == index && (vs.Kind == ragel.ViewRaw || vs.Kind == ragel.ViewDecoded) && viewTr <= ragel.TrackDecoded {
			w.postCache.pubHTTP[viewTr] = pubHTTPStateFromRef(rv)
		}
		if !haveRV && rv.HostHash != 0 {
			rvBest, haveRV = rv, true
		}
		if b := evalReferenceDestination(rv, use, hasOrigin, w.originHostHash, w.originDomainHash); b != 0 {
			beh, tr = b, viewTr
		}
	}

	// An escaped JSON backslash is one delimiter: evaluate ViewJSON first,
	// and only skip ViewRaw (still allowing ViewPercent and route checks).
	if m.container == httpJSON && st.Backslashes > 0 && !w.legacyJSONStrings {
		if width <= maxProofBytes {
			tryView(ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: maxProofBytes}, ragel.TrackDecoded)
		}
		if beh == 0 && (st.URLEncBytes > 0 || maskHas(&st.RawByteMask, '%')) && width <= 3*maxNumericView {
			tryView(ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctLitUTF8, MaxBytes: 3 * maxNumericView}, ragel.TrackDecoded)
		}
	} else {
		tryView(ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3 * maxProofBytes}, ragel.TrackRaw)
		checkedDecoded := false
		if beh == 0 && st.HasDecoded && !m.truncated && st.NormLen > 0 {
			tryView(ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 3 * maxProofBytes}, ragel.TrackDecoded)
			checkedDecoded = true
		}
		if beh == 0 && (st.URLEncBytes > 0 || maskHas(&st.RawByteMask, '%')) && width <= 3*maxNumericView {
			sameSingleASCII := checkedDecoded && st.SingleLayerURL && st.HighBytes == 0 && st.NormHighBytes == 0 &&
				!maskHas(&st.NormByteMask, '%') && !maskHas(&st.RawByteMask, '+') &&
				!st.URLDecodedUpper && st.RawByteMask[1]&0x07fffffe == 0
			if !sameSingleASCII {
				tryView(ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctLitUTF8, MaxBytes: 3 * maxNumericView}, ragel.TrackDecoded)
				if beh == 0 && urlCarrier && maskHas(&st.RawByteMask, '+') {
					tryView(ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 3 * maxNumericView}, ragel.TrackDecoded)
				}
			}
		}
	}

	if beh == 0 && eqFoldASCII(unsafeStrBytes(f.name), "file") {
		if ancRaw&ancTmpPHP != 0 || outLexBits(out, ragel.TrackRaw)&(1<<lexResPathDanger) != 0 {
			tFile := ragel.TrackRaw
			if urlCarrier && st.URLEncBytes != 0 {
				tFile = ragel.TrackDecoded
			}
			w.recordFieldProof(index, f.loc, HTTPBehaviorSystemPath, tFile)
			return
		}
	}

	sameOrigin := hasOrigin && haveRV && ((w.originHostHash == rvBest.HostHash && rvBest.HostHash != 0) || (w.originDomainHash == rvBest.DomainHash && rvBest.DomainHash != 0))
	if beh == 0 && use == navigationDestination && m.hasNameUse(f.name, useRoute) &&
		!eqFoldASCII(unsafeStrBytes(f.name), "redirect_uri") && !eqFoldASCII(unsafeStrBytes(f.name), "callback") &&
		!eqFoldASCII(unsafeStrBytes(f.name), "target") && hasOrigin && !sameOrigin && haveRV {
		onRootSole := string(reqPath) == "/" && (f.loc == LocQuery || f.loc == LocBody) &&
			soleLocationParameter(w.frame.batch.slots, index, f.loc)
		onLogin := loginRequestPath(reqPath)
		allowHTTPSName := eqFoldASCII(unsafeStrBytes(f.name), "next") || eqFoldASCII(unsafeStrBytes(f.name), "redirect") ||
			eqFoldASCII(unsafeStrBytes(f.name), "forward") || eqFoldASCII(unsafeStrBytes(f.name), "goto")
		if rvBest.StartsHTTP ||
			(onLogin && rvBest.StartsHTTPS) ||
			(onRootSole && (rvBest.RootStartsHTTP || (allowHTTPSName && (rvBest.StartsHTTPS || rvBest.RootStartsHTTPS)))) {
			beh = HTTPBehaviorOpenRedirect
			if urlCarrier && st.URLEncBytes != 0 {
				tr = ragel.TrackDecoded
			}
		}
	}
	if beh == 0 {
		return
	}
	if beh == HTTPBehaviorOpenRedirect || tr == ragel.TrackRaw || !st.QueryPlusDecoded && (st.URLEncBytes == 0 || urlCarrier) {
		w.recordDestinationBehavior(index, f.loc, beh, tr)
	}
}

func (w *HTTPRegionWorkspace) recordDestinationBehavior(index int, loc ParamLocation, beh HTTPBehavior, tr ragel.TrackKind) {
	if beh == HTTPBehaviorOpenRedirect {
		w.views.fields[index].navigationTarget = true
		if d := &w.context.navigation; d.Kind == 0 || index < d.Index {
			*d = HTTPBehaviorEvidence{Kind: HTTPBehaviorOpenRedirect, Index: index, Location: loc, Track: tr}
		}
		return
	}
	w.recordFieldProof(index, loc, beh, tr)
}

func (w *HTTPRegionWorkspace) recordDestination(index int, loc ParamLocation, p scalarProof, tr ragel.TrackKind) {
	w.recordDestinationBehavior(index, loc, p.behavior(), tr)
}
