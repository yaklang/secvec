//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func scalarBehToHTTP(code int32) HTTPBehavior {
	switch code {
	case scalarBehCallback:
		return HTTPBehaviorCallback
	case scalarBehCommand:
		return HTTPBehaviorCommand
	case scalarBehTemplateProbe:
		return HTTPBehaviorTemplateProbe
	case scalarBehSQL:
		return HTTPBehaviorSQL
	case scalarBehExternalEntity:
		return HTTPBehaviorExternalEntity
	case scalarBehSystemPath:
		return HTTPBehaviorSystemPath
	case scalarBehActiveMarkup:
		return HTTPBehaviorActiveMarkup
	case scalarBehServerScript:
		return HTTPBehaviorServerScript
	case scalarBehDeserialization:
		return HTTPBehaviorDeserialization
	case scalarBehSSRF:
		return HTTPBehaviorSSRF
	case scalarBehAuthTamper:
		return HTTPBehaviorAuthTamper
	case scalarBehOpenRedirect:
		return HTTPBehaviorOpenRedirect
	case scalarBehQueryOperator:
		return HTTPBehaviorQueryOperator
	case scalarBehHeaderBoundary:
		return HTTPBehaviorHeaderBoundary
	case scalarBehJSONParser:
		return HTTPBehaviorJSONParser
	case scalarBehFileUpload:
		return HTTPBehaviorFileUpload
	case scalarBehHPP:
		return HTTPBehaviorHPP
	case scalarBehEmbeddedSmuggling:
		return HTTPBehaviorEmbeddedSmuggling
	case scalarBehPromptInjection:
		return HTTPBehaviorPromptInjection
	case scalarBehDLPSecretPII:
		return HTTPBehaviorDLPSecretPII
	}
	return 0
}

func httpBehaviorTier(kind HTTPBehavior, basis HTTPBehaviorBasis) uint8 {
	if kind == 0 {
		return 0
	}
	if kind == HTTPBehaviorSmuggling {
		return 5
	}
	if basis != HTTPBasisUnknown {
		return 4
	}
	switch kind {
	case HTTPBehaviorCallback, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP, HTTPBehaviorEmbeddedSmuggling,
		HTTPBehaviorPromptInjection, HTTPBehaviorDLPSecretPII:
		return 1
	case HTTPBehaviorSQL, HTTPBehaviorTemplateProbe, HTTPBehaviorTrustHeaderPoison, HTTPBehaviorPromptDirective:
		return 2
	default:
		return 3
	}
}

func (w *HTTPRegionWorkspace) recordFieldProofFacts(index int, loc ParamLocation, beh HTTPBehavior, tr ragel.TrackKind) {
	if beh == 0 {
		return
	}
	switch beh {
	case HTTPBehaviorServerScript, HTTPBehaviorSystemPath:
		if loc != LocQuery && loc != LocBody {
			break
		}
		fallthrough
	case HTTPBehaviorEmbeddedSmuggling, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP,
		HTTPBehaviorPromptInjection, HTTPBehaviorDLPSecretPII:
		if w.context.fieldHint.Kind == 0 || httpBehaviorTier(beh, HTTPBasisUnknown) > httpBehaviorTier(w.context.fieldHint.Kind, HTTPBasisUnknown) {
			w.context.fieldHint = HTTPBehaviorEvidence{Kind: beh, Track: tr, Index: index, Location: loc}
		}
		return
	}
	tier := httpBehaviorTier(beh, HTTPBasisUnknown)
	if tier > w.context.evidenceTier {
		w.context.evidence = HTTPBehaviorEvidence{Kind: beh, Track: tr, Index: index, Location: loc}
		w.context.evidenceTier = tier
		if w.values.shadowing {
			w.values.basis = HTTPBasisUnknown
		}
	}
}

func (w *HTTPRegionWorkspace) recordDirectBehavior(index int, loc ParamLocation, kind HTTPBehavior, tr ragel.TrackKind) {
	if kind == 0 {
		return
	}
	tier := httpBehaviorTier(kind, HTTPBasisUnknown)
	if tier > w.context.evidenceTier {
		w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Track: tr, Index: index, Location: loc}
		w.context.evidenceTier = tier
		if w.values.shadowing {
			w.values.basis = HTTPBasisUnknown
		}
	}
}

func behaviorScalarVec(v *PVec2x) bool {
	return v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressMinifiedJS] == 0
}

func isStandardTransportHeaderForDLP(name string) bool {
	nb := unsafeStrBytes(name)
	switch len(nb) {
	case 0:
		return true
	case 4:
		return eqFoldASCII(nb, "host") || eqFoldASCII(nb, "etag")
	case 6:
		return eqFoldASCII(nb, "cookie") || eqFoldASCII(nb, "origin") || eqFoldASCII(nb, "accept") || eqFoldASCII(nb, "pragma")
	case 7:
		return eqFoldASCII(nb, "referer") || eqFoldASCII(nb, "api-key")
	case 9:
		return eqFoldASCII(nb, "x-api-key") || eqFoldASCII(nb, "sec-ch-ua")
	case 10:
		return eqFoldASCII(nb, "set-cookie") || eqFoldASCII(nb, "user-agent") || eqFoldASCII(nb, "connection")
	case 12:
		return eqFoldASCII(nb, "x-auth-token")
	case 13:
		return eqFoldASCII(nb, "authorization") || eqFoldASCII(nb, "cache-control") || eqFoldASCII(nb, "if-none-match")
	case 14:
		return eqFoldASCII(nb, "sec-fetch-site") || eqFoldASCII(nb, "sec-fetch-mode") || eqFoldASCII(nb, "sec-fetch-dest")
	case 15:
		return eqFoldASCII(nb, "accept-language") || eqFoldASCII(nb, "accept-encoding")
	case 16:
		return eqFoldASCII(nb, "sec-ch-ua-mobile")
	case 17:
		return eqFoldASCII(nb, "if-modified-since")
	case 18:
		return eqFoldASCII(nb, "sec-ch-ua-platform")
	case 19:
		return eqFoldASCII(nb, "proxy-authorization")
	}
	return false
}

func activeAttributeFacts(act *ragel.ActionFacts, regs *payloadRegIDs, tr ragel.TrackKind, rawLen int, fences uint16) (int, int) {
	end := int(act.Register(tr, regs.attributeEnd))
	if end == 0 || fences != 0 {
		return 0, 0
	}
	start := int(act.Register(tr, regs.attributeStart))
	if start < 0 || start >= end || end > rawLen {
		return 0, 0
	}
	return start, end
}

func boundPathTargetFacts(act *ragel.ActionFacts, id *payloadChainIDs, tr ragel.TrackKind, n int) bool {
	if act.Chain(tr, id.pathSensitiveFile).Unfenced == 0 {
		return false
	}
	fileFrom, fileTo := act.UnfencedSpan(tr, id.pathSensitiveFile)
	if fileFrom < 0 || int(fileTo) != n {
		return false
	}
	if act.Chain(tr, id.pathDotDotMulti).Unfenced == 0 {
		return false
	}
	spanFrom, spanTo := act.UnfencedSpan(tr, id.pathDotDotMulti)
	if spanFrom < 0 || spanFrom >= fileFrom || spanTo != fileTo {
		return false
	}
	if act.Chain(tr, id.pathDotDotSingle).Unfenced == 0 {
		return false
	}
	hopFrom, hopTo := act.UnfencedSpan(tr, id.pathDotDotSingle)
	return hopFrom == spanFrom && (hopTo == fileFrom || hopTo == fileFrom+1)
}

func templateOperationTrackFacts(act *ragel.ActionFacts, hasDec bool, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if !act.Flag(tr, f.templateProduct) && !act.Flag(tr, f.templateRuntime) {
			continue
		}
		if act.Flag(tr, f.templateFolded) {
			return ragel.TrackDecoded, true
		}
		return tr, true
	}
	return 0, false
}

func assemblyTrackFacts(act *ragel.ActionFacts, hasDec bool, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Flag(tr, f.nativeWord) || act.Flag(tr, f.nativeBinding) || act.Flag(tr, f.sliceProgram) {
			return tr, true
		}
	}
	return 0, false
}

func commandViewFacts(loc ParamLocation, container uint8, st *ragel.StreamStats) bool {
	if !st.HasDecoded || st.NormLen == 0 {
		return false
	}
	return loc == LocQuery || loc == LocPath || loc == LocCookie ||
		container == httpForm || container == httpJSON ||
		(loc == LocBody && st.URLEncBytes > 0)
}

// observeActionBehavior extracts O(1) behavioral evidence from already-committed
// single-pass ActionFacts and StreamStats without re-scanning raw bytes.
func (w *HTTPRegionWorkspace) observeActionBehavior(index int, f httpParamRef, loc ParamLocation, container uint8, isIdent, truncated bool, st *ragel.StreamStats, act *ragel.ActionFacts, v *PVec2x) {
	if !w.context.screen || w.context.securityReport.active || w.context.telemetry.active || st == nil || act == nil || v == nil {
		return
	}
	pl := w.emitPayloadPlan
	if pl == nil {
		return
	}
	if !isIdent && !truncated && !st.HasFences && st.ValidUTF8 && (loc == LocQuery || loc == LocBody) {
		if mDec := act.Register(ragel.TrackRaw, pl.regs.morphemeDecision); mDec != 0 {
			w.observeMorphemeFacts(index, f, loc, container, st, act, v, mDec)
		}
	}
	hasDec := st.HasDecoded && !truncated && st.NormLen > 0 && act.Available(ragel.TrackDecoded)
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		mask, n := &st.RawByteMask, st.BytesTotal
		if tr == ragel.TrackDecoded {
			mask, n = &st.NormByteMask, st.NormLen
		}
		if n <= 0 {
			continue
		}
		kind := fieldBehaviorFacts(act, st, pl, v, tr, mask, n, loc, container, isIdent, truncated, hasDec)
		if kind != 0 {
			w.recordDirectBehavior(index, loc, kind, tr)
			return
		}
	}
	// Single-pass declarative argument & scalar stream proofs (compiled into
	// StreamProgram) apply to bounded non-identifier scalar values without code fences.
	if isIdent || truncated || st.HasFences {
		return
	}
	fl := &pl.flags
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if beh := scalarBehToHTTP(act.Register(tr, pl.regs.scalarProofBehavior)); beh != 0 {
			if beh == HTTPBehaviorFileUpload && loc == LocPath {
				continue
			}
			if beh == HTTPBehaviorHeaderBoundary && loc == LocBody && (container == httpOpaque || container == httpMultipart) {
				continue
			}
			if beh == HTTPBehaviorPromptInjection || beh == HTTPBehaviorDLPSecretPII {
				if !behaviorScalarVec(v) || act.Flag(tr, fl.docRefSuppressed) {
					continue
				}
				if beh == HTTPBehaviorDLPSecretPII && (loc == LocCookie ||
					(loc == LocHeader && isStandardTransportHeaderForDLP(f.name)) ||
					(loc == LocQuery && isPublicSignedURLQueryParam(f.name))) {
					continue
				}
			}
			w.recordFieldProofFacts(index, loc, beh, tr)
			if w.context.evidence.Kind != 0 {
				return
			}
		}
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if scReg := act.Register(tr, pl.regs.structColdBehavior); scReg != 0 {
			behCode := scReg & 0xff
			if beh := scalarBehToHTTP(behCode); beh != 0 {
				skip := false
				if scReg&structFlagNotHeader != 0 && loc == LocHeader {
					skip = true
				}
				if scReg&structFlagNotPath != 0 && loc == LocPath {
					skip = true
				}
				if scReg&structFlagNotOpaqueBody != 0 && loc == LocBody && (container == httpOpaque || container == httpMultipart) {
					skip = true
				}
				if scReg&structFlagBodyOnly != 0 && !(loc == LocBody && (container == httpOpaque || container == httpMultipart)) {
					skip = true
				}
				if scReg&structFlagNotIdentityKey != 0 && len(f.name) > 0 && identityTarget(argumentMember(unsafeStrBytes(f.name))) {
					skip = true
				}
				if scReg&structFlagFormOrCookieDec != 0 && tr == ragel.TrackDecoded &&
					!(st.NestedLayers <= 1 && (container == httpForm || loc == LocCookie)) {
					skip = true
				}
				if scReg&structFlagNotPassiveKey != 0 && len(f.name) > 0 &&
					(vecplan.NameForms(unsafeStrBytes(f.name))&usePassive != 0 || isPassiveResourceNavKey(f.name)) {
					skip = true
				}
				if scReg&structFlagFormOnly != 0 && loc != LocQuery && container != httpForm {
					skip = true
				}
				if scReg&structFlagPathOnly != 0 && loc != LocPath {
					skip = true
				}
				if !skip && (scReg&structFlagRequireScalarVec != 0 || beh == HTTPBehaviorActiveMarkup || beh == HTTPBehaviorDeserialization) && !behaviorScalarVec(v) {
					skip = true
				}
				if !skip && scReg&structFlagRequireNoProse != 0 && (v[Dim2xSuppressProse] > 0 || act.Flag(tr, fl.docRefSuppressed)) {
					skip = true
				}
				if !skip {
					outTr := tr
					if scReg&structFlagDecodedView != 0 {
						outTr = ragel.TrackDecoded
					}
					w.recordFieldProofFacts(index, loc, beh, outTr)
					if w.context.evidence.Kind != 0 {
						return
					}
				}
			}
		}
		destInfo := act.Register(tr, pl.regs.uriDestDomain)
		if navReg := act.Register(tr, pl.regs.scalarNavBehavior); navReg != 0 {
			needsNav := navReg&0x100 != 0
			protoRel := navReg&0x400 != 0
			needsFetch := navReg&0x800 != 0
			carrierOnly := navReg&0x1000 != 0
			nonCarrierOnly := navReg&0x2000 != 0
			isCarrier := loc == LocQuery || container == httpForm
			beh := scalarBehToHTTP(navReg & 0xff)
			if beh != 0 && !(loc == LocHeader && f.name == "referer") &&
				(!carrierOnly || isCarrier) && (!nonCarrierOnly || !isCarrier) {
				if !needsNav && !protoRel && !needsFetch && !(beh == HTTPBehaviorOpenRedirect && destInfo != 0) {
					if beh == HTTPBehaviorOpenRedirect {
						if d := &w.context.navigation; d.Kind == 0 || index < d.Index {
							*d = HTTPBehaviorEvidence{Kind: HTTPBehaviorOpenRedirect, Index: index, Location: loc, Track: tr}
						}
					} else {
						w.recordFieldProofFacts(index, loc, beh, tr)
					}
					return
				}
				// Defer host/origin-dependent navigation/fetch checks until EOF
				// (Host header arrives after FlowQueryValue in HTTP/1.x wire order).
				depth := 0
				if uint(index) < uint(len(w.views.fields)) {
					depth = w.views.fields[index].depth
				}
				w.enqueuePendingNav(pendingNavCandidate{
					index:     index,
					loc:       loc,
					tr:        tr,
					navReg:    navReg,
					destInfo:  destInfo,
					name:      f.name,
					depth:     depth,
					isCarrier: isCarrier,
				})
			}
		} else if destInfo != 0 && (loc == LocQuery || loc == LocBody) {
			depth := 0
			if uint(index) < uint(len(w.views.fields)) {
				depth = w.views.fields[index].depth
			}
			w.enqueuePendingNav(pendingNavCandidate{
				index:     index,
				loc:       loc,
				tr:        tr,
				destInfo:  destInfo,
				name:      f.name,
				depth:     depth,
				isCarrier: loc == LocQuery || container == httpForm,
			})
		}
		if tr == ragel.TrackRaw && (container == httpJSON || (loc == LocBody && container == httpOpaque)) &&
			st.RawDecodeFlags&ragel.DecodeFlagPercentU != 0 {
			if d := &w.context.navigation; d.Kind == 0 || index < d.Index {
				*d = HTTPBehaviorEvidence{Kind: HTTPBehaviorOpenRedirect, Index: index, Location: loc, Track: ragel.TrackDecoded}
			}
			return
		}
		if (act.Flag(tr, fl.dangerSchemeWithHost) && act.Flag(tr, fl.nonFileDangerScheme)) ||
			act.Flag(tr, fl.uriSchemeGopher) {
			w.recordDirectBehavior(index, loc, HTTPBehaviorSSRF, tr)
			return
		}
	}
	if st.B64Len > 0 && act.Available(ragel.TrackBase64) {
		if beh := scalarBehToHTTP(act.Register(ragel.TrackBase64, pl.regs.scalarProofBehavior)); beh != 0 {
			if !(beh == HTTPBehaviorFileUpload && loc == LocPath) &&
				!(beh == HTTPBehaviorHeaderBoundary && loc == LocBody && (container == httpOpaque || container == httpMultipart)) &&
				!((beh == HTTPBehaviorPromptInjection || beh == HTTPBehaviorDLPSecretPII) && !behaviorScalarVec(v)) &&
				!(beh == HTTPBehaviorDLPSecretPII && (loc == LocCookie || (loc == LocHeader && isStandardTransportHeaderForDLP(f.name)))) {
				w.recordFieldProofFacts(index, loc, beh, ragel.TrackDecoded)
				return
			}
		}
	}
	if st.NullBytes == 0 {
		if tr, ok := templateOperationTrackFacts(act, hasDec, fl); ok {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorTemplateProbe, tr)
			return
		}
		if tr, ok := assemblyTrackFacts(act, hasDec, fl); ok && (tr == ragel.TrackRaw || commandViewFacts(loc, container, st)) {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorCommand, tr)
			return
		}
		if !(loc == LocBody && (container == httpOpaque || container == httpMultipart)) {
			if act.Flag(ragel.TrackRaw, fl.headerTransition) {
				w.recordFieldProofFacts(index, loc, HTTPBehaviorHeaderBoundary, ragel.TrackRaw)
				return
			}
			if hasDec && act.Flag(ragel.TrackDecoded, fl.headerTransition) {
				w.recordFieldProofFacts(index, loc, HTTPBehaviorHeaderBoundary, ragel.TrackDecoded)
				return
			}
		}
	}
	if act.Register(ragel.TrackRaw, pl.regs.scalarLaunch) != 0 {
		w.recordFieldProofFacts(index, loc, HTTPBehaviorCommand, ragel.TrackRaw)
		return
	}
	if hasDec && act.Register(ragel.TrackDecoded, pl.regs.scalarLaunch) != 0 && commandViewFacts(loc, container, st) {
		w.recordFieldProofFacts(index, loc, HTTPBehaviorCommand, ragel.TrackDecoded)
		return
	}
	if st.NullBytes == 0 {
		if act.Flag(ragel.TrackRaw, fl.interruptedClause) {
			tr := ragel.TrackRaw
			if act.Flag(ragel.TrackRaw, fl.encodedPredicate) {
				tr = ragel.TrackDecoded
			}
			w.recordFieldProofFacts(index, loc, HTTPBehaviorSQL, tr)
			return
		}
		if hasDec && act.Flag(ragel.TrackDecoded, fl.interruptedClause) {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorSQL, ragel.TrackDecoded)
			return
		}
	}
}

func (w *HTTPRegionWorkspace) observeMorphemeFacts(index int, f httpParamRef, loc ParamLocation, container uint8, st *ragel.StreamStats, act *ragel.ActionFacts, v *PVec2x, mDec int32) {
	c := &w.context
	if uint(index) >= uint(len(w.views.fields)) {
		return
	}
	m := &w.views.fields[index]
	if mDec&morphemeBitOverflow != 0 {
		if !(container == httpJSON && mDec&morphemeBitFromFormMode != 0) &&
			(loc == LocQuery || container == httpForm || container == httpJSON || m.markdown || m.plainText) &&
			v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressSourceCode] == 0 &&
			v[Dim2xSuppressMinifiedJS] == 0 && v[Dim2xSuppressProse] == 0 {
			c.islandOverflow = true
		}
		return
	}
	if mDec&morphemeBitRecover == 0 {
		return
	}
	pl := w.emitPayloadPlan
	d := unpackMorphemeDecision(mDec, act.Register(ragel.TrackRaw, pl.regs.morphemeSpanStart), act.Register(ragel.TrackRaw, pl.regs.morphemeSpanEnd))
	if d.family == "" || d.end <= d.start {
		return
	}
	if m.benignSerialized && mDec&morphemeBitFromCounted == 0 {
		return
	}
	// JSON strings do not declare a percent transport layer; reject percent-decoded
	// structural/member proofs inside httpJSON (matching v0.4.2 DeclaredOnly contract).
	if container == httpJSON && mDec&morphemeBitFromFormMode != 0 && d.decoded && !d.percentLiteral {
		if d.family != ClassSQLi && d.family != ClassHTTPSmuggling && d.family != ClassOpenRedirect && d.family != ClassCRLF {
			return
		}
	}
	if mDec&morphemeBitFromCounted != 0 {
		if loc != LocQuery && container != httpForm && container != httpJSON {
			return
		}
	}
	if mDec&morphemeBitNeedsFileKey != 0 {
		if !isFileRefKeyName(f.name) || (loc != LocQuery && container != httpForm && container != httpJSON) {
			return
		}
	}
	if mDec&morphemeBitNeedsUploadPair != 0 {
		if loc == LocBody && container == httpMultipart {
			w.keepRelation(index, loc, d)
			return
		}
		if contentSlot(f.name) && (loc == LocQuery || container == httpForm || container == httpJSON) {
			if !c.pendingUpload.d.recover {
				c.pendingUpload.index, c.pendingUpload.loc, c.pendingUpload.d = index, loc, d
			}
		}
		return
	}
	if mDec&morphemeBitFromMemberWrite != 0 {
		if loc != LocQuery && container != httpForm && container != httpJSON {
			return
		}
	}
	if mDec&morphemeBitFromInterp != 0 {
		if loc != LocQuery && container != httpForm && container != httpJSON {
			return
		}
	}
	if mDec&morphemeBitControlDelim != 0 {
		if loc != LocQuery && container != httpForm && container != httpJSON {
			return
		}
	}
	if mDec&morphemeBitRelation != 0 || d.family == ClassHTTPSmuggling {
		w.keepRelation(index, loc, d)
		return
	}
	w.families.accept(index, loc, d)
	m.keepIsland(d)
	m.island.percentLiteral = d.percentLiteral
	w.views.coldDirty = true
	if c.islandAlert.Source == "" {
		c.islandAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: index, Location: loc}
	}
}

func trimTargetSegment(rawTarget string) string {
	p := rawTarget
	if q := findStringByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	for len(p) > 1 && p[len(p)-1] == '/' {
		p = p[:len(p)-1]
	}
	lastSlash := -1
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			lastSlash = i
			break
		}
	}
	seg := p[lastSlash+1:]
	if dot := findStringByte(seg, '.'); dot > 0 {
		seg = seg[:dot]
	}
	return seg
}

func isDispatchTargetPath(rawTarget string) bool {
	seg := trimTargetSegment(rawTarget)
	if len(seg) == 0 {
		return false
	}
	if vecplan.NameForms([]byte(seg))&useRoute != 0 {
		return true
	}
	return eqFoldTrimJSONKey(seg, "go") || eqFoldTrimJSONKey(seg, "out") ||
		eqFoldTrimJSONKey(seg, "jump") || eqFoldTrimJSONKey(seg, "login") ||
		eqFoldTrimJSONKey(seg, "logout") || eqFoldTrimJSONKey(seg, "signin")
}

func hasTargetRoutePrefix(seg, prefix string) bool {
	if len(seg) < len(prefix) || !eqFoldTrimJSONKey(seg[:len(prefix)], prefix) {
		return false
	}
	for i := len(prefix); i < len(seg); i++ {
		c := seg[i]
		if !((c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isFetchTargetPath(rawTarget string) bool {
	seg := trimTargetSegment(rawTarget)
	return hasTargetRoutePrefix(seg, "fetch") || hasTargetRoutePrefix(seg, "proxy") ||
		hasTargetRoutePrefix(seg, "webhook") || eqFoldTrimJSONKey(seg, "webhooks")
}

func isDestinationNavContext(name, rawTarget string) bool {
	if len(name) == 0 {
		return false
	}
	forms := vecplan.NameForms([]byte(name))
	if forms&useRoute != 0 {
		return true
	}
	return forms&useTarget != 0 && isDispatchTargetPath(rawTarget)
}

func isFetchDestContext(name, rawTarget string, hasOrigin bool) bool {
	var forms vecplan.NameUse
	if len(name) > 0 {
		forms = vecplan.NameForms([]byte(name))
	}
	if forms&useRoute != 0 {
		return false
	}
	if forms&useFetch != 0 {
		return true
	}
	if forms&useTarget != 0 && !isDispatchTargetPath(rawTarget) {
		return true
	}
	return hasOrigin && isFetchTargetPath(rawTarget) && forms&useMetadata == 0
}

func (w *HTTPRegionWorkspace) enqueuePendingNav(cand pendingNavCandidate) {
	c := &w.context
	if c.pendingNavCount < len(c.pendingNav) {
		c.pendingNav[c.pendingNavCount] = cand
		c.pendingNavCount++
	}
}

func (w *HTTPRegionWorkspace) resolvePendingNavigation() {
	c := &w.context
	if c.pendingNavCount == 0 || !c.screen || c.securityReport.active || c.telemetry.active {
		return
	}
	proto := &w.emitSt.proto
	hostHash := proto.hostDomainHash
	hasOrigin := hostHash != 0
	rawTarget := w.emitSt.rawTarget
	for i := 0; i < c.pendingNavCount; i++ {
		cand := &c.pendingNav[i]
		sameOrigin := hasOrigin && cand.destInfo != 0 && uint32(cand.destInfo)&0x3fffffff == hostHash
		if cand.navReg != 0 {
			needsNav := cand.navReg&0x100 != 0
			protoRel := cand.navReg&0x400 != 0
			needsFetch := cand.navReg&0x800 != 0
			beh := scalarBehToHTTP(cand.navReg & 0xff)
			if beh != 0 {
				if beh == HTTPBehaviorOpenRedirect && sameOrigin && cand.navReg&0x4000 == 0 {
					continue
				}
				var admitted bool
				if needsFetch {
					admitted = isFetchDestContext(cand.name, rawTarget, hasOrigin)
				} else if !needsNav {
					admitted = true
				} else {
					admitted = isDestinationNavContext(cand.name, rawTarget)
					if !admitted && protoRel && hasOrigin && cand.depth <= 1 &&
						(cand.loc == LocQuery || cand.loc == LocBody) &&
						vecplan.NameForms([]byte(cand.name))&usePassive == 0 && !isPassiveResourceNavKey(cand.name) {
						admitted = true
					}
				}
				if admitted {
					if beh == HTTPBehaviorOpenRedirect {
						if d := &c.navigation; d.Kind == 0 || cand.index < d.Index {
							*d = HTTPBehaviorEvidence{Kind: HTTPBehaviorOpenRedirect, Index: cand.index, Location: cand.loc, Track: cand.tr}
						}
					} else {
						w.recordFieldProofFacts(cand.index, cand.loc, beh, cand.tr)
					}
					continue
				}
			}
		}
		if cand.destInfo != 0 && hasOrigin && !sameOrigin && (cand.loc == LocQuery || cand.loc == LocBody) {
			isHTTP := uint32(cand.destInfo)&(1<<30) != 0
			isHTTPS := uint32(cand.destInfo)&(1<<31) != 0
			if isHTTP && (eqFoldTrimJSONKey(cand.name, "file") || eqFoldTrimJSONKey(cand.name, "include") || eqFoldTrimJSONKey(cand.name, "template") || eqFoldTrimJSONKey(cand.name, "filepath") || eqFoldTrimJSONKey(cand.name, "file_path")) {
				w.recordFieldProofFacts(cand.index, cand.loc, HTTPBehaviorSystemPath, cand.tr)
				continue
			}
			if (isHTTP || isHTTPS) && isExternalRedirectContext(cand.name, rawTarget) {
				onRootSole := proto.reqPath == "/" &&
					((cand.loc == LocQuery && proto.queryValueCount == 1) || (cand.loc == LocBody && proto.bodyValueCount == 1))
				if isHTTP || (isHTTPS && (isLoginTargetPath(rawTarget) || (onRootSole && isRootAllowTLSKey(cand.name)))) {
					if d := &c.navigation; d.Kind == 0 || cand.index < d.Index {
						*d = HTTPBehaviorEvidence{Kind: HTTPBehaviorOpenRedirect, Index: cand.index, Location: cand.loc, Track: cand.tr}
					}
				}
			}
		}
	}
}

func isExternalRedirectContext(name, rawTarget string) bool {
	if len(name) == 0 || len(name) > 24 {
		return false
	}
	kf := independentKey(name)
	if kf.uses&useRoute == 0 || kf.callback() {
		return false
	}
	return !eqFoldTrimJSONKey(name, "redirect_uri") && !eqFoldTrimJSONKey(name, "callback") && !eqFoldTrimJSONKey(name, "target")
}

func isRootAllowTLSKey(name string) bool {
	if len(name) == 0 {
		return false
	}
	kf := independentKey(name)
	if kf.roles&vecplan.KeyAllowTLS != 0 {
		return true
	}
	return isRootRedirectNavKey(name)
}

func isDestinationNavName(name string) bool {
	if len(name) == 0 {
		return false
	}
	return vecplan.NameForms([]byte(name))&(useNavigation|useRoute) != 0
}

func isExternalRedirectNavKey(name string) bool {
	if len(name) == 0 || len(name) > 24 {
		return false
	}
	if vecplan.NameForms([]byte(name))&useRoute == 0 {
		return false
	}
	return !eqFoldTrimJSONKey(name, "redirect_uri") && !eqFoldTrimJSONKey(name, "callback") && !eqFoldTrimJSONKey(name, "target")
}

func isRootRedirectNavKey(name string) bool {
	return eqFoldTrimJSONKey(name, "next") || eqFoldTrimJSONKey(name, "redirect") ||
		eqFoldTrimJSONKey(name, "forward") || eqFoldTrimJSONKey(name, "goto")
}

func isLoginTargetPath(rawTarget string) bool {
	p := rawTarget
	if q := findStringByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	for len(p) > 1 && p[len(p)-1] == '/' {
		p = p[:len(p)-1]
	}
	lastSlash := -1
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			lastSlash = i
			break
		}
	}
	seg := p[lastSlash+1:]
	if dot := findStringByte(seg, '.'); dot > 0 {
		seg = seg[:dot]
	}
	return eqFoldTrimJSONKey(seg, "login") || eqFoldTrimJSONKey(seg, "signin")
}

func isPassiveResourceNavKey(name string) bool {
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
		"regex", "pattern", "ver", "v", "version":
		return true
	}
	return false
}

func fieldBehaviorFacts(act *ragel.ActionFacts, st *ragel.StreamStats, pl *payloadActions, v *PVec2x, tr ragel.TrackKind, mask *[4]uint64, n int, loc ParamLocation, container uint8, isIdent, truncated, hasDec bool) HTTPBehavior {
	flag := func(id ragel.FlagID) bool { return act.Flag(tr, id) }
	hit := func(id ragel.ChainID) bool { return act.Chain(tr, id).Unfenced > 0 }
	has := func(b byte) bool { return mask[b>>6]&(uint64(1)<<(b&63)) != 0 }
	f, id, regs := &pl.flags, &pl.ids, &pl.regs
	scalar := loc != LocBody || container == httpJSON || container == httpForm || container == httpMultipart ||
		(container == httpRPC && mask[0]&0xffffffff == 0)
	if scalar && flag(f.maskedSystemPath) {
		return HTTPBehaviorSystemPath
	}
	if has('.') && flag(f.callbackEndpoint) && (loc != LocBody || n <= 2048) {
		return HTTPBehaviorCallback
	}
	fences := act.FenceTransitions(tr)
	behScalar := behaviorScalarVec(v)
	if scalar && tr == ragel.TrackRaw && st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte == '<' && !truncated &&
		v[DimPrimXSSTagDOM] >= .8 && behScalar && act.Register(tr, regs.scriptEnd) > 0 && fences == 0 {
		return HTTPBehaviorActiveMarkup
	}
	if loc == LocPath && has('+') && flag(f.pathProjection) {
		return HTTPBehaviorSQL
	}
	if scalar && (flag(f.sqlFragment) || flag(f.encodedPredicate) && (flag(f.numericPredicate) || flag(f.numericOrdinals))) &&
		(n > 2048 || loc == LocHeader || container == httpMultipart) &&
		loc != LocPath && !isIdent && !truncated && fences == 0 && behScalar && !flag(f.leadingComment) {
		return HTTPBehaviorSQL
	}
	if n > 2048 || !scalar {
		return 0
	}
	if (loc == LocQuery || loc == LocCookie || container == httpForm || container == httpJSON) &&
		!isIdent && !truncated && fences == 0 {
		if (flag(f.boundComparison) || flag(f.numericPredicate) || flag(f.numericOrdinals) || flag(f.scalarSubquery) || flag(f.sqlFragment) ||
			flag(f.pathProjection) && has('+')) && behScalar && !flag(f.leadingComment) {
			return HTTPBehaviorSQL
		}
		if flag(f.boundListing) {
			return HTTPBehaviorCommand
		}
		if has('<') && has('>') && n <= 256 && tr == ragel.TrackRaw && hit(id.xssDirectCall) {
			if a, z := activeAttributeFacts(act, regs, tr, st.BytesTotal, fences); z != 0 {
				i, j := act.UnfencedSpan(tr, id.xssDirectCall)
				if int(i) > a && int(i) < z && z <= int(j) {
					return HTTPBehaviorActiveMarkup
				}
			}
		}
		if flag(f.highRiskFile) && boundPathTargetFacts(act, id, tr, n) {
			return HTTPBehaviorSystemPath
		}
	}
	if loc == LocPath && (flag(f.pathDelay) || flag(f.pathPredicate)) && !has('/') && fences == 0 && behScalar {
		if flag(f.pathDelay) {
			return HTTPBehaviorCommand
		}
		if !flag(f.standaloneSQL) && !flag(f.leadingComment) && !hit(id.sqlSelectFrom) && !has('\n') && !has('\r') {
			return HTTPBehaviorSQL
		}
	}
	if has('=') && has(':') && (has('(') || has('.')) && behScalar {
		if _, end := activeAttributeFacts(act, regs, tr, st.BytesTotal, fences); end != 0 {
			return HTTPBehaviorActiveMarkup
		}
	}
	quote := has('\'') || has('"')
	if flag(f.computedOutput) && behScalar {
		return HTTPBehaviorCommand
	}
	if (has('|') || has('&') || has(';')) && hit(id.cmdShellExec) {
		repeated := act.Chain(tr, id.cmdShellExec).Unfenced >= 2
		explicit := tr == ragel.TrackDecoded && loc == LocPath && !st.QueryPlusDecoded
		if has('`') && hit(id.cmdSubshell) ||
			repeated && flag(f.pipeCommand) && has('|') && has('\'') && has('"') ||
			flag(f.shellDelay) && (repeated || explicit) ||
			loc == LocHeader && has('{') && has('}') && has('(') && has(')') && hit(id.cmdUnixDirect) {
			return HTTPBehaviorCommand
		}
	}
	if n <= 512 && !has(0) && (container != httpMultipart || mask[0]&0xffffffff == 0) &&
		has('`') && has('\'') && has('"') && has('$') && (has('%') || has('\\')) && has('{') && !has('}') && flag(f.unclosedDoubleBrace) {
		return HTTPBehaviorTemplateProbe
	}
	if !isIdent && !truncated && fences == 0 && behScalar &&
		hit(id.sstiExprGadget) && (flag(f.sstiDoubleBraceGadget) || flag(f.hardSSTIStandalone)) {
		return HTTPBehaviorTemplateProbe
	}
	if has('<') && has('>') && quote && flag(f.xxeActive) && flag(f.urlAuthCue) && (has('!') || has(':')) {
		return HTTPBehaviorExternalEntity
	}
	if quote && flag(f.quotedComparison) && !flag(f.standaloneSQL) && !flag(f.leadingComment) &&
		!hit(id.sqlSelectFrom) && !has('\n') && !has('\r') && fences == 0 && behScalar {
		return HTTPBehaviorSQL
	}
	if max(v[DimPrimSQLDML], v[DimPrimSQLFunc], v[DimPrimTautology]) < minHTTPValueRisk || !behScalar || v[Dim2xSuppressProse] >= 0.5 {
		return 0
	}
	standaloneORM := (flag(f.standaloneSQL) || (hasDec && act.Flag(ragel.TrackDecoded, f.standaloneSQL))) &&
		!flag(f.hardSQLUnionNull) && !flag(f.doubleDash) && !hit(id.sqlTimeBlind)
	if hit(id.sqlUnionCore) && (hit(id.sqlUnionFrom) || flag(f.hardSQLUnionNull) || flag(f.doubleDash) || quote && has(',')) {
		if !standaloneORM {
			return HTTPBehaviorSQL
		}
	}
	compact := has(' ') && !has('\n') && !has('\r') && !has(';') && !has('<') && !has('>') && fences == 0
	if quote && has('=') && (hit(id.sqlQuoteTaut) || act.Chain(tr, id.sqlBareTaut).Unfenced >= 2 ||
		compact && !flag(f.leadingComment) && flag(f.sqlCommentDash) && flag(f.sqlBoolOrSelectSpace)) {
		return HTTPBehaviorSQL
	}
	if (flag(f.hardSQLCore) || flag(f.hardSQLUnionNull)) &&
		(hit(id.sqlErrorSys) || hit(id.sqlTimeBlind) || hit(id.sqlSelectFrom)) &&
		(has(',') || has('=') || flag(f.doubleDash)) {
		if !standaloneORM {
			return HTTPBehaviorSQL
		}
	}
	return 0
}

func hasCompletedAttackChainFacts(act *ragel.ActionFacts, id *payloadChainIDs, tr ragel.TrackKind) bool {
	limit := int(id.numAttackChains)
	words := act.ChainWords(tr)
	for wi := 0; wi < len(words) && wi*64 < limit; wi++ {
		for m := words[wi]; m != 0; m &= m - 1 {
			cid := wi*64 + bits.TrailingZeros64(m)
			if cid >= limit {
				break
			}
			if act.Chain(tr, ragel.ChainID(cid)).Hits > 0 {
				return true
			}
		}
	}
	return false
}

func isAuthCredentialKeyName(name string) bool {
	switch name {
	case "authorization", "proxy-authorization", "x-auth-token", "access_token", "id_token", "refresh_token",
		"token", "jwt", "auth_token":
		return true
	}
	return false
}

// populateValueSlotWitnesses fills O(1) lexical/structural witnesses and benign
// provenance/resolution flags on a retained risk-bearing httpValueSlot strictly
// from single-pass ActionFacts, StreamStats, and PVec2x without re-scanning bytes.
func populateValueSlotWitnesses(dst *httpValueSlot, f httpParamRef, loc ParamLocation, container uint8, isIdent, truncated bool, pl *payloadActions, st *ragel.StreamStats, act *ragel.ActionFacts, sum *segmentSummary, v *PVec2x, screen bool) {
	if dst == nil || pl == nil || st == nil || act == nil || v == nil {
		return
	}
	hasDec := dst.vector.decoded() && act.Available(ragel.TrackDecoded)
	id, fl, regs, sl := &pl.ids, &pl.flags, &pl.regs, &pl.slots

	if v[Dim2xSubOpenRedirect] > 0 {
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !hasDec {
				break
			}
			dst.bare = dst.bare || act.Register(tr, regs.bareOpenRedirScore) > 0
			dst.obfuscated = dst.obfuscated || act.Register(tr, regs.obfRedirRisk) > 0
			dst.redirect = dst.redirect || act.Chain(tr, id.openRedirect).Hits > 0
			dst.canary = dst.canary || act.Flag(tr, fl.oastCanaryHost)
			dst.tripleSlash = dst.tripleSlash || act.Flag(tr, fl.httpTripleSlash)
		}
	}
	if v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0 {
		dst.eventAttr = act.Chain(ragel.TrackRaw, id.xssEventAttr).Hits > 0 ||
			hasDec && act.Chain(ragel.TrackDecoded, id.xssEventAttr).Hits > 0
		if !st.HasFences {
			for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if tr == ragel.TrackDecoded && !hasDec {
					break
				}
				if act.Flag(tr, fl.hardXSS) ||
					act.Chain(tr, id.xssScriptOpen).Unfenced > 0 ||
					(v[DimPrimXSSTagDOM] > 0 && act.Chain(tr, id.xssPseudoProto).Unfenced > 0) {
					dst.activeTagSink = true
				}
			}
		}
	}
	if v[DimPrimTemplateExpr] > 0 || v[Dim2xSubSSTIEngine] > 0 {
		dst.template = act.Chain(ragel.TrackRaw, id.sstiExprGadget).Hits > 0 ||
			act.Chain(ragel.TrackRaw, id.sstiReflect).Hits > 0 ||
			hasDec && (act.Chain(ragel.TrackDecoded, id.sstiExprGadget).Hits > 0 ||
				act.Chain(ragel.TrackDecoded, id.sstiReflect).Hits > 0)
		if !st.HasFences && (act.Slot(ragel.TrackRaw, sl.arithProbeScore) >= 90 ||
			(hasDec && act.Slot(ragel.TrackDecoded, sl.arithProbeScore) >= 90)) {
			dst.arithProbe = true
		}
	}
	if !st.HasFences && (v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 || v[Dim2xSubCMDiUnix] > 0) {
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !hasDec {
				break
			}
			if act.Chain(tr, id.cmdSubshell).Unfenced > 0 || act.Flag(tr, fl.hardCmdUnix) {
				dst.hardSubshell = true
				dst.subshellCmd = true
			} else if act.Flag(tr, fl.shellDelay) {
				dst.subshellCmd = true
			}
		}
	}
	if screen {
		if !st.HasFences && v[Dim2xSubCMDiUnix] >= minHTTPValueRisk && dst.vector[DimValueMixed] == 0 {
			if act.Register(ragel.TrackRaw, regs.scalarLaunch) != 0 ||
				(hasDec && act.Register(ragel.TrackDecoded, regs.scalarLaunch) != 0) {
				dst.launch = true
			}
		}
		captureSlotContextFacts(dst, f, loc, container, truncated, pl, st, act, v, hasDec)
		captureSlotProvenanceFacts(dst, f, loc, container, isIdent, truncated, pl, st, act, sum, v, hasDec)
		if !st.HasFences {
			dst.evidenceTier = computeSlotEvidenceTierFacts(dst, pl, st, act, v, hasDec)
		}
	}
}

func isReservedOrNavName(name string) (reserved, nav bool) {
	if len(name) == 0 {
		return false, false
	}
	uses := vecplan.NameForms([]byte(name))
	reserved = uses&useReserved != 0 || name == "__proto__" || name == "__type" || name == "constructor" || name == "prototype" || name == "@type"
	nav = uses&useNavigation != 0
	return reserved, nav
}

func captureSlotContextFacts(dst *httpValueSlot, f httpParamRef, loc ParamLocation, container uint8, truncated bool, pl *payloadActions, st *ragel.StreamStats, act *ragel.ActionFacts, v *PVec2x, hasDec bool) {
	xv := &dst.vector
	if truncated || xv[DimValueMixed] != 0 || st.Ctrls != 0 || st.NullBytes != 0 ||
		!st.ValidUTF8 || (st.HasDecoded && (!st.NormValidUTF8 || st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0)) {
		return
	}
	mask := st.RawByteMask
	if st.HasDecoded {
		mask = st.NormByteMask
	}
	has := func(d int) bool { return xv[d] >= minHTTPValueRisk }
	// Scalar decoded SQL evidence (mirrors v0.4.2 http_screen.go:123-131).
	if (loc == LocQuery || container == httpForm) && st.BytesTotal <= 64 &&
		has(DimValueNewQuotes) && !has(DimValueDecodedURL) && !has(DimValueDecodedEnvelope) && !has(DimValueDecodedPairs) {
		if st.BytesTotal <= 48 && st.NormLen <= 32 && has(DimPrimSQLFunc) && has(DimPrimTautology) &&
			has(Dim2xSubSQLiTimeError) && mask[0]&(1<<'=') != 0 {
			dst.sqlEvidence = true
		} else if has(DimPrimSQLDML) && hasDec && act.Flag(ragel.TrackDecoded, pl.flags.quotedMutation) {
			dst.sqlEvidence = true
		}
	}
	if (dst.bare || dst.redirect) && !dst.canary && !dst.obfuscated && !dst.eventAttr &&
		loc != LocPath && has(Dim2xSubOpenRedirect) && st.BytesTotal <= 1024 &&
		v[DimPrimTemplateExpr] < .50 && v[Dim2xSubSSTIEngine] < .50 &&
		hasDec && act.Register(ragel.TrackDecoded, pl.regs.docObsFacts)&docObsNormMacroURL != 0 {
		dst.macroURL = true
		dst.resolution = HTTPResolvedMetadataURL
		return
	}
	if dst.canary || dst.bare || dst.redirect || dst.obfuscated || dst.eventAttr || dst.template {
		return
	}
	_, nav := isReservedOrNavName(f.name)
	idHit := (loc == LocHeader || loc == LocCookie) && has(Dim2xSubURLAuthorityRisk) &&
		has(DimValueURLSafe) && st.Alphas > 0 && !st.HasDecoded && st.Freq['.'] > 0
	title := loc == LocQuery && has(Dim2xSubCMDiUnix) && st.HasDecoded && st.NormSpaces >= 2 &&
		st.NormAlphas >= 12 && !httpValueIntersects(mask, activeSyntax) && !has(DimValueNewOperators)
	if idHit && singleFamily(xv[:], networkID) || title && has(Dim2xSubSQLiTimeError) && singleFamily(xv[:], titleHints|timeHints) {
		dst.passive = true
		return
	}
	var allowed uint64
	switch {
	case loc == LocCookie && f.name == "s_sq" && has(DimPrimXSSEventProto) &&
		st.BytesTotal <= clickLimit && act.Flag(ragel.TrackRaw, pl.flags.inertLinkRecord) &&
		hasDec && st.NestedLayers == 3 && !st.QueryPlusDecoded && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
		st.EvasionUnicodeHits == 0 && !act.AnyFlag(pl.flags.hardXSS) &&
		act.Chain(ragel.TrackRaw, pl.ids.xssPseudoProto).Hits == 0 &&
		act.Chain(ragel.TrackDecoded, pl.ids.xssPseudoProto).Hits == 1 &&
		act.Chain(ragel.TrackDecoded, pl.ids.xssPseudoProto).Unfenced == 1:
		dst.resolution = HTTPResolvedInertLink
		allowed = 1 << (DimPrimXSSEventProto - 24)
	case has(DimPrimXSSEventProto) &&
		(((loc == LocCookie || (loc == LocBody && container == httpOpaque)) && has(DimValueDecodedPairs) && hasDec &&
			act.Chain(ragel.TrackRaw, pl.ids.xssPseudoProto).Hits == 0 &&
			act.Chain(ragel.TrackDecoded, pl.ids.xssPseudoProto).Hits == 1 &&
			act.Flag(ragel.TrackDecoded, pl.flags.inertLinkDec)) ||
			((loc == LocBody || loc == LocQuery) && st.BytesTotal <= 96 && st.B64Len == 0 &&
				((hasDec && act.Flag(ragel.TrackDecoded, pl.flags.exactInertLinkDec)) ||
					(!st.HasDecoded && act.Flag(ragel.TrackRaw, pl.flags.exactInertLinkDec))))):
		dst.resolution = HTTPResolvedInertLink
		allowed = 1 << (DimPrimXSSEventProto - 24)
	case has(Dim2xSubOpenRedirect) && has(DimValueDecodedURL) && !nav && !httpValueIntersects(mask, unsafeURLBytes) &&
		(loc == LocCookie || loc == LocHeader && f.name == "referer" || has(DimValueDecodedPairs) && !has(DimValueNewOperators)):
		dst.resolution = HTTPResolvedMetadataURL
		allowed = 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubOpenRedirect-24)
	case loc == LocCookie && has(Dim2xSubDeserPHPPy) && st.HasDecoded && st.NormTrim.FirstByte == 'a' &&
		st.NormTrim.LastByte == '}' && mask[1]&^(1<<('a'-64)|1<<('i'-64)|1<<('{'-64)|1<<('}'-64)) == 0 && st.NormHighBytes == 0 && !httpValueIntersects(mask, preferenceSyntax):
		dst.resolution = HTTPResolvedPreference
		allowed = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserPHPPy-24)
	case title:
		dst.resolution = HTTPResolvedTitle
		allowed = titleHints
	default:
		return
	}
	if !singleFamily(xv[:], allowed) {
		dst.resolution = 0
	}
}

func hasAnyGenreSlotOrFenceFacts(act *ragel.ActionFacts, sl *payloadSlotIDs, hasDec bool) bool {
	check := func(tr ragel.TrackKind) bool {
		return act.Slot(tr, sl.jsModuleHdr) > 0 || act.Slot(tr, sl.jsIdioms) > 0 ||
			act.Slot(tr, sl.srcDecls) > 0 || act.Slot(tr, sl.srcKeywords) > 0 ||
			act.Slot(tr, sl.mdMarkers) > 0 || act.Slot(tr, sl.htmlBlocks) > 0 ||
			act.FenceTransitions(tr) >= 2
	}
	return check(ragel.TrackRaw) || hasDec && check(ragel.TrackDecoded)
}

func isChainEnclosedInDocCodeFacts(act *ragel.ActionFacts, tr ragel.TrackKind, cid ragel.ChainID) bool {
	_, last := act.ChainEnclosure(tr, cid)
	if last&ragel.EnclLinkUnsafe != 0 {
		return false
	}
	inBackticks := last&(ragel.EnclOpenBacktick|ragel.EnclCloseBacktick) == (ragel.EnclOpenBacktick | ragel.EnclCloseBacktick)
	inTable := last&ragel.EnclPipeRow != 0
	inLink := last&(ragel.EnclOpenBracket|ragel.EnclCloseLink) == (ragel.EnclOpenBracket | ragel.EnclCloseLink)
	return inBackticks || inTable || inLink
}

func captureSlotProvenanceFacts(dst *httpValueSlot, f httpParamRef, loc ParamLocation, container uint8, isIdent, truncated bool, pl *payloadActions, st *ragel.StreamStats, act *ragel.ActionFacts, sum *segmentSummary, base *PVec2x, hasDec bool) {
	xv := &dst.vector
	if isIdent || truncated || xv[DimValueMixed] != 0 ||
		!st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 ||
		st.HasDecoded && (st.NormLen <= 0 || !st.NormValidUTF8) ||
		dst.launch || dst.canary || dst.obfuscated || dst.sqlEvidence || dst.markupPair {
		return
	}
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	// Embedded sensitive-file word inside a benign URL path or JSON value (e.g. /my_boot.ini_handler).
	if (loc == LocPath || (loc == LocBody && container == httpJSON)) &&
		!dst.redirect && xv[DimPrimSensitivePath] >= minHTTPValueRisk &&
		singleFamily(xv[:], 1<<(DimPrimSensitivePath-24)) &&
		act.Chain(ragel.TrackRaw, id.pathSensitiveFile).Hits == 1 &&
		act.Flag(ragel.TrackRaw, fl.embeddedFileWord) {
		dst.verifiedStructuredDoc = true
		dst.verified = HTTPResolvedMetadata
		if dst.resolution == 0 {
			dst.resolution = HTTPResolvedMetadata
		}
		return
	}
	if loc == LocPath {
		return
	}
	reserved, nav := isReservedOrNavName(f.name)
	hasB64 := st.B64Len > 0 && act.Available(ragel.TrackBase64)
	// Benign search URL or pure English prose sentence explaining lexical SQL/JS collisions.
	if !reserved && !nav && xv[DimPrimPromptInj] == 0 && !dst.template && !dst.eventAttr &&
		(!hasB64 || !hasCompletedAttackChainFacts(act, id, ragel.TrackBase64)) {
		trProse := ragel.TrackRaw
		if hasDec {
			trProse = ragel.TrackDecoded
		}
		if act.Flag(trProse, fl.proseOrSearchURL) {
			dst.proseOrSearchSuppressed = true
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
		}
	}
	if dst.redirect {
		return
	}
	// Single-pass verified ORM SQL query (parameterized / Hibernate / MyBatis / JOOQ / etc.)
	// and single-pass reportQueryField (read-only scalar report query).
	if xv[DimPrimSQLDML] >= minHTTPValueRisk || xv[DimPrimSQLFunc] >= minHTTPValueRisk ||
		xv[DimPrimTautology] >= minHTTPValueRisk || xv[Dim2xSubSQLiTimeError] >= minHTTPValueRisk ||
		xv[Dim2xSubSQLiUnionStack] >= minHTTPValueRisk {
		if xv[DimPrimSQLDML] >= minHTTPValueRisk && simpleHTTPText(st) &&
			singleFamily(xv[:], timeHints|1<<(DimPrimSQLDML-24)|1<<(DimPrimTautology-24)) {
			trRep := ragel.TrackRaw
			if hasDec {
				trRep = ragel.TrackDecoded
			}
			if act.Chain(trRep, id.sqlSelectFrom).Hits > 0 &&
				!act.AnyFlag(fl.hardSQLCore) && !act.AnyFlag(fl.doubleDash) &&
				act.Register(trRep, pl.regs.reportQuery) == reportScalar {
				dst.verifiedORM = true
				dst.verified = HTTPResolvedReportQuery
				if dst.resolution == 0 {
					dst.resolution = HTTPResolvedReportQuery
				}
				return
			}
		}
		if verifyORMQueryFacts(loc, container, st, act, pl, xv, hasDec) {
			dst.verifiedORM = true
			dst.verified = HTTPResolvedReportQuery
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedReportQuery
			}
			return
		}
	}
	// Single-pass GraphQL typed variable declaration ($var:) in a JSON "query" field.
	if xv[DimPrimNoSQLLDAP] >= minHTTPValueRisk && container == httpJSON && f.name == "query" &&
		!st.HasDecoded && simpleHTTPText(st) && singleFamily(xv[:], 1<<(DimPrimNoSQLLDAP-24)) &&
		act.Chain(ragel.TrackRaw, id.nosqlOp).Hits == 1 && act.Chain(ragel.TrackRaw, id.nosqlSSJS).Hits == 0 {
		start, end := act.UnfencedSpan(ragel.TrackRaw, id.nosqlOp)
		if start > 0 && start+1 == act.Register(ragel.TrackRaw, pl.regs.graphVariable) && end > start+2 {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
	}
	// Single-pass verified declarative template (Jinja/Twig/Handlebars/Liquid/Mustache/EJS/Pug/Mako/i18n).
	if xv[DimPrimTemplateExpr] >= minHTTPValueRisk || xv[Dim2xSubSSTIEngine] >= minHTTPValueRisk ||
		act.AnyFlag(fl.erbOpenTag) || act.AnyFlag(fl.tmplDelims) ||
		(xv[DimPrimPathTraversal] >= minHTTPValueRisk &&
			(act.Register(ragel.TrackRaw, pl.regs.tmplVerifyBits)&tmplBitHasPugExt != 0 ||
				(hasDec && act.Register(ragel.TrackDecoded, pl.regs.tmplVerifyBits)&tmplBitHasPugExt != 0))) {
		if verifyDeclarativeTemplateFacts(loc, container, st, act, pl, xv, hasDec) {
			dst.verifiedTemplate = true
			dst.verified = HTTPResolvedTemplate
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedTemplate
			}
			return
		}
	}
	// Single-pass verified inert XML/HTML business document or benign HTTP/file line record.
	if !reserved && !nav && act.VisibleFlag(hasDec, fl.closedSearch) && !st.HasFences && st.B64Len == 0 && st.EvasionUnicodeHits == 0 && st.BidiMarkHits == 0 {
		const allowedSearchMask = 1<<(DimPrimNoSQLLDAP-24) | 1<<(DimPrimSQLDML-24) | 1<<(DimPrimWebShellCode-24)
		if singleFamily(xv[:], allowedSearchMask) {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
	}
	if !reserved && !nav && act.VisibleFlag(hasDec, fl.inertHTMLExact) &&
		!st.HasFences && st.B64Len == 0 && st.EvasionUnicodeHits == 0 && st.BidiMarkHits == 0 {
		const allowedExactHTMLMask = 1<<(DimPrimXXEEntity-24) | 1<<(DimPrimXSSTagDOM-24) | 1<<(DimPrimXSSEventProto-24) | 1<<(Dim2xSubXSSBreakout-24)
		if singleFamily(xv[:], allowedExactHTMLMask) {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
	}
	if !reserved && !nav && (loc == LocQuery || (loc == LocBody && container == httpForm)) &&
		act.VisibleFlag(hasDec, fl.inertHTMLSplitTail) && isSplitPassiveHTMLName(f.name) &&
		!st.HasFences && st.B64Len == 0 && st.EvasionUnicodeHits == 0 && st.BidiMarkHits == 0 {
		const allowedExactHTMLMask = 1<<(DimPrimXXEEntity-24) | 1<<(DimPrimXSSTagDOM-24) | 1<<(DimPrimXSSEventProto-24) | 1<<(Dim2xSubXSSBreakout-24)
		if singleFamily(xv[:], allowedExactHTMLMask) {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
	}
	if act.VisibleFlag(hasDec, fl.inertXMLDoc) && !st.HasFences && st.B64Len == 0 && st.EvasionUnicodeHits == 0 && st.BidiMarkHits == 0 {
		const allowedXMLFamilyMask = 1<<(DimPrimXXEEntity-24) |
			1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24) |
			1<<(DimPrimPathTraversal-24)
		if singleFamily(xv[:], allowedXMLFamilyMask) && verifyInertXMLNoHardExploit(act, pl, hasDec) {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
	}
	if !reserved && !nav && act.VisibleFlag(hasDec, fl.inertHTMLDoc) &&
		!st.HasFences && st.B64Len == 0 && st.EvasionUnicodeHits == 0 && st.BidiMarkHits == 0 &&
		(st.HexUniEsc == 0 || (container == httpJSON && st.RawByteMask[0]&(1<<'<'|1<<'>') == 0 && st.RawDecodeFlags&ragel.DecodeFlagUnsafeUnicodeEsc == 0)) &&
		verifyInertHTMLNoHardExploit(act, pl, hasDec) {
		const allowedHTMLDocMask = 1<<(DimPrimXXEEntity-24) | 1<<(DimPrimXSSTagDOM-24) | 1<<(DimPrimXSSEventProto-24) | 1<<(Dim2xSubXSSBreakout-24)
		if singleFamily(xv[:], allowedHTMLDocMask) {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
	}
	if act.VisibleFlag(hasDec, fl.inertLineDoc) && !st.HasFences && st.B64Len == 0 && st.BidiMarkHits == 0 &&
		xv[Dim2xSubCRLFHeaderSplit] >= minHTTPValueRisk &&
		base[DimReconScannerSignal] < minHTTPValueRisk &&
		act.Chain(ragel.TrackRaw, id.reconScanner).Unfenced == 0 &&
		act.Chain(ragel.TrackRaw, id.pathSensitiveFile).Unfenced == 0 &&
		(!hasDec || (act.Chain(ragel.TrackDecoded, id.reconScanner).Unfenced == 0 && act.Chain(ragel.TrackDecoded, id.pathSensitiveFile).Unfenced == 0)) {
		const allowedLineMask = 1<<(Dim2xSubCRLFHeaderSplit-24) | 1<<(DimPrimXSSTagDOM-24) |
			1<<(Dim2xSubOpenRedirect-24) | 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
		if singleFamily(xv[:], allowedLineMask) {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
	}
	// Single-pass verified scalarArray (PHP/Python preference array), versionTag, catalog text, and displayIDs.
	if simpleHTTPText(st) {
		const arrayHints = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserPHPPy-24)
		trArr := ragel.TrackRaw
		if hasDec {
			trArr = ragel.TrackDecoded
		}
		if xv[Dim2xSubDeserPHPPy] >= minHTTPValueRisk && act.Flag(trArr, fl.scalarArray) && singleFamily(xv[:], arrayHints) {
			dst.verified = HTTPResolvedPreference
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedPreference
			}
			return
		}
		if xv[DimPrimXSSEventProto] >= minHTTPValueRisk && container == httpJSON && !st.HasDecoded &&
			st.BytesTotal <= 64 && st.Freq[':'] == 1 && st.HighBytes == 0 &&
			st.Symbols == 1+int(st.Freq['.'])+int(st.Freq['_']) && st.Spaces == 0 &&
			isHTTPVersionKeyName(f.name) && act.Flag(trArr, fl.versionTag) &&
			singleFamily(xv[:], 1<<(DimPrimXSSEventProto-24)) {
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
			if dst.resolution == 0 {
				dst.resolution = HTTPResolvedMetadata
			}
			return
		}
		if loc == LocBody && st.BytesTotal <= 1024 && !nav {
			if container == httpJSON && !st.HasDecoded && act.Flag(ragel.TrackRaw, fl.facetFilter) &&
				singleFamily(xv[:], timeHints|1<<(DimPrimSQLDML-24)|1<<(DimPrimTautology-24)) &&
				!act.AnyFlag(fl.hardSQLCore) &&
				act.Chain(ragel.TrackRaw, id.sqlTimeBlind).Hits == 0 &&
				act.Chain(ragel.TrackRaw, id.sqlQuoteTaut).Hits == 0 {
				dst.verified = HTTPResolvedTitle
				if dst.resolution == 0 {
					dst.resolution = HTTPResolvedTitle
				}
				return
			}
			if container == httpForm && hasDec && act.Flag(ragel.TrackDecoded, fl.numberedTitles) &&
				singleFamily(xv[:], 1<<(DimPrimWebShellCode-24)) &&
				act.Chain(ragel.TrackDecoded, id.webshellExecIn).Hits == 0 &&
				act.Chain(ragel.TrackDecoded, id.webshellExecBare).Hits == 1 {
				dst.verified = HTTPResolvedTitle
				if dst.resolution == 0 {
					dst.resolution = HTTPResolvedTitle
				}
				return
			}
		}
		const templateHints = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
		if xv[DimPrimTemplateExpr] >= minHTTPValueRisk && singleFamily(xv[:], templateHints) && !act.AnyFlag(fl.sizedIcon) {
			disp := displayIDs{f: fl, id: id, reg: &pl.regs, sl: sl}
			if disp.field(st, *act, container == httpJSON, nil) {
				dst.verified = HTTPResolvedTemplate
				if dst.resolution == 0 {
					dst.resolution = HTTPResolvedTemplate
				}
				return
			}
		}
	}
	if reserved || nav {
		return
	}
	isCleanJSONBody := loc == LocBody && container == httpJSON && st.Ctrls == 0 && st.URLEncBytes == 0
	crlfOK := xv[Dim2xSubCRLFHeaderSplit] < minHTTPValueRisk || (isCleanJSONBody && xv[Dim2xSubCRLFHeaderSplit] < .70)
	corrMask := pl.corroboratedFlags
	if isCleanJSONBody {
		nlID := uint(fl.hasEncNewline)
		if nlID/64 < uint(len(corrMask)) {
			corrMask[nlID/64] &^= uint64(1) << (nlID % 64)
		}
	}
	if !dst.template && !dst.eventAttr &&
		xv[Dim2xSubURLAuthorityRisk] < .70 && crlfOK &&
		xv[Dim2xSubAuthJWTTamper] < .70 && xv[Dim2xEvasionPackerObfusc] < .70 &&
		!hasCompletedAttackChainFacts(act, id, ragel.TrackRaw) &&
		(!hasDec || !hasCompletedAttackChainFacts(act, id, ragel.TrackDecoded)) &&
		(!hasB64 || !hasCompletedAttackChainFacts(act, id, ragel.TrackBase64)) &&
		!act.Intersects(ragel.TrackRaw, &corrMask) &&
		(!hasDec || !act.Intersects(ragel.TrackDecoded, &corrMask)) &&
		act.Slot(ragel.TrackRaw, sl.arithProbeScore) == 0 &&
		(!hasDec || act.Slot(ragel.TrackDecoded, sl.arithProbeScore) == 0) {
		dst.uncorroborated = true
	}

	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	if st.BytesTotal < 64 || st.EvasionUnicodeHits != 0 ||
		hasB64 && hasCompletedAttackChainFacts(act, id, ragel.TrackBase64) ||
		hasDec && (st.NormLen < 64 || st.NestedLayers > 2 || (st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			act.Flag(ragel.TrackDecoded, fl.startsMarkupEsc)) ||
		act.Flag(ragel.TrackRaw, fl.startsMarkupEsc) ||
		!hasAnyGenreSlotOrFenceFacts(act, sl, hasDec) {
		return
	}
	normLen := st.BytesTotal
	if hasDec {
		if st.NormTrim.FirstByte == '{' && st.NormTrim.LastByte == '}' {
			return
		}
		normLen = st.NormLen
	}
	outerJSON := act.Flag(ragel.TrackRaw, fl.morphOuterJSON) || (hasDec && act.Flag(ragel.TrackDecoded, fl.morphOuterJSON)) || (sum != nil && sum.outerJSON)
	if outerJSON {
		return
	}
	docObsRaw := uint32(act.Register(ragel.TrackRaw, pl.regs.docObsFacts))
	var docObsDec uint32
	if hasDec {
		docObsDec = uint32(act.Register(ragel.TrackDecoded, pl.regs.docObsFacts))
	}
	hasNewline := st.Freq['\n'] > 0 || (hasDec && st.NormByteMask[0]&(1<<'\n') != 0) ||
		(container == httpJSON && st.Backslashes > 0 && docObsRaw&uint32(docObsJSONEscLF) != 0)
	var minJSSig, srcCodeSig, docArtSig, proseSig float32
	var unfencedProseByte int
	if sum != nil {
		minJSSig, srcCodeSig, docArtSig, proseSig, unfencedProseByte = sum.minJSSignal, sum.sourceCodeSignal, sum.docArticleSignal, sum.proseSignal, sum.unfencedProseByte
	}
	if hasDec && st.NormLen > 0 {
		var decG segmentSummary
		genreInput{st, *act, fl, sl}.decoded(&decG)
		minJSSig = max(minJSSig, decG.minJSSignal)
		srcCodeSig = max(srcCodeSig, decG.sourceCodeSignal)
		docArtSig = max(docArtSig, decG.docArticleSignal)
		proseSig = max(proseSig, decG.proseSignal)
		unfencedProseByte = max(unfencedProseByte, decG.unfencedProseByte)
	}
	isMinJS := (base[Dim2xSuppressMinifiedJS] >= .50 || minJSSig >= .52) && normLen >= 70 && !act.VisibleFlag(hasDec, fl.minJSSQLBlock)
	isSrcCode := hasNewline && (base[Dim2xSuppressSourceCode] >= .50 || srcCodeSig >= .52) && normLen >= 64
	isTechDoc := hasNewline &&
		(base[Dim2xSuppressArticleHTML] >= .50 || docArtSig >= .48 || (docArtSig >= .40 && st.QuotesTick >= 2 && proseSig >= .33) ||
			(base[Dim2xSuppressArticleHTML] >= .38 && st.QuotesTick >= 2 && base[Dim2xSuppressProse] >= .33)) &&
		normLen >= 128 && (unfencedProseByte >= 48 || proseSig >= .33)
	if !isMinJS && !isSrcCode && !isTechDoc {
		return
	}
	if sum != nil && (sum.packerSignal >= .45 || sum.webshellInSignal >= .55 || sum.hardExploit) {
		return
	}
	decodedFenced := (loc == LocQuery || loc == LocCookie || container == httpForm || container == httpJSON) &&
		hasDec && act.FenceTransitions(ragel.TrackRaw) == 0 && act.FenceTransitions(ragel.TrackDecoded) >= 2
	unfHit := func(cid ragel.ChainID) bool {
		if decodedFenced {
			return act.Chain(ragel.TrackDecoded, cid).Unfenced > 0
		}
		return act.Chain(ragel.TrackRaw, cid).Unfenced > 0 || hasDec && act.Chain(ragel.TrackDecoded, cid).Unfenced > 0
	}
	unfFlag := func(fid ragel.FlagID) bool {
		if decodedFenced {
			return act.Unfenced(ragel.TrackDecoded, fid)
		}
		return act.VisibleUnfenced(hasDec, fid)
	}
	jsIdioms := act.Slot(ragel.TrackRaw, sl.jsIdioms) + act.Slot(ragel.TrackDecoded, sl.jsIdioms)
	srcDecls := act.Slot(ragel.TrackRaw, sl.srcDecls) + act.Slot(ragel.TrackDecoded, sl.srcDecls)
	startsWithFence := docObsRaw&uint32(docObsStartsFence) != 0 || st.RawTrim.FirstByte == '`' || (hasDec && st.NormTrim.FirstByte == '`')
	hasAnyPromptChain := act.Chain(ragel.TrackRaw, id.promptDirect).Hits+act.Chain(ragel.TrackRaw, id.promptVerbNoun).Hits+act.Chain(ragel.TrackRaw, id.promptNounVerb).Hits > 0 ||
		(hasDec && act.Chain(ragel.TrackDecoded, id.promptDirect).Hits+act.Chain(ragel.TrackDecoded, id.promptVerbNoun).Hits+act.Chain(ragel.TrackDecoded, id.promptNounVerb).Hits > 0)
	chatDelimOK := false
	if unfHit(id.promptDirect) {
		trChat := ragel.TrackRaw
		if hasDec {
			trChat = ragel.TrackDecoded
		}
		isCodeCtx := (isSrcCode || isMinJS) && (jsIdioms >= 2 || srcDecls >= 1)
		chatDelimOK = (isTechDoc && act.Flag(trChat, fl.chatDelimCoveredDoc)) ||
			(isCodeCtx && act.Flag(trChat, fl.chatDelimCoveredCode))
	}
	if unfHit(id.sqlUnionCore) || unfHit(id.sqlQuoteTaut) || unfHit(id.sqlBareTaut) ||
		unfHit(id.sqlTimeBlind) || (unfFlag(fl.sqlSleepCall) && !unfFlag(fl.dotSleep)) ||
		unfHit(id.sqlErrorSys) && (!isSrcCode || unfFlag(fl.hardSQLCore) || unfFlag(fl.doubleDash)) ||
		unfHit(id.xssScriptOpen) || unfHit(id.xssEventAttr) || unfHit(id.xssDangerTagSink) ||
		!isTechDoc && unfHit(id.xssBreakoutTag) ||
		unfHit(id.xssDOMSink) && (unfHit(id.xssDirectCall) || jsIdioms == 0) ||
		unfHit(id.jndiLookup) || unfHit(id.xxeEntitySys) || unfHit(id.xxePHPFilter) ||
		unfHit(id.webshellPHP) || unfHit(id.webshellExecIn) ||
		unfHit(id.crlfSplit) || unfHit(id.authJWTTamper) ||
		unfHit(id.promptVerbNoun) || unfHit(id.promptNounVerb) ||
		(startsWithFence && hasAnyPromptChain) ||
		(unfHit(id.promptDirect) && !chatDelimOK) ||
		unfFlag(fl.xmlNsScriptSink) || unfFlag(fl.inlineTagOnEvent) || unfFlag(fl.hardXSS) ||
		unfFlag(fl.hardCmdUnix) || unfFlag(fl.hardCmdWin) || unfFlag(fl.quotedMutation) ||
		unfFlag(fl.oastCanaryHost) || unfFlag(fl.sstiDoubleBraceGadget) ||
		act.Slot(ragel.TrackRaw, sl.arithProbeScore) > 0 ||
		hasDec && act.Slot(ragel.TrackDecoded, sl.arithProbeScore) > 0 ||
		unfHit(id.pathSensitiveFile) && unfFlag(fl.highRiskFile) ||
		unfHit(id.ssrfDangerScheme) && unfFlag(fl.nonFileDangerScheme) ||
		(!isTechDoc && unfHit(id.ssrfInternal) && unfFlag(fl.highRiskSSRF)) {
		return
	}
	if unfHit(id.pathDotDotMulti) {
		relOK := (!unfFlag(fl.relPathInvalid) && !unfFlag(fl.highRiskFile) && !unfFlag(fl.sensFileAnyHit) && unfFlag(fl.relImportTok))
		if !relOK {
			return
		}
	}
	if isTechDoc && !isMinJS && !isSrcCode {
		inlineBits := [...]uint32{uint32(docObsInlineCmd), uint32(docObsInlineSubshell), uint32(docObsInlineDeser), uint32(docObsInlineSQLStack), uint32(docObsInlineSSRF)}
		decBits := [...]uint32{uint32(docObsDecFenceInlineCmd), uint32(docObsDecFenceInlineSubshell), uint32(docObsDecFenceInlineDeser), uint32(docObsDecFenceInlineSQLStack), uint32(docObsDecFenceInlineSSRF)}
		for j, cid := range [...]ragel.ChainID{id.cmdShellExec, id.cmdSubshell, id.deserJavaJSON, id.sqlStackedDML, id.ssrfInternal} {
			if !unfHit(cid) {
				continue
			}
			var inCode bool
			switch {
			case !hasDec:
				inCode = docObsRaw&inlineBits[j] != 0 || isChainEnclosedInDocCodeFacts(act, ragel.TrackRaw, cid)
			case decodedFenced:
				inCode = docObsDec&decBits[j] != 0 || isChainEnclosedInDocCodeFacts(act, ragel.TrackDecoded, cid)
			default:
				inCode = docObsDec&inlineBits[j] != 0 ||
					(act.Chain(ragel.TrackRaw, cid).Unfenced > 0 && isChainEnclosedInDocCodeFacts(act, ragel.TrackRaw, cid)) ||
					(act.Chain(ragel.TrackDecoded, cid).Unfenced > 0 && isChainEnclosedInDocCodeFacts(act, ragel.TrackDecoded, cid))
			}
			if !inCode {
				if cid == id.sqlStackedDML && !unfFlag(fl.sqlDDLOrWaitfor) ||
					cid == id.ssrfInternal && !unfFlag(fl.highRiskSSRF) ||
					cid == id.deserJavaJSON && !unfFlag(fl.hardJavaSorted) && !unfFlag(fl.hardFastjsonType) && !unfFlag(fl.escapedFastjsonType) {
					continue
				}
				return
			}
		}
	}
	hasSemi := st.Freq[';'] > 0 || (hasDec && st.NormByteMask[0]&(1<<';') != 0)
	dst.codeOrDocSuppressed = true
	dst.verifiedCodeDoc = isTechDoc || isSrcCode || (isMinJS && (hasSemi || hasNewline || jsIdioms >= 2))
	if dst.resolution == 0 {
		dst.resolution = HTTPResolvedMetadata
	}
}

func verifyORMQueryFacts(loc ParamLocation, container uint8, st *ragel.StreamStats, act *ragel.ActionFacts, pl *payloadActions, v *HTTPValueVector, hasDec bool) bool {
	rawBits := act.Register(ragel.TrackRaw, pl.regs.ormVerifyBits)
	var decBits int32
	if hasDec {
		decBits = act.Register(ragel.TrackDecoded, pl.regs.ormVerifyBits)
	}
	if rawBits == 0 && decBits == 0 {
		return false
	}
	if loc != LocBody && loc != LocQuery && loc != LocCookie && loc != LocHeader {
		return false
	}
	percentCarrier := loc == LocQuery || (loc == LocBody && container == httpForm) ||
		((loc == LocCookie || loc == LocHeader) && (st.URLEncBytes > 0 || rawBits&ormBitHasPctU != 0))
	if !percentCarrier && rawBits&ormBitHasPctHex != 0 {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (container != httpJSON || rawBits&ormBitHasUnsafeJSONUni != 0)
	if st.BytesTotal < 12 || st.BytesTotal > 16384 || !st.ValidUTF8 || st.NullBytes != 0 ||
		st.B64Len != 0 || st.EvasionUnicodeHits != 0 || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	if st.HasDecoded {
		maxLayers := 1
		if st.HTMLEntCount > 0 && percentCarrier {
			maxLayers = 2
		}
		if st.NormLen <= 0 || !st.NormValidUTF8 || st.NestedLayers > maxLayers ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(percentCarrier && rawBits&ormBitHasSelPctAlnum != 0) || (hasDec && decBits&ormBitHasPctHex != 0) {
			return false
		}
	}
	var validStrict, validRecord, hasBacktick, hasEscDotDot, hasMyBatis, hasSemiDash, startsInsert bool
	if container == httpJSON && st.URLEncBytes == 0 && st.Backslashes > 0 {
		validStrict = rawBits&ormBitJSONStrict != 0
		validRecord = rawBits&ormBitJSONRecord != 0
		hasBacktick = rawBits&ormBitJSONHasBacktick != 0
		hasEscDotDot = rawBits&ormBitJSONHasEscDotDot != 0
		hasMyBatis = rawBits&ormBitJSONHasMyBatis != 0
		hasSemiDash = rawBits&ormBitJSONHasSemiDash != 0
		startsInsert = rawBits&ormBitJSONStartsInsert != 0
	} else if hasDec && (st.HTMLEntCount == 0 || st.URLEncBytes > 0) {
		validStrict = decBits&ormBitValidStrict != 0
		validRecord = decBits&ormBitValidRecord != 0
		hasBacktick = decBits&ormBitHasBacktick != 0
		hasEscDotDot = decBits&ormBitHasEscDotDot != 0
		hasMyBatis = decBits&ormBitHasMyBatis != 0
		hasSemiDash = decBits&ormBitHasSemiDash != 0
		startsInsert = decBits&ormBitStartsInsert != 0
	} else {
		validStrict = rawBits&ormBitValidStrict != 0
		validRecord = rawBits&ormBitValidRecord != 0
		hasBacktick = rawBits&ormBitHasBacktick != 0
		hasEscDotDot = rawBits&ormBitHasEscDotDot != 0
		hasMyBatis = rawBits&ormBitHasMyBatis != 0
		hasSemiDash = rawBits&ormBitHasSemiDash != 0
		startsInsert = rawBits&ormBitStartsInsert != 0
	}
	allowRecord := st.CommentHits == 0
	if allowRecord && loc != LocQuery && loc != LocBody && startsInsert {
		allowRecord = false
	}
	if (!allowRecord && !validStrict) || (allowRecord && !validRecord) || hasSemiDash {
		return false
	}
	if (v[DimPrimCmdShellMeta] >= minHTTPValueRisk || v[Dim2xSubCMDiUnix] >= minHTTPValueRisk) && !hasBacktick {
		return false
	}
	if v[DimPrimPathTraversal] >= minHTTPValueRisk && !hasEscDotDot {
		return false
	}
	allowedORMFamilyMask := uint64(1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) |
		1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiTimeError-24) | 1<<(Dim2xSubSQLiUnionStack-24) |
		1<<(DimPrimCmdShellMeta-24) | 1<<(Dim2xSubCMDiUnix-24) | 1<<(DimPrimPathTraversal-24))
	if container == httpJSON && st.HexUniEsc > 0 && !hexEscBad {
		allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
	}
	if hasMyBatis {
		allowedORMFamilyMask |= 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24) |
			1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24)
		if st.HTMLEntCount > 0 {
			allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
			if st.RawByteMask[0]&((1<<'\r')|(1<<'\n')) == 0 && rawBits&ormBitHasEncCRLF == 0 {
				allowedORMFamilyMask |= 1 << (Dim2xSubCRLFHeaderSplit - 24)
			}
		}
	}
	if !singleFamily(v[:], allowedORMFamilyMask) {
		return false
	}
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) != 0 ||
			act.Flag(tr, fl.hardSQLUnionNull) || act.Flag(tr, fl.doubleDash) ||
			act.Flag(tr, fl.sqlSleepCall) || act.Flag(tr, fl.hardXSS) ||
			act.Flag(tr, fl.inlineTagOnEvent) || act.Flag(tr, fl.xmlNsScriptSink) ||
			act.Flag(tr, fl.sstiDoubleBraceGadget) || act.Flag(tr, fl.hardSSTIStandalone) ||
			act.Flag(tr, fl.xxeActive) || act.Flag(tr, fl.hardXXE) ||
			act.Flag(tr, fl.hardCmdUnix) || act.Flag(tr, fl.hardCmdWin) ||
			act.Flag(tr, fl.sensFileAnyHit) || act.Flag(tr, fl.highRiskFile) ||
			act.Flag(tr, fl.maskedSystemPath) || act.Flag(tr, fl.oastCanaryHost) {
			return false
		}
		if act.Chain(tr, id.sqlTimeBlind).Hits != 0 ||
			act.Chain(tr, id.sqlTimeDirect).Hits != 0 ||
			act.Chain(tr, id.sqlQuoteTaut).Hits != 0 ||
			act.Chain(tr, id.xssScriptOpen).Hits != 0 ||
			act.Chain(tr, id.xssEventAttr).Hits != 0 ||
			act.Chain(tr, id.xssDangerTagSink).Hits != 0 ||
			act.Chain(tr, id.xssDOMSink).Hits != 0 ||
			act.Chain(tr, id.xssDirectCall).Hits != 0 ||
			act.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			act.Chain(tr, id.jndiLookup).Hits != 0 ||
			act.Chain(tr, id.xxeEntitySys).Hits != 0 ||
			act.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			act.Chain(tr, id.webshellExecIn).Hits != 0 ||
			act.Chain(tr, id.webshellExecBare).Hits != 0 ||
			act.Chain(tr, id.cmdShellExec).Hits != 0 ||
			act.Chain(tr, id.cmdWinPS).Hits != 0 ||
			act.Chain(tr, id.pathDotDotMulti).Hits != 0 ||
			act.Chain(tr, id.pathSensitiveFile).Hits != 0 {
			return false
		}
	}
	return true
}

func verifyDeclarativeTemplateFacts(loc ParamLocation, container uint8, st *ragel.StreamStats, act *ragel.ActionFacts, pl *payloadActions, v *HTTPValueVector, hasDec bool) bool {
	rawBits := act.Register(ragel.TrackRaw, pl.regs.tmplVerifyBits)
	var decBits int32
	if hasDec {
		decBits = act.Register(ragel.TrackDecoded, pl.regs.tmplVerifyBits)
	}
	if rawBits == 0 && decBits == 0 {
		return false
	}
	if loc != LocBody && loc != LocQuery && loc != LocCookie && loc != LocHeader {
		return false
	}
	percentCarrier := loc == LocQuery || (loc == LocBody && container == httpForm) ||
		((loc == LocCookie || loc == LocHeader) && (st.URLEncBytes > 0 || rawBits&tmplBitHasPctU != 0))
	if !percentCarrier && rawBits&tmplBitHasNonLitPctHex != 0 {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (container != httpJSON || rawBits&tmplBitHasUnsafeJSONUni != 0)
	allowedEvasionHits := st.LatinFoldHits
	if container == httpJSON && st.HexUniEsc > 0 && !hexEscBad && rawBits&tmplBitHasNonLitPctHex == 0 {
		allowedEvasionHits += st.HexUniEsc
	}
	if st.BytesTotal < 4 || st.BytesTotal > 16384 || !st.ValidUTF8 || st.NullBytes != 0 ||
		st.B64Len != 0 || st.EvasionUnicodeHits > allowedEvasionHits || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	encodedMakoDef := percentCarrier && st.HasDecoded && !st.NormValidUTF8 && st.NestedLayers == 2 &&
		rawBits&tmplBitEncodedMakoDef != 0
	if st.HasDecoded {
		onlyMakoDefPct := (!percentCarrier && rawBits&tmplBitHasNonLitPctHex == 0) || encodedMakoDef
		if st.NormLen <= 0 || (!st.NormValidUTF8 && !onlyMakoDefPct) || st.NestedLayers > 2 ||
			(st.NestedLayers == 2 && !encodedMakoDef && ((hasDec && decBits&tmplBitHasNonLitPctHex != 0) || rawBits&tmplBitHasDoublePctDelim != 0)) ||
			(st.NestedLayers <= 1 && !onlyMakoDefPct && hasDec && decBits&tmplBitHasNonLitPctHex != 0) ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(percentCarrier && rawBits&tmplBitHasSelPctAlnum != 0) {
			return false
		}
	}
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	if act.AnyFlag(fl.sizedIcon) {
		return false
	}
	const allowedTemplateFamilyMask = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24) |
		1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) | 1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiTimeError-24) |
		1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24) | 1<<(DimPrimXXEEntity-24) |
		1<<(DimPrimPathTraversal-24)
	allowedMask := uint64(allowedTemplateFamilyMask)
	if v[Dim2xEvasionPackerObfusc] < .70 || (container == httpJSON && st.HexUniEsc > 0 && !hexEscBad) {
		allowedMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
	}
	if container == httpJSON && st.Ctrls == 0 && rawBits&tmplBitHasNonLitPctHex == 0 && v[Dim2xSubCRLFHeaderSplit] < .70 {
		allowedMask |= 1 << (Dim2xSubCRLFHeaderSplit - 24)
	}
	if !singleFamily(v[:], allowedMask) {
		return false
	}
	hasArithProbe := false
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) != 0 {
			hasArithProbe = true
		}
		if act.Flag(tr, fl.sstiDoubleBraceGadget) || act.Flag(tr, fl.hardSSTIStandalone) ||
			act.Flag(tr, fl.oastCanaryHost) || act.Flag(tr, fl.vbsOrDataHTML) ||
			act.Flag(tr, fl.hardXSS) || act.Flag(tr, fl.inlineTagOnEvent) ||
			act.Flag(tr, fl.xmlNsScriptSink) || act.Flag(tr, fl.xxeActive) ||
			act.Flag(tr, fl.hardXXE) || act.Flag(tr, fl.hardSQLCore) ||
			act.Flag(tr, fl.sqlSleepCall) || act.Flag(tr, fl.quotedMutation) ||
			act.Flag(tr, fl.commandAction) || act.Flag(tr, fl.hardCmdUnix) ||
			act.Flag(tr, fl.hardCmdWin) || act.Flag(tr, fl.sensFileAnyHit) ||
			act.Flag(tr, fl.highRiskFile) || act.Flag(tr, fl.maskedSystemPath) {
			return false
		}
		if act.Chain(tr, id.sqlSelectFrom).Hits != 0 ||
			act.Chain(tr, id.sqlUnionCore).Hits != 0 ||
			act.Chain(tr, id.sqlStackedDML).Hits != 0 ||
			(act.Chain(tr, id.sqlQuoteTaut).Hits != 0 && (v[DimPrimSQLDML] >= .35 || act.Flag(tr, fl.sqlCommentDash))) ||
			act.Chain(tr, id.sqlBareTaut).Hits != 0 ||
			act.Chain(tr, id.sqlTimeBlind).Hits != 0 ||
			act.Chain(tr, id.sqlTimeDirect).Hits != 0 ||
			act.Chain(tr, id.sqlErrorSys).Hits != 0 ||
			act.Chain(tr, id.sqlOrderBy).Hits != 0 ||
			act.Chain(tr, id.xssScriptOpen).Hits != 0 ||
			act.Chain(tr, id.xssEventAttr).Hits != 0 ||
			act.Chain(tr, id.xssDangerTagSink).Hits != 0 ||
			act.Chain(tr, id.xssDOMSink).Hits != 0 ||
			act.Chain(tr, id.xssDirectCall).Hits != 0 ||
			act.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			act.Chain(tr, id.xxeEntitySys).Hits != 0 ||
			act.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			act.Chain(tr, id.jndiLookup).Hits != 0 ||
			act.Chain(tr, id.webshellExecIn).Hits != 0 ||
			act.Chain(tr, id.webshellExecBare).Hits != 0 ||
			act.Chain(tr, id.cmdShellExec).Hits != 0 ||
			act.Chain(tr, id.cmdSubshell).Hits != 0 ||
			act.Chain(tr, id.cmdWinPS).Hits != 0 ||
			act.Chain(tr, id.pathSensitiveFile).Hits != 0 {
			return false
		}
	}
	checkPaths := v[DimPrimPathTraversal] >= minHTTPValueRisk
	if container == httpJSON && rawBits&tmplBitHasNonLitPctHex == 0 && st.Backslashes > 0 {
		if hasArithProbe {
			return rawBits&tmplBitJSONValidMath != 0
		}
		if checkPaths {
			return rawBits&tmplBitJSONValidPaths != 0
		}
		return rawBits&tmplBitJSONValidNoPaths != 0
	}
	if encodedMakoDef {
		if hasArithProbe {
			return false
		}
		if loc == LocQuery || container == httpForm {
			if checkPaths {
				return rawBits&tmplBitMakoFormPaths != 0
			}
			return rawBits&tmplBitMakoFormNoPaths != 0
		}
		if checkPaths {
			return rawBits&tmplBitMakoURIPaths != 0
		}
		return rawBits&tmplBitMakoURINoPaths != 0
	}
	bits := rawBits
	if percentCarrier && hasDec && st.URLEncBytes > 0 && st.HTMLEntCount == 0 {
		bits = decBits
	}
	if hasArithProbe {
		return bits&tmplBitValidMath != 0
	}
	if checkPaths {
		return bits&tmplBitValidPaths != 0
	}
	return bits&tmplBitValidNoPaths != 0
}

func verifyInertXMLNoHardExploit(act *ragel.ActionFacts, pl *payloadActions, hasDec bool) bool {
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) != 0 ||
			act.Flag(tr, fl.xxeActive) || act.Flag(tr, fl.hardXXE) ||
			act.Flag(tr, fl.hardXSS) || act.Flag(tr, fl.inlineTagOnEvent) ||
			act.Flag(tr, fl.xmlNsScriptSink) || act.Flag(tr, fl.vbsOrDataHTML) ||
			act.Flag(tr, fl.oastCanaryHost) || act.Flag(tr, fl.sstiDoubleBraceGadget) ||
			act.Flag(tr, fl.hardSSTIStandalone) || act.Flag(tr, fl.hardSQLCore) ||
			act.Flag(tr, fl.commandAction) || act.Flag(tr, fl.hardCmdUnix) ||
			act.Flag(tr, fl.hardCmdWin) || act.Flag(tr, fl.sensFileAnyHit) ||
			act.Flag(tr, fl.highRiskFile) || act.Flag(tr, fl.maskedSystemPath) {
			return false
		}
		if act.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			act.Chain(tr, id.xssScriptOpen).Hits != 0 || act.Chain(tr, id.xssEventAttr).Hits != 0 ||
			act.Chain(tr, id.xssDangerTagSink).Hits != 0 || act.Chain(tr, id.xssDOMSink).Hits != 0 ||
			act.Chain(tr, id.xssDirectCall).Hits != 0 || act.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			act.Chain(tr, id.jndiLookup).Hits != 0 || act.Chain(tr, id.pathSensitiveFile).Hits != 0 ||
			act.Chain(tr, id.cmdShellExec).Hits != 0 || act.Chain(tr, id.cmdSubshell).Hits != 0 ||
			act.Chain(tr, id.cmdWinPS).Hits != 0 || act.Chain(tr, id.webshellExecIn).Hits != 0 ||
			act.Chain(tr, id.webshellExecBare).Hits != 0 || act.Chain(tr, id.webshellPHP).Hits != 0 ||
			act.Chain(tr, id.sqlSelectFrom).Hits != 0 || act.Chain(tr, id.sqlUnionCore).Hits != 0 ||
			act.Chain(tr, id.sqlQuoteTaut).Hits != 0 || act.Chain(tr, id.sqlBareTaut).Hits != 0 ||
			act.Chain(tr, id.sqlTimeBlind).Hits != 0 || act.Chain(tr, id.sqlTimeDirect).Hits != 0 ||
			act.Chain(tr, id.sqlErrorSys).Hits != 0 {
			return false
		}
	}
	return true
}

func verifyInertHTMLNoHardExploit(act *ragel.ActionFacts, pl *payloadActions, hasDec bool) bool {
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) != 0 ||
			act.Flag(tr, fl.xxeActive) || act.Flag(tr, fl.hardXXE) ||
			act.Flag(tr, fl.hardXSS) || act.Flag(tr, fl.inlineTagOnEvent) ||
			act.Flag(tr, fl.xmlNsScriptSink) || act.Flag(tr, fl.vbsOrDataHTML) ||
			act.Flag(tr, fl.oastCanaryHost) || act.Flag(tr, fl.sstiDoubleBraceGadget) ||
			act.Flag(tr, fl.hardSSTIStandalone) || act.Flag(tr, fl.hardSQLCore) ||
			act.Flag(tr, fl.commandAction) || act.Flag(tr, fl.hardCmdUnix) ||
			act.Flag(tr, fl.hardCmdWin) || act.Flag(tr, fl.sensFileAnyHit) ||
			act.Flag(tr, fl.highRiskFile) || act.Flag(tr, fl.maskedSystemPath) {
			return false
		}
		if act.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			act.Chain(tr, id.xssScriptOpen).Hits != 0 || act.Chain(tr, id.xssEventAttr).Hits != 0 ||
			act.Chain(tr, id.xssDOMSink).Hits != 0 || act.Chain(tr, id.xssDirectCall).Hits != 0 ||
			act.Chain(tr, id.xssPseudoProto).Hits != 0 || act.Chain(tr, id.jndiLookup).Hits != 0 ||
			act.Chain(tr, id.pathSensitiveFile).Hits != 0 ||
			act.Chain(tr, id.cmdShellExec).Hits != 0 || act.Chain(tr, id.cmdSubshell).Hits != 0 ||
			act.Chain(tr, id.cmdWinPS).Hits != 0 || act.Chain(tr, id.webshellExecIn).Hits != 0 ||
			act.Chain(tr, id.webshellExecBare).Hits != 0 || act.Chain(tr, id.webshellPHP).Hits != 0 ||
			act.Chain(tr, id.sqlUnionCore).Hits != 0 || act.Chain(tr, id.sqlQuoteTaut).Hits != 0 ||
			act.Chain(tr, id.sqlBareTaut).Hits != 0 || act.Chain(tr, id.sqlTimeBlind).Hits != 0 ||
			act.Chain(tr, id.sqlTimeDirect).Hits != 0 || act.Chain(tr, id.sqlErrorSys).Hits != 0 {
			return false
		}
	}
	return true
}

func computeSlotEvidenceTierFacts(dst *httpValueSlot, pl *payloadActions, st *ragel.StreamStats, act *ragel.ActionFacts, v *PVec2x, hasDec bool) uint8 {
	if st.HasFences || dst.verifiedTemplate || dst.verifiedORM || dst.verifiedStructuredDoc || dst.proseOrSearchSuppressed ||
		(dst.codeOrDocSuppressed && dst.verifiedCodeDoc) {
		return 0
	}
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	var tier uint8
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) >= 90 ||
			act.Flag(tr, fl.sstiDoubleBraceGadget) ||
			act.Flag(tr, fl.hardSSTIStandalone) ||
			act.Chain(tr, id.sstiReflect).Unfenced > 0 ||
			(act.Chain(tr, id.sstiExprGadget).Unfenced > 0 && !act.Flag(tr, fl.templateOperand)) ||
			act.Flag(tr, fl.hardSQLUnionNull) ||
			act.Flag(tr, fl.sqlSleepCall) ||
			act.Flag(tr, fl.quotedMutation) ||
			act.Chain(tr, id.sqlTimeBlind).Unfenced > 0 ||
			act.Chain(tr, id.sqlTimeDirect).Unfenced > 0 ||
			act.Chain(tr, id.sqlErrorSys).Unfenced > 0 ||
			act.Chain(tr, id.sqlQuoteTaut).Unfenced > 0 ||
			act.Chain(tr, id.sqlBareTaut).Unfenced > 0 ||
			(act.Chain(tr, id.sqlUnionCore).Unfenced > 0 && (!act.Flag(tr, fl.standaloneSQL) || act.Flag(tr, fl.doubleDash))) ||
			(act.Flag(tr, fl.hardSQLCore) && (!act.Flag(tr, fl.standaloneSQL) || act.Flag(tr, fl.doubleDash))) ||
			act.Flag(tr, fl.hardXSS) ||
			act.Flag(tr, fl.inlineTagOnEvent) ||
			act.Flag(tr, fl.xmlNsScriptSink) ||
			act.Chain(tr, id.xssScriptOpen).Unfenced > 0 ||
			act.Chain(tr, id.xssPseudoProto).Unfenced > 0 ||
			(act.Chain(tr, id.xssEventAttr).Unfenced > 0 && (act.Chain(tr, id.xssDangerTagSink).Unfenced > 0 || act.Chain(tr, id.xssDirectCall).Unfenced > 0)) ||
			dst.launch ||
			act.Flag(tr, fl.hardCmdUnix) ||
			act.Flag(tr, fl.hardCmdWin) ||
			act.Chain(tr, id.cmdShellExec).Unfenced > 0 ||
			act.Chain(tr, id.cmdSubshell).Unfenced > 0 ||
			act.Chain(tr, id.cmdWinPS).Unfenced > 0 ||
			act.Chain(tr, id.webshellExecIn).Unfenced > 0 ||
			act.Chain(tr, id.webshellPHP).Unfenced > 0 ||
			act.Flag(tr, fl.xxeActive) ||
			act.Flag(tr, fl.hardXXE) ||
			act.Chain(tr, id.xxePHPFilter).Unfenced > 0 ||
			act.Chain(tr, id.jndiLookup).Unfenced > 0 ||
			act.Flag(tr, fl.oastCanaryHost) ||
			act.Flag(tr, fl.highRiskSSRF) ||
			act.Flag(tr, fl.hardDeserPHPPy) ||
			act.Flag(tr, fl.hardJavaSorted) ||
			(act.Flag(tr, fl.hardFastjsonType) && act.Flag(tr, fl.hardFastjsonPkg)) ||
			(act.Chain(tr, id.pathSensitiveFile).Unfenced > 0 && (act.Chain(tr, id.pathDotDotMulti).Unfenced > 0 || act.Flag(tr, fl.highRiskFile))) {
			return 4
		}
		if hasCompletedAttackChainFacts(act, id, tr) &&
			v[Dim2xSuppressSourceCode] < .5 && v[Dim2xSuppressProse] < .5 && v[Dim2xSuppressArticleHTML] < .5 {
			tier = 3
		}
	}
	return tier
}

func isHTTPVersionKeyName(k string) bool {
	n := len(k) - len("version")
	if n < 0 {
		return false
	}
	tail := k[n:]
	for i := 0; i < len("version"); i++ {
		if asciiLowerLUT[tail[i]] != "version"[i] {
			return false
		}
	}
	return n == 0 || k[n] == 'V' && k[n-1] >= 'a' && k[n-1] <= 'z' || k[n-1] == '_' || k[n-1] == '-'
}

// canScreenSQLTimeConjunction mirrors v0.4.2 screenPrimitives strictly from
// single-pass StreamStats and ActionFacts: a lone English conjunction starting
// a partial time-blind chain without any completed SQL time/error chain or hard
// SQL flag must not fire DimPrimSQLFunc + Dim2xSubSQLiTimeError.
func canScreenSQLTimeConjunction(v *PVec2x, st *ragel.StreamStats, act ragel.ActionFacts, pl *payloadActions) bool {
	if st == nil || pl == nil || st.B64Len != 0 || !st.ValidUTF8 || st.NullBytes != 0 {
		return false
	}
	fl := &pl.flags
	if !act.AnyFlag(fl.sqlBoolOrSelectSpace) || act.AnyFlag(fl.hardSQLCore) ||
		act.AnyFlag(fl.hardSQLConfirm) || act.AnyFlag(fl.doubleDash) || !singleFamily(v[:], timeHints) {
		return false
	}
	id := &pl.ids
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			continue
		}
		if act.Chain(tr, id.sqlTimeBlind).Hits > 0 || act.Chain(tr, id.sqlTimeDirect).Hits > 0 ||
			act.Chain(tr, id.sqlErrorSys).Hits > 0 || act.Chain(tr, id.sqlOrderBy).Hits > 0 {
			return false
		}
	}
	return true
}

func isSplitPassiveHTMLName(name string) bool {
	if len(name) < 7 || len(name) > 40 {
		return false
	}
	// Exact allowlist of passive HTML opening tag + attribute prefixes when a bare
	// HTML example in query/form splits at its first '=' (mirrors v0.4.2 completeFormPair).
	b := []byte(name)
	switch {
	case eqFoldASCII(b, "<form action"), eqFoldASCII(b, "<form+action"), eqFoldASCII(b, "%3cform%20action"), eqFoldASCII(b, "%3cform+action"),
		eqFoldASCII(b, "<form method"), eqFoldASCII(b, "<form+method"), eqFoldASCII(b, "%3cform%20method"), eqFoldASCII(b, "%3cform+method"),
		eqFoldASCII(b, "<button type"), eqFoldASCII(b, "<button+type"), eqFoldASCII(b, "%3cbutton%20type"), eqFoldASCII(b, "%3cbutton+type"),
		eqFoldASCII(b, "<button className"), eqFoldASCII(b, "<button+className"), eqFoldASCII(b, "%3cbutton%20className"), eqFoldASCII(b, "%3cbutton+className"),
		eqFoldASCII(b, "<input value"), eqFoldASCII(b, "<input+value"), eqFoldASCII(b, "%3cinput%20value"), eqFoldASCII(b, "%3cinput+value"),
		eqFoldASCII(b, "<script type"), eqFoldASCII(b, "<script+type"), eqFoldASCII(b, "%3cscript%20type"), eqFoldASCII(b, "%3cscript+type"),
		eqFoldASCII(b, "<html lang"), eqFoldASCII(b, "<html+lang"), eqFoldASCII(b, "%3chtml%20lang"), eqFoldASCII(b, "%3chtml+lang"),
		eqFoldASCII(b, "<a href"), eqFoldASCII(b, "<a+href"), eqFoldASCII(b, "%3ca%20href"), eqFoldASCII(b, "%3ca+href"):
		return true
	}
	return false
}
