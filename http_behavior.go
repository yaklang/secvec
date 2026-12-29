//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// HTTPBehavior identifies a combination of syntax on a single field and
// track. A zero value means that no independent behavior was confirmed.
type HTTPBehavior uint8

const (
	HTTPBehaviorCallback HTTPBehavior = iota + 1
	HTTPBehaviorCommand
	HTTPBehaviorTemplateProbe
	HTTPBehaviorSQL
	HTTPBehaviorExternalEntity
	HTTPBehaviorSystemPath
	HTTPBehaviorActiveMarkup
	HTTPBehaviorServerScript
	// HTTPBehaviorPromptDirective identifies an instruction scoped to
	// an explicit prompt field or user message. It is observation-only.
	HTTPBehaviorPromptDirective
	// HTTPBehaviorDeserialization identifies format-verified binary, bytecode,
	// polymorphic-type, or Phar-archive deserialization payloads.
	HTTPBehaviorDeserialization
	// HTTPBehaviorSSRF identifies parser-differential URL authority or internal/cloud
	// metadata server-side request forgery targets.
	HTTPBehaviorSSRF
	// HTTPBehaviorTrustHeaderPoison identifies spoofed, obfuscated, conflicting,
	// or payload-injected proxy client-IP, Host, and routing override headers.
	HTTPBehaviorTrustHeaderPoison
	// HTTPBehaviorSmuggling identifies dual-view HTTP/1.x CL/TE desynchronization,
	// obfuscated transfer framing, forbidden chunk trailers, or embedded request lines.
	HTTPBehaviorSmuggling
	// HTTPBehaviorDomainViolation identifies high-certainty violation of a route
	// parameter's learned business semantic domain lattice.
	HTTPBehaviorDomainViolation
	// HTTPBehaviorAuthTamper identifies corroborated token tampering.
	HTTPBehaviorAuthTamper
	// HTTPBehaviorOpenRedirect confirms a navigation target with an
	// authority or scheme ambiguity. It is observation-only.
	HTTPBehaviorOpenRedirect
	// HTTPBehaviorQueryOperator identifies a complete query-language
	// operation or a directory filter breakout. It is observation-only.
	HTTPBehaviorQueryOperator

	// HTTPBehaviorHeaderBoundary is a header transition in a single
	// parameter. It makes no assertion about the outer wire framing.
	HTTPBehaviorHeaderBoundary

	// HTTPBehaviorJSONParser identifies parser-differential JSON structures.
	// It is observation-only.
	HTTPBehaviorJSONParser

	// HTTPBehaviorFileUpload confirms a spoofed executable filename,
	// server-side upload configuration hijack, or disguised file upload.
	// It is observation-only.
	HTTPBehaviorFileUpload

	// HTTPBehaviorHPP identifies parameter-pollution container, separator,
	// or authority conflicts. It is observation-only.
	HTTPBehaviorHPP

	// HTTPBehaviorEmbeddedSmuggling identifies protocol framing or desync
	// conflicts inside a field record. It is observation-only.
	HTTPBehaviorEmbeddedSmuggling

	httpBehaviorMax = HTTPBehaviorEmbeddedSmuggling
)

// MaxHTTPBehavior returns the highest defined HTTPBehavior ordinal for closed-schema telemetry.
func MaxHTTPBehavior() HTTPBehavior { return httpBehaviorMax }

// HTTPBehaviorEvidence is a copyable audit record. Index is the zero-based
// input field index, like HTTPRegion.Index. Its field may be outside top-K.
// No user-supplied names, values or pointers are retained.
type HTTPBehaviorEvidence struct {
	Kind     HTTPBehavior
	Track    ragel.TrackKind
	Index    int
	Location ParamLocation
}

// Auth headers carry a credential contract. An unsigned object in an
// arbitrary application field has no such contract. Preserve the observation
// and let independent evidence, including the request model, decide.
func (s *HTTPScanStats) tokenThreatFacts(m classicalInspectMatch, f httpParamRef, reinforced bool) bool {
	if m.chain == "" {
		return m.isThreat
	}
	obs := m.jwtObservation()
	s.JWT |= obs
	if obs == JWTUnsigned {
		switch f.name {
		case "authorization", "proxy-authorization", "x-auth-token", "access_token", "id_token", "refresh_token",
			"token", "jwt", "auth_token":
			return true
		}
		return reinforced
	}
	return m.isThreat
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
	case HTTPBehaviorCallback, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP, HTTPBehaviorEmbeddedSmuggling:
		return 1
	case HTTPBehaviorSQL, HTTPBehaviorTemplateProbe, HTTPBehaviorTrustHeaderPoison, HTTPBehaviorPromptDirective:
		return 2
	default:
		return 3
	}
}

func (w *HTTPRegionWorkspace) isBenignStandaloneORMFieldOutput(out ragel.RegionOutput, acts ragel.ActionFacts, st *ragel.StreamStats, e *payloadRulesEngine, f httpParamRef, meta *httpFieldMeta) bool {
	customHeader := f.loc == LocHeader && !reservedHTTPKey(unsafeStrBytes(f.name))
	if f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader {
		return false
	}
	fl, id := &e.flags, &e.ids
	hasDec := st.HasDecoded && !meta.truncated && st.NormLen > 0
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if acts.Flag(tr, fl.hardSQLUnionNull) || acts.Flag(tr, fl.doubleDash) ||
			acts.Chain(tr, id.sqlTimeBlind).Unfenced != 0 {
			return false
		}
	}
	if !(acts.Flag(ragel.TrackRaw, fl.standaloneSQL) ||
		(hasDec && acts.Flag(ragel.TrackDecoded, fl.standaloneSQL)) ||
		outAnchorBits(acts, ragel.TrackRaw)&ancWrappedSQLPfx != 0 ||
		(hasDec && outAnchorBits(acts, ragel.TrackDecoded)&ancWrappedSQLPfx != 0)) {
		return false
	}
	percentCarrier := f.loc == LocQuery || f.loc == LocCookie || customHeader || (f.loc == LocBody && meta.container == httpForm)
	if percentCarrier && (st.URLEncBytes != 0 || maskHas(&st.RawByteMask, '%')) && hasSelectivePctAlnumStats(st) {
		return false
	}
	if outLexBits(out, ragel.TrackRaw)&(1<<lexSemiDash) != 0 || (hasDec && outLexBits(out, ragel.TrackDecoded)&(1<<lexSemiDash) != 0) {
		return false
	}
	if meta.container == httpJSON && st.URLEncBytes == 0 {
		return outIsBenignSQLDoc(out, ragel.TrackRaw, maskHas(&st.RawByteMask, '\\'))
	}
	if hasDec && (st.HTMLEntCount == 0 || st.URLEncBytes > 0) {
		return outIsBenignSQLDoc(out, ragel.TrackDecoded, false)
	}
	return outIsBenignSQLDoc(out, ragel.TrackRaw, false)
}

func hasSemiDashSQLTail(b []byte, m *[4]uint64, fullMask bool) bool {
	if fullMask && m[0]&(1<<';'|1<<'-') != (1<<';'|1<<'-') {
		return false
	}
	for i := 0; i+2 < len(b); {
		j := findByte(b[i:], ';')
		if j < 0 {
			return false
		}
		i += j + 1
		if i+1 < len(b) && b[i] == '-' && b[i+1] == '-' {
			return true
		}
		if i+2 < len(b) && b[i] == ' ' && b[i+1] == '-' && b[i+2] == '-' {
			return true
		}
	}
	return false
}

func mayCaptureDestination(m *httpFieldMeta, width int, st *ragel.StreamStats, a ragel.ActionFacts) bool {
	if width < 6 || width > 3*maxProofBytes || m.literal || m.filename || m.fileContent ||
		m.truncated || m.conflict || m.broken || m.overflow || m.noTrack ||
		m.component == httpNameOnly && !m.textPair {
		return false
	}
	if st.RawByteMask[0]&(1<<'/'|1<<':'|1<<'%') == 0 && st.NormByteMask[0]&(1<<'/'|1<<':') == 0 &&
		st.NormByteMask[1]&(1<<('\\'-64)) == 0 && st.Backslashes == 0 && st.HighBytes == 0 {
		return false
	}
	if st.BytesTotal == width && st.URLEncBytes == 0 && st.Backslashes == 0 && st.HighBytes == 0 &&
		st.NormHighBytes == 0 && st.NullBytes == 0 &&
		st.RawByteMask[0]&(1<<'%') == 0 && (st.RawByteMask[1]|st.NormByteMask[1])&(1<<('\\'-64)) == 0 {
		fb := st.RawTrim.FirstByte
		if fb == '/' {
			bits, ok := a.Classes(ragel.TrackRaw, destinationPrefix)
			return st.RawTrim.LeadWS != 0 || !ok || bits&prefixOpenSlash != 0 ||
				st.RawByteMask[0]&(1<<'?'|1<<':') != 0 ||
				m.nameBinding == 0 || m.nameBinding&bindingFileLead != 0
		}
		if !isASCIIAlphaByte(fb) || st.RawByteMask[0]&(1<<':') == 0 {
			return false
		}
		if st.RawTrim.LeadWS == 0 && width > 33 {
			bits, ok := a.Classes(ragel.TrackRaw, destinationPrefix)
			return !ok || bits&prefixColon != 0
		}
	} else if st.SingleLayerURL && st.BytesTotal == width && st.NormLen > 0 && st.Backslashes == 0 &&
		st.HighBytes == 0 && st.NormHighBytes == 0 && st.NullBytes == 0 &&
		!maskHas(&st.NormByteMask, '%') && (st.RawByteMask[1]|st.NormByteMask[1])&(1<<('\\'-64)) == 0 {
		nfb := st.NormTrim.FirstByte
		if nfb != '/' && (!isASCIIAlphaByte(nfb) || st.NormByteMask[0]&(1<<':') == 0) {
			return false
		}
	}
	return true
}

func (w *HTTPRegionWorkspace) inspectFieldBehavior(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, v *PVec2x, labels bool, exec behaviorExec) {
	f := w.frame.batch.slots[index]
	meta := &w.views.fields[index]
	cache := &w.embed.witness
	width := out.Width()
	var pendingGhost ghostBitsMatch
	var hasPendingGhost bool
	var ghostSer SerializedContentFlags
	var ghostSerState serializationState
	if w.context.screen && !st.HasFences {
		allowCRLF := f.loc == LocHeader || f.loc == LocQuery || f.loc == LocCookie || f.loc == LocPath
		gm, ok := cache.ghost, cache.ghostOK
		if !cache.ready || meta.filename || (!allowCRLF && gm.flags&HTTPGhostBitsHeaderCRLF != 0) {
			gm, ok = evaluateGhostNarrowing(out.Facts().Narrowing(), meta.filename, allowCRLF)
		}
		w.frame.batch.stats.SerializedContent |= gm.serialized
		ghostSer = gm.serialized
		ghostSerState = gm.serialState
		if ok {
			w.frame.batch.stats.GhostBits |= gm.flags
			pendingGhost, hasPendingGhost = gm, gm.behavior != 0
		}
	}
	var observed HTTPBehavior
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		mask, trWidth := &st.RawByteMask, width
		firstByte := st.RawTrim.FirstByte
		if st.RawTrim.LeadWS != 0 {
			firstByte = ' '
		}
		if tr == ragel.TrackDecoded {
			if !st.HasDecoded || meta.truncated || st.NormLen == 0 {
				break
			}
			mask, trWidth = &st.NormByteMask, st.NormLen
			firstByte = st.NormTrim.FirstByte
			if st.NormTrim.LeadWS != 0 {
				firstByte = ' '
			}
		}
		// The track has no chain activity, behavior flag or primitive.
		// Attribute boundaries have independent registers. Argument, key,
		// filename and directive checks still run for the individual field.
		if ((cache.ready && cache.morphologyOnly) ||
			(exec&execZeroEffects != 0 && !(f.loc == LocPath && f.name == "_uri_path" && mask[0]&(1<<'*') != 0))) &&
			acts.Register(tr, w.engine.regs.attributeEnd) == 0 {
			continue
		}
		kind := w.fieldBehaviorOutput(out, st, acts, w.engine, v, tr, mask, trWidth, firstByte, f.loc, f.name, meta)
		if kind == 0 && mask[0]&(1<<':') != 0 && acts.Chain(tr, w.engine.ids.xssPseudoProto).Unfenced != 0 &&
			(f.loc == LocQuery || f.loc == LocCookie || meta.container == httpForm || meta.container == httpJSON) &&
			meta.component == httpValueOnly && !meta.truncated && !meta.conflict && !meta.broken && !meta.overflow &&
			!meta.filename && !st.HasFences && linkRole(unsafeStrBytes(f.name)) &&
			(ragel.SpanRelationQuery{
				Kind:   ragel.SpanRelLinkCallEnd,
				ChainA: w.engine.ids.xssPseudoProto,
			}).EvalOn(out, tr).Matched {
			kind = HTTPBehaviorActiveMarkup
		}
		if observed != 0 && kind != observed {
			return
		}
		if kind != 0 {
			basis := behaviorBasis(out, acts, st, w.engine, tr, kind, f.loc)
			tier := httpBehaviorTier(kind, basis)
			if tier > w.context.evidenceTier {
				w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Track: tr, Index: index, Location: f.loc}
				w.context.evidenceTier = tier
				if w.values.shadowing {
					w.values.basis = basis
				}
			}
			// A raw observation can precede a complete relation on the
			// decoded track. Require an independent match of the same
			// behavior there. Replace the entire witness, never its basis
			// alone. A tie keeps the original track.
			if tr == ragel.TrackRaw && basis == HTTPBasisUnknown {
				observed = kind
				continue
			}
			return
		}
	}
	if observed != 0 {
		return
	}
	if meta.argument != 0 {
		d := w.resolveArgumentOutput(f, meta, out, st, acts)
		if d.kind != 0 && (!d.selectQuery || !w.isBenignStandaloneORMFieldOutput(out, acts, st, w.engine, f, meta)) {
			w.publishArgument(index, f.loc, d)
		}
	}
	if st.BytesTotal >= 16 && (f.loc == LocQuery || f.loc == LocBody) && meta.component == httpValueOnly && !meta.filename && !meta.identifier {
		w.captureDirective(index, f, meta, out, st)
	}
	if w.context.screen && !st.HasFences {
		if hasPendingGhost {
			kind := HTTPBehavior(pendingGhost.behavior)
			tier := httpBehaviorTier(kind, HTTPBasisUnknown)
			if tier > w.context.evidenceTier {
				w.context.evidence = HTTPBehaviorEvidence{
					Kind:     kind,
					Track:    ragel.TrackDecoded,
					Index:    index,
					Location: f.loc,
				}
				w.context.evidenceTier = tier
				if w.values.shadowing {
					w.values.basis = HTTPBasisUnknown
				}
			}
			return
		}
		allowSSRF := !w.context.securityReport.active && !w.context.telemetry.active && !meta.filename
		key := meta.binding(f.name)
		keyChangesView := key.affectsValue()
		reuse := cache.ready && !keyChangesView
		cm, ok := cache.raw, cache.rawOK
		var rawReinf bool
		if !reuse || (!allowSSRF && cm.family == ClassSSRF) || (ok && cm.jwtObservation() != 0) {
			cm, ok, rawReinf, _ = w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, &w.engine.flags, key, allowSSRF)
		}
		serFlags := ghostSer | cm.serialized
		serState := mergeSerializationState(ghostSerState, cm.serialState)
		var threat bool
		if cm.chain != "" || cm.isThreat {
			threat = w.frame.batch.stats.tokenThreatFacts(cm, f, rawReinf)
		}
		unrecordedScript := ok && threat && cm.family == ClassCodeWebShell && cm.behavior == 0
		if ok && threat && cm.behavior != 0 && !(labels && cm.chain == "js_prototype_pollution") {
			kind := HTTPBehavior(cm.behavior)
			tier := httpBehaviorTier(kind, HTTPBasisUnknown)
			if tier > w.context.evidenceTier {
				w.context.evidence = HTTPBehaviorEvidence{
					Kind:     kind,
					Track:    ragel.TrackRaw,
					Index:    index,
					Location: f.loc,
				}
				w.context.evidenceTier = tier
				if w.values.shadowing {
					w.values.basis = HTTPBasisUnknown
				}
			}
			w.frame.batch.stats.SerializedContent |= serFlags
			return
		}
		normPureCaseFold := st.BytesTotal == width && st.NormLen == st.BytesTotal &&
			!st.QueryPlusDecoded && st.RawByteMask[0]&((1<<'%')|(1<<'&')|(1<<'+')) == 0 && st.RawByteMask[1]&(1<<('\\'-64)) == 0
		if st.HasDecoded && st.NormLen > 0 && (!meta.truncated || maskHas(&st.NormByteMask, '<') && maskHas(&st.NormByteMask, '!')) && !normPureCaseFold {
			cmDec, okDec := cache.decoded, cache.decodedOK
			var decReinf bool
			if !reuse || !cache.decodedReady || (!allowSSRF && cmDec.family == ClassSSRF) || (okDec && cmDec.jwtObservation() != 0) {
				cmDec, okDec, decReinf, _ = w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackDecoded, &w.engine.flags, key, allowSSRF)
			}
			if meta.truncated && (!okDec || !cmDec.isThreat || cmDec.behavior != clsBehXXE) {
				cmDec, okDec = classicalInspectMatch{}, false
			}
			serFlags |= cmDec.serialized
			if cmDec.serialized != 0 || cmDec.serialState != serialStateNone {
				serState = mergeSerializationState(serState, cmDec.serialState)
			}
			var decThreat bool
			if cmDec.chain != "" || cmDec.isThreat {
				decThreat = w.frame.batch.stats.tokenThreatFacts(cmDec, f, decReinf)
			}
			if okDec && decThreat {
				threat = true
				if (cmDec.family == ClassCodeWebShell || (st.URLEncBytes != 0 && maskHas(&st.NormByteMask, '{'))) && cmDec.behavior == 0 {
					unrecordedScript = true
				}
			}
			if okDec && decThreat && cmDec.behavior != 0 && !(labels && cmDec.chain == "js_prototype_pollution") {
				kind := HTTPBehavior(cmDec.behavior)
				tier := httpBehaviorTier(kind, HTTPBasisUnknown)
				if tier > w.context.evidenceTier {
					w.context.evidence = HTTPBehaviorEvidence{
						Kind:     kind,
						Track:    ragel.TrackDecoded,
						Index:    index,
						Location: f.loc,
					}
					w.context.evidenceTier = tier
					if w.values.shadowing {
						w.values.basis = HTTPBasisUnknown
					}
				}
				w.frame.batch.stats.SerializedContent |= serFlags
				return
			}
		}
		w.frame.batch.stats.SerializedContent |= serFlags
		if !threat && !hasPendingGhost && ok && cm.jwtObservation() == JWTUnsigned {
			meta.benignUnsignedJWT = true
		}
		if serFlags != 0 && serState == serialStateVerifiedBenign && !threat && !hasPendingGhost && !meta.truncated && !meta.broken &&
			st.HTMLEntCount == 0 && (meta.container == httpJSON || (!maskHas(&st.NormByteMask, '\\') && st.HexUniEsc == 0)) {
			meta.benignSerialized = true
			if index > 0 && meta.container == httpJSON {
				for back := index - 1; back >= 0 && index-back <= 4; back-- {
					pm := &w.views.fields[back]
					if pm.container == httpJSON && pm.component == httpNameOnly && pm.scope == meta.scope {
						if pm.binding(w.frame.batch.slots[back].name)&bindingType != 0 {
							pm.benignSerialized = true
						}
					}
				}
			}
		} else if f.loc == LocBody && meta.container == httpOpaque && !threat && !hasPendingGhost &&
			v[Dim2xSubDeserJavaJSON] >= 0.70 && meta.preCleanFlags&preCleanJavaLogMention != 0 {
			meta.benignSerialized = true
		}
		if allowSSRF && (!threat || unrecordedScript) {
			verifiedClean := !threat && !unrecordedScript && !hasPendingGhost
			if verifiedClean {
				hasNorm := st.HasDecoded && st.NormLen > 0 && !meta.truncated
				if exec == 0 {
					exec = w.readBehaviorExecOutput(index, out, verifiedClean)
				}
				if exec.quiet(hasNorm) && w.skipBehaviorObfuscationOutput(index, out, st, acts, f, meta, hasNorm) {
					return
				}
			}
			w.captureObfuscation(index, out, st, acts, v, verifiedClean, exec)
		}
	}
}

var httpWireViewStateMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "/wep"},
		{Bit: 0, Text: "/wey"},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

var nonCleanCookiePipeMask0, nonCleanCookiePipeMask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_|-"
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

func isPureCleanCookiePipeMask(m *[4]uint64) bool {
	return (m[0]&nonCleanCookiePipeMask0)|(m[1]&nonCleanCookiePipeMask1)|m[2]|m[3] == 0
}

var nonCleanCookieTildeB64Mask0, nonCleanCookieTildeB64Mask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-~"
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

var nonCleanCookieKVMask0, nonCleanCookieKVMask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-|,&="
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

var nonCleanAcceptMask0, nonCleanAcceptMask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 /,;*=.+-"
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

func isStrictCleanAcceptHeader(view []byte, m *[4]uint64) bool {
	if len(view) < 3 || len(view) > 384 ||
		(m[0]&nonCleanAcceptMask0)|(m[1]&nonCleanAcceptMask1)|m[2]|m[3] != 0 {
		return false
	}
	last := view[len(view)-1]
	if last == ' ' || last == '.' || view[0] == '/' || view[0] == ' ' {
		return false
	}
	if maskHas(m, '.') && (hasToken(view, "..") || hasToken(view, " .") || (maskHas(m, ';') && hasToken(view, ";.")) || hasTailExecExt(view)) {
		return false
	}
	if len(view) <= 4 && dosReservedDeviceProof(view).family != "" {
		return false
	}
	if maskHas(m, ' ') && (sliceHasPrefixASCII(view, "get ") || sliceHasPrefixASCII(view, "post ") ||
		sliceHasPrefixASCII(view, "put ") || sliceHasPrefixASCII(view, "delete ") ||
		sliceHasPrefixASCII(view, "patch ") || sliceHasPrefixASCII(view, "propfind ")) {
		return false
	}
	return true
}

// The morphological projection certifies the original primitive set only.
// Encoded tokens can still have independent evidence. Consult the live
// track masks before this lane is reused, including on the short path.
func scalarStructureCandidate(raw, view []byte, hasNorm bool, rm, vm *[4]uint64) bool {
	return len(raw) > 0 && trackLiterals(nil, ragel.TrackRaw, len(raw)).canObjectTemplatePreMask(raw, rm) ||
		hasNorm && len(view) > 0 && trackLiterals(nil, ragel.TrackDecoded, len(view)).canObjectTemplatePreMask(view, vm)
}

func scalarStructureCandidateOutput(out ragel.RegionOutput, hasNorm bool) bool {
	if outLexBits(out, ragel.TrackRaw)&(1<<lexObjTmplDanger|1<<lexScalarTmplDanger) != 0 {
		return true
	}
	return hasNorm && outLexBits(out, ragel.TrackDecoded)&(1<<lexObjTmplDanger|1<<lexScalarTmplDanger) != 0
}

func (w *HTTPRegionWorkspace) inspectObfuscatedParamOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, hasNorm bool, rawMask, viewMask *[4]uint64, f *httpParamRef, meta *httpFieldMeta, v *PVec2x, immediate bool) HTTPBehavior {
	if meta.filename ||
		v[Dim2xSuppressSourceCode] >= .50 || v[Dim2xSuppressMinifiedJS] >= .50 || v[Dim2xSuppressArticleHTML] >= .50 {
		return 0
	}
	width := out.Width()
	viewWidth := width
	tr := ragel.TrackRaw
	if hasNorm && st.NormLen > 0 {
		viewWidth = st.NormLen
		tr = ragel.TrackDecoded
	}
	if f.loc == LocHeader {
		if f.name == "user-agent" && viewWidth > 0 && viewWidth <= 1024 {
			if v[DimReconScannerSignal] >= 0.70 {
				return HTTPBehaviorSystemPath
			}
			if sm, ok := out.Literals(tr).Mask(scannerUserAgents.LiteralMask); ok && (sm[0]|sm[1]) != 0 {
				return HTTPBehaviorSystemPath
			}
			if meta.preCleanFlags&preCleanHeaderUserAgent == 0 {
				if b, _ := w.cachedColdScalarProof(index, out, tr, false, false, false, viewMask, st.NullBytes != 0); b != 0 {
					return b
				}
			}
		} else if maskHas(viewMask, '<') && meta.preCleanFlags&(preCleanStdHdr|preCleanHeaderAccept|preCleanHeaderAcceptLang|preCleanHeaderClientHint) == 0 {
			if b, _ := w.cachedColdScalarProof(index, out, tr, false, false, false, viewMask, st.NullBytes != 0); b == HTTPBehaviorActiveMarkup {
				return b
			}
		}
		return 0
	}
	if width > maxProofBytes && (f.loc == LocBody || f.loc == LocQuery) {
		return 0
	}
	if meta.truncated || viewWidth == 0 || viewWidth > 6144 {
		return 0
	}
	if f.loc == LocPath {
		if maskHas(rawMask, '/') || isPureBase64Mask(rawMask) || maskHas(rawMask, '%') ||
			(maskHas(viewMask, '\r') && maskHas(viewMask, '\n') && maskHas(viewMask, ':')) {
			if b, _ := w.cachedColdScalarProof(index, out, tr, false, false, true, viewMask, st.NullBytes != 0); b != 0 {
				return b
			}
		}
		return 0
	}
	if f.loc == LocBody && meta.component == httpNameOnly {
		b, _ := w.cachedColdScalarProof(index, out, tr, meta.container == httpForm, meta.container == httpJSON, false, viewMask, st.NullBytes != 0)
		return b
	}
	if immediate && (f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie) {
		if (f.loc == LocCookie && (viewMask[0]&jsMarkupMask0 != 0 || viewMask[1]&jsMarkupMask1 != 0)) ||
			(f.loc != LocCookie && (viewMask[0]&(jsMarkupMask0|directMask0) != 0 || viewMask[1]&(jsMarkupMask1|directMask1) != 0)) {
			isForm := f.loc == LocQuery || meta.container == httpForm
			if b, _ := w.cachedColdScalarProof(index, out, tr, isForm, meta.container == httpJSON, false, viewMask, st.NullBytes != 0); b != 0 {
				return b
			}
		}
	}
	if (f.loc == LocQuery || f.loc == LocBody) && meta.component == httpValueOnly && width >= 12 {
		hasSlash := maskHas(rawMask, '\\')
		hasPct := maskHas(rawMask, '%')
		hasQuote := maskHas(rawMask, '"')
		if hasSlash || hasQuote || hasPct || isPureBase64Mask(rawMask) || isPureBase64Mask(viewMask) ||
			viewMask[0]&peeledTriggerMask0 != 0 || viewMask[1]&peeledTriggerMask1 != 0 {
			isForm := f.loc == LocQuery || meta.container == httpForm
			if b, _ := w.cachedColdScalarProof(index, out, tr, isForm, meta.container == httpJSON, false, viewMask, st.NullBytes != 0); b != 0 {
				return b
			}
		}
	}
	return 0
}

func (w *HTTPRegionWorkspace) captureObfuscation(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, v *PVec2x, verifiedClean bool, exec behaviorExec) {
	if w.context.evidenceTier >= 3 {
		return
	}
	meta := &w.views.fields[index]
	f := &w.frame.batch.slots[index]
	width := out.Width()
	hasNorm := st.HasDecoded && st.NormLen > 0 && !meta.truncated
	rawMask := &st.RawByteMask
	viewMask := rawMask
	viewWidth := width
	viewTrim := &st.RawTrim
	if hasNorm {
		viewMask = &st.NormByteMask
		viewWidth = st.NormLen
		viewTrim = &st.NormTrim
	}
	tr := ragel.TrackRaw
	if hasNorm {
		tr = ragel.TrackDecoded
	}
	if exec == 0 {
		exec = w.readBehaviorExecOutput(index, out, verifiedClean)
	}
	ancRaw := outAnchorBits(acts, ragel.TrackRaw)
	ancView := ancRaw
	if hasNorm {
		ancView = outAnchorBits(acts, ragel.TrackDecoded)
	}
	lexRaw := outLexBits(out, ragel.TrackRaw)
	lexView := lexRaw
	if hasNorm {
		lexView = outLexBits(out, ragel.TrackDecoded)
	}
	active := exec.selected(hasNorm)
	if (f.loc == LocHeader || f.loc == LocCookie) && verifiedClean &&
		st.BytesTotal == width && st.NullBytes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		!meta.filename && !meta.truncated && !meta.broken && !meta.conflict &&
		active&(execHTTP|execHeader) == 0 {
		if f.loc == LocHeader {
			if !hasNorm {
				if f.name == "user-agent" && meta.preCleanFlags&preCleanHeaderUserAgent != 0 {
					return
				}
				if isSecCHUAHeaderName(f.name) && meta.preCleanFlags&preCleanHeaderClientHint != 0 {
					return
				}
				if f.name == "accept" && meta.preCleanFlags&preCleanHeaderAccept != 0 {
					return
				}
				if f.name == "accept-language" && meta.preCleanFlags&preCleanHeaderAcceptLang != 0 {
					return
				}
				if (f.name == "referer" || f.name == "origin") && w.isPublicHTTPOutput(index, out, ragel.TrackRaw, st, acts, false, false) {
					return
				}
			} else if (f.name == "referer" || f.name == "origin") &&
				rawMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
				rawMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
				outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 &&
				lexRaw&(1<<lexSemiDot) == 0 &&
				w.isPublicHTTPOutput(index, out, ragel.TrackDecoded, st, acts, true, false) {
				return
			}
		} else if f.loc == LocCookie && width >= 5 {
			if !hasNorm {
				if width >= 12 && meta.preCleanFlags&preCleanCookieEyJPrefix != 0 &&
					!maskHas(rawMask, 0x60) && !(maskHas(rawMask, '[') && maskHas(rawMask, '(')) &&
					outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 && lexRaw&(1<<lexSemiDot) == 0 {
					if meta.benignSerialized {
						return
					}
					if width <= 512 && isPureBase64Mask(rawMask) && meta.preCleanFlags&preCleanCookieEyJArg != 0 {
						return
					}
				}
				if (isPureCleanCookiePipeMask(rawMask) || meta.dollarCookieMeta(width, rawMask)) && !encodedScalarShape(width, rawMask) {
					return
				}
				if meta.cookieWireTokenMeta(width, rawMask, true) {
					if encodedScalarShape(width, rawMask) && !meta.noEncodedProof && !meta.cookieHead.transferExcluded(width, rawMask) {
						if eb, _ := w.cachedColdScalarProof(index, out, ragel.TrackRaw, false, false, false, rawMask, false); eb != 0 {
							w.recordFieldProof(index, f.loc, eb, ragel.TrackDecoded)
						}
					}
					return
				}
				if simpleCookieOutput(out, ragel.TrackRaw, width, rawMask) {
					return
				}
				if meta.component == httpValueOnly && st.RawTrim.LeadWS == 0 && st.RawTrim.TrailWS == 0 &&
					st.RawTrim.FirstByte == '{' && st.RawTrim.LastByte == '}' &&
					!maskHas(rawMask, '\\') && outRecordForm(out, meta, false, true, recordObject) {
					return
				}
			} else if cookiePlusOnlyOutput(width, st, ancRaw) {
				if meta.cookieWireTokenMeta(width, rawMask, true) {
					if encodedScalarShape(width, rawMask) && !meta.noEncodedProof && !meta.cookieHead.transferExcluded(width, rawMask) {
						if eb, _ := w.cachedColdScalarProof(index, out, ragel.TrackRaw, false, false, false, rawMask, false); eb != 0 {
							w.recordFieldProof(index, f.loc, eb, ragel.TrackDecoded)
						}
					}
					return
				}
				if !encodedScalarShape(width, rawMask) &&
					(isPureCleanCookiePipeMask(rawMask) || simpleCookieOutput(out, ragel.TrackRaw, width, rawMask) ||
						(meta.component == httpValueOnly && outRecordForm(out, meta, false, true, recordObject))) {
					return
				}
			} else if st.NormLen >= 5 && !encodedScalarShape(width, rawMask) &&
				isCleanCookiePostC99URLOutput(out, width, meta, st) {
				if isPureCleanCookiePipeMask(&st.NormByteMask) ||
					decodedCookieToken(st.NormLen, &st.NormByteMask, meta.normCookieForm) ||
					simpleCookieOutput(out, ragel.TrackDecoded, st.NormLen, &st.NormByteMask) ||
					(meta.component == httpValueOnly && (outRecordForm(out, meta, true, true, recordAny) ||
						w.cookieTelemetryOutput(index, out, st, acts, meta, f.name, true))) {
					return
				}
			}
		}
	}
	var beh HTTPBehavior
	if (f.loc != LocHeader || f.name == "user-agent" || maskHas(viewMask, '<')) && !meta.filename &&
		v[Dim2xSuppressSourceCode] < .50 && v[Dim2xSuppressMinifiedJS] < .50 && v[Dim2xSuppressArticleHTML] < .50 {
		immediate := st.BytesTotal != width || maskHas(viewMask, 0) || maskHas(viewMask, '`') ||
			(f.loc == LocCookie && maskHas(viewMask, '<')) ||
			maskHas(viewMask, '[') && maskHas(viewMask, '(') || active&execHTTP != 0
		if mayInspectObfuscatedParamOutput(width, rawMask, viewMask, f, meta, immediate) {
			beh = w.inspectObfuscatedParamOutput(index, out, st, acts, hasNorm, rawMask, viewMask, f, meta, v, immediate)
		}
	}
	if beh == 0 {
		if verifiedClean && (f.loc == LocQuery || f.loc == LocBody) &&
			scalarStructureCandidateOutput(out, hasNorm) {
			verifiedClean = false
		}
		noExecAndLaunch := verifiedClean && active&execBoth == 0
		if noExecAndLaunch && w.cachedCanSkipObfuscationOutput(index, out, st, acts, hasNorm, *f, meta) {
			return
		}
		pasKey := passiveResourceKey(f.name)
		encGuardOK := fieldEncodedGuardOutput(st, ancRaw, ancView, meta, f.loc, width, viewWidth, rawMask, viewMask, hasNorm)
		morphNoExec := noExecAndLaunch && maxParamSlotAttack(v) == 0 &&
			v[DimPrimSSRFNetScheme] == 0 && v[Dim2xFormatProtoAnomaly] == 0 &&
			acts.ChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
			(!hasNorm || acts.ChainWords(ragel.TrackDecoded) == [ragel.DirtyChainWords]uint64{})
		if morphNoExec &&
			st.BytesTotal == width && st.NullBytes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
			st.Backslashes == 0 && st.CommentHits == 0 && st.HexUniEsc == 0 && st.HTMLEntCount == 0 && st.EvasionUnicodeHits == 0 &&
			!meta.truncated && !meta.broken && !meta.conflict && meta.invalidEscapes == 0 && !meta.filename && !meta.fileContent {
			isCleanSingleOr2LayerCookie := !hasNorm ||
				(st.SingleLayerURL && !maskHas(viewMask, '%')) ||
				(f.loc == LocCookie && st.NestedLayers <= 2 && !maskHas(viewMask, '%'))
			if isCleanSingleOr2LayerCookie && !maskHas(viewMask, '%') {
				if (f.loc == LocQuery || f.loc == LocBody) && meta.component == httpValueOnly &&
					!meta.hasNameUse(f.name, useRoute|useTarget) {
					if viewWidth >= 2 && viewTrim.LeadWS == 0 && viewTrim.TrailWS == 0 &&
						((viewTrim.FirstByte == '{' && viewTrim.LastByte == '}') || (viewTrim.FirstByte == '[' && viewTrim.LastByte == ']')) &&
						!fieldPrototypeOutput(out, ragel.TrackRaw, rawMask) &&
						(!hasNorm || !fieldPrototypeOutput(out, ragel.TrackDecoded, viewMask)) &&
						encGuardOK &&
						(viewWidth == 2 || outRecordForm(out, meta, hasNorm, false, recordAny)) {
						return
					}
					// A brand is at least two bytes followed by ';' and a version.
					if encGuardOK && viewWidth >= 4 && maskHas(viewMask, ';') &&
						viewTrim.LastByte-'0' <= 9 && outIsCleanClientHintBrandList(out, tr) {
						return
					}
					const qbSafeProse0 = uint64(0xffffffff) | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') |
						(1 << '&') | (1 << '(') | (1 << ')') | (1 << '*') | (1 << '+') | (1 << '/') |
						(1 << ';') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '?')
					const qbSafeProse1 = (1 << ('@' - 64)) | (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) |
						(1 << ('^' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (uint64(1) << 63)
					if viewWidth >= 5 && viewWidth <= 65536 &&
						(viewMask[0]&qbSafeProse0) == 0 && (viewMask[1]&qbSafeProse1) == 0 && (viewMask[2]|viewMask[3]) == 0 &&
						viewTrim.LeadWS == 0 && viewTrim.TrailWS == 0 &&
						viewTrim.FirstByte != '-' && viewTrim.FirstByte != ':' && viewTrim.FirstByte != '.' && viewTrim.LastByte != '.' &&
						(!maskHas(viewMask, ' ') || (!maskHas(viewMask, '-') && (viewTrim.FirstByte < '0' || viewTrim.FirstByte > '9'))) &&
						((viewTrim.FirstByte|32) != 'e' || !maskHas(viewMask, ' ')) &&
						ancView&ancTwoCharCmd == 0 &&
						lexView&(1<<lexDotDot|1<<lexDoubleDash|1<<lexDoubleQuote) == 0 &&
						ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
						ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
						encGuardOK &&
						!fieldPrototypeOutput(out, tr, viewMask) &&
						(!maskHas(viewMask, ':') || lexView&(1<<lexHeaderSpoof) == 0) &&
						(!maskHas(viewMask, '.') || (st.Freq['.'] < 2 && !outHasUploadFilename(out, ragel.TrackRaw, rawMask) &&
							!outHasResourcePath(out, ragel.TrackRaw, rawMask, pasKey) &&
							(!hasNorm || (!outHasUploadFilename(out, tr, viewMask) && !outHasResourcePath(out, tr, viewMask, pasKey))))) {
						return
					}
				}
				if f.loc == LocHeader && !hasNorm && !meta.unfolded && recurringHeader(f.name) {
					const hdrSafeObf0 = uint64(0xffffffff) | (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << ')') | (1 << '#') | (1 << '$') | (1 << ';')
					const hdrSafeObf1 = (1 << ('\\' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('^' - 64)) | (uint64(1) << 63)
					if viewWidth >= 2 && viewWidth <= 1024 &&
						(viewMask[0]&hdrSafeObf0) == 0 && (viewMask[1]&hdrSafeObf1) == 0 && (viewMask[2]|viewMask[3]) == 0 &&
						viewTrim.LeadWS == 0 && viewTrim.TrailWS == 0 &&
						viewTrim.FirstByte != '/' && viewTrim.FirstByte != '-' && viewTrim.FirstByte != ':' && viewTrim.LastByte != '.' &&
						lexView&(1<<lexDotDot|1<<lexDoubleDash|1<<lexProtoSep) == 0 &&
						!(maskHas(viewMask, '|') && maskHas(viewMask, ':')) &&
						ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
						fieldEncodedGuardOutput(st, ancRaw, ancView, nil, LocHeader, viewWidth, viewWidth, viewMask, viewMask, false) &&
						!fieldPrototypeOutput(out, tr, viewMask) &&
						(!maskHas(viewMask, ':') || lexView&(1<<lexHeaderSpoof) == 0) &&
						((viewMask[0]&(1<<'.'|1<<'/')) == 0 ||
							(!outHasUploadFilename(out, tr, viewMask) && !outHasResourcePath(out, tr, viewMask, pasKey))) {
						return
					}
				}
				if f.loc == LocCookie && meta.component == httpValueOnly {
					const cookieSafeObf0 = uint64(0xffffffff) | (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << ')') | (1 << '#')
					const cookieSafeObf1 = (1 << ('\\' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('^' - 64)) | (uint64(1) << 63)
					if (viewMask[0]&cookieSafeObf0) == 0 && (viewMask[1]&cookieSafeObf1) == 0 && (viewMask[2]|viewMask[3]) == 0 &&
						viewWidth >= 2 && viewWidth <= 4096 &&
						(viewTrim.LeadWS != 0 || viewTrim.FirstByte != '/') &&
						(viewTrim.LeadWS != 0 || viewTrim.FirstByte != '-') &&
						(viewTrim.TrailWS != 0 || viewTrim.LastByte != '.') &&
						!maskHas(viewMask, '$') &&
						!(maskHas(viewMask, ';') && (maskHas(rawMask, ';') || lexView&(1<<lexSemiDot|1<<lexSemiSpace) != 0)) &&
						lexView&(1<<lexDotDot|1<<lexDoubleDash|1<<lexProtoSep) == 0 &&
						ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
						ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
						encGuardOK &&
						!fieldPrototypeOutput(out, tr, viewMask) &&
						(!maskHas(viewMask, '&') || !maskHas(viewMask, '=') || outCookieAssignments(out, tr, false, false).Distinct) &&
						(!maskHas(viewMask, ':') || lexView&(1<<lexHeaderSpoof) == 0) &&
						((rawMask[0]|viewMask[0])&(1<<'.'|1<<'/') == 0 ||
							(!outHasUploadFilename(out, ragel.TrackRaw, rawMask) &&
								!outHasResourcePath(out, ragel.TrackRaw, rawMask, pasKey) &&
								(!hasNorm || (!outHasUploadFilename(out, tr, viewMask) && !outHasResourcePath(out, tr, viewMask, pasKey))))) {
						return
					}
				}
			}
		}
		const syntax = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$'
		if active&execGlobal == 0 &&
			(rawMask[0]|viewMask[0])&syntax == 0 && (rawMask[1]|viewMask[1])&(1<<('|'&63)|1<<(0x60&63)|1<<('{'&63)|1<<('['&63)|1<<('@'&63)) == 0 &&
			(rawMask[0]|viewMask[0])&(1<<'\''|1<<'"') == 0 &&
			st.HighBytes == 0 && (rawMask[0]|viewMask[0])&(1<<8|1<<'\f'|1<<'\v') == 0 && (!hasNorm || st.NormHighBytes == 0) && (meta.container != httpJSON || !maskHas(rawMask, '\\')) &&
			!(maskHas(viewMask, '\\') && maskHas(viewMask, '{') && maskHas(viewMask, '}')) {
			opaquePlain := f.loc == LocBody && meta.container == httpOpaque && meta.plainText && !meta.markdown &&
				meta.semanticValue() && !meta.fileContent && !meta.filename && meta.invalidEscapes == 0 && isFullFieldScanMeta(width, *f, meta, st)
			if meta.literal || !wholeHTTPArgumentMeta(width, *f, meta, st) && !opaquePlain {
				return
			}
			if encodedScalarShape(width, rawMask) && !meta.noEncodedProof && !(f.loc == LocCookie && meta.cookieHead.transferExcluded(width, rawMask)) {
				beh, tr = w.cachedColdScalarProof(index, out, ragel.TrackRaw, f.loc == LocQuery || meta.container == httpForm, meta.container == httpJSON, f.loc == LocPath, rawMask, false)
			}
			if beh == 0 && meta.preHPPNamedBeh != 0 && width >= 6 && width <= 64 {
				beh, tr = HTTPBehavior(meta.preHPPNamedBeh), ragel.TrackRaw
			}
			if beh == 0 && ((rawMask[0]|viewMask[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') != 0 ||
				(rawMask[1]|viewMask[1])&(1<<('\\'&63)|1<<('~'&63)) != 0 ||
				width >= 3 && width <= 4) {
				pureLongDot := st.URLEncBytes == 0 && !hasNorm && width > 4 &&
					(rawMask[0]|viewMask[0])&(1<<':'|1<<'/'|1<<';'|1<<'=') == 0 &&
					(rawMask[1]|viewMask[1])&(1<<('\\'&63)|1<<('~'&63)) == 0 &&
					(rawMask[2]|rawMask[3]|viewMask[2]|viewMask[3]) == 0
				if meta.filename && outHasUploadFilename(out, ragel.TrackRaw, rawMask) {
					beh, tr = HTTPBehaviorFileUpload, ragel.TrackRaw
				} else if maskHas(rawMask, '.') && (st.Freq['.'] >= 2 || st.RawTrim.LastByte == '.') &&
					(meta.filename || st.RawTrim.LastByte == '.' || st.RawTrim.TrailWS != 0 ||
						outTailEdgeBits(out, ragel.TrackRaw)&(tailEdgeExec|tailEdgeUploadTail) != 0) {
					if ff, ok := httpPathNameSpec.EvalOn(out, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 512}); ok && isUploadFilenameAttack(ff, meta.filename) {
						beh, tr = HTTPBehaviorFileUpload, ragel.TrackRaw
					}
				}
				if beh == 0 && !pureLongDot {
					if outHasResourcePath(out, ragel.TrackRaw, rawMask, pasKey) {
						beh, tr = HTTPBehaviorSystemPath, ragel.TrackRaw
					} else if hasNorm {
						if meta.filename && outHasUploadFilename(out, ragel.TrackDecoded, viewMask) {
							beh, tr = HTTPBehaviorFileUpload, ragel.TrackDecoded
						} else if outHasResourcePath(out, ragel.TrackDecoded, viewMask, pasKey) {
							beh, tr = HTTPBehaviorSystemPath, ragel.TrackDecoded
						}
					}
				}
			}
		} else if verifiedClean && (f.loc == LocQuery || f.loc == LocBody) && !hasNorm &&
			width >= 3 && width <= 128 &&
			st.RawTrim.LeadWS == 0 && st.RawTrim.TrailWS == 0 &&
			meta.component == httpValueOnly && !meta.filename && !meta.truncated && !meta.broken && !meta.conflict &&
			st.BytesTotal == width && st.NullBytes == 0 && st.HighBytes == 0 &&
			st.Spaces > 0 && st.Digits == 0 && st.Symbols == 0 && st.Slashes == 0 &&
			(rawMask[0]&^(uint64(1)<<' ')) == 0 && (rawMask[1]&^0x07fffffe07fffffe) == 0 &&
			(st.RawTrim.FirstByte|32) != 'e' &&
			ancRaw&ancTwoCharCmd == 0 &&
			active&(execHTTP|execHeader|execNative) == 0 {
			return
		} else if verifiedClean && (f.loc == LocQuery || f.loc == LocBody) &&
			meta.component == httpValueOnly && !meta.filename && !meta.truncated && !meta.broken && !meta.conflict &&
			!meta.hasNameUse(f.name, useRoute|useTarget) &&
			meta.invalidEscapes == 0 && st.BytesTotal == width && st.NullBytes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
			(meta.container != httpJSON || !maskHas(rawMask, '\\')) &&
			(!hasNorm || (st.SingleLayerURL && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) && !maskHas(&st.NormByteMask, '%') &&
				(!maskHas(rawMask, '+') || (f.loc == LocQuery || meta.container == httpForm) == st.QueryPlusDecoded))) &&
			!maskHas(viewMask, ' ') &&
			(viewMask[0]&nonCleanCookiePipeMask0) == 0 && (viewMask[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) == 0 &&
			(viewMask[2]|viewMask[3]) == 0 &&
			active&(execHTTP|execGlobal) == 0 {
			if viewWidth >= 1 && viewWidth <= 4 && (viewTrim.LeadWS != 0 || viewTrim.FirstByte < 'A' || viewTrim.FirstByte > 'Z') &&
				(viewMask[0]&(1<<'.'|1<<':'|1<<'/'|1<<'%'|1<<';'|1<<'='|1<<'+'|1<<' ')) == 0 &&
				(!hasNorm || (rawMask[0]&(1<<'.'|1<<':'|1<<'/'|1<<';')) == 0) {
				return
			}
			if viewWidth >= 5 && viewWidth <= 65536 &&
				!(maskHas(viewMask, ':') && maskHas(viewMask, ';')) &&
				!(maskHas(viewMask, '.') && (st.Freq['.'] >= 2 || viewTrim.LastByte == '.')) &&
				ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
				!(maskHas(viewMask, '.') && maskLetter(viewMask, 'e') && maskLetter(viewMask, 'y') && maskLetter(viewMask, 'j')) &&
				!isPureBase64Mask(rawMask) && (!hasNorm || !isPureBase64Mask(viewMask)) {
				if viewTrim.LeadWS == 0 && lexView&(1<<lexHeaderSpoof) != 0 {
					beh, tr = HTTPBehaviorHeaderBoundary, ragel.TrackRaw
					if hasNorm {
						tr = ragel.TrackDecoded
					}
				}
				if beh == 0 && (maskHas(viewMask, '.') || maskHas(viewMask, ':') || viewWidth <= 4) {
					if hasNorm && (maskHas(rawMask, '.') || maskHas(rawMask, ':')) {
						if meta.filename && outHasUploadFilename(out, ragel.TrackRaw, rawMask) {
							beh, tr = HTTPBehaviorFileUpload, ragel.TrackRaw
						} else if outHasResourcePath(out, ragel.TrackRaw, rawMask, pasKey) {
							beh, tr = HTTPBehaviorSystemPath, ragel.TrackRaw
						}
					}
					if beh == 0 {
						activeTr := ragel.TrackRaw
						if hasNorm {
							activeTr = ragel.TrackDecoded
						}
						if meta.filename && outHasUploadFilename(out, activeTr, viewMask) {
							beh, tr = HTTPBehaviorFileUpload, activeTr
						} else if outHasResourcePath(out, activeTr, viewMask, pasKey) {
							beh, tr = HTTPBehaviorSystemPath, activeTr
						}
					}
				}
			} else if noExecAndLaunch && meta.invalidEscapes == 0 &&
				(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(viewMask, '%'))) &&
				!maskHas(rawMask, '\\') && !maskHas(viewMask, '\\') &&
				!mayInspectObfuscatedParamOutput(width, rawMask, viewMask, f, meta, false) &&
				encGuardOK &&
				cleanColonSlashOutput(out, hasNorm, rawMask, viewMask, pasKey, lexRaw|lexView) {
				return
			} else {
				beh, tr = w.completeArgument(index, *f, meta, out, st, acts, hasNorm)
			}
		} else {
			if noExecAndLaunch && (meta.container != httpJSON || !maskHas(rawMask, '\\')) &&
				st.NullBytes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 && !meta.truncated && !meta.broken {
				if (f.loc == LocQuery || f.loc == LocBody) && meta.component == httpValueOnly && meta.invalidEscapes == 0 &&
					(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(viewMask, '%'))) &&
					!maskHas(rawMask, '\\') && !maskHas(viewMask, '\\') &&
					!mayInspectObfuscatedParamOutput(width, rawMask, viewMask, f, meta, false) &&
					encGuardOK &&
					cleanColonSlashOutput(out, hasNorm, rawMask, viewMask, pasKey, lexRaw|lexView) {
					return
				}
				if !hasNorm && st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte|32) == 'h' && maskHas(rawMask, '/') &&
					outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 && lexRaw&(1<<lexSemiDot) == 0 &&
					w.isPublicHTTPOutput(index, out, ragel.TrackRaw, st, acts, true, false) &&
					!outHasResourcePath(out, ragel.TrackRaw, rawMask, pasKey) {
					return
				}
				if hasNorm && (st.SingleLayerURL || (exec&execZeroEffects != 0 && st.NestedLayers <= 2 && st.HexUniEsc == 0 && st.HTMLEntCount == 0 && st.CommentHits == 0)) &&
					st.Backslashes == 0 && st.NormTrim.LeadWS == 0 && (st.NormTrim.FirstByte|32) == 'h' &&
					!maskHas(&st.NormByteMask, '%') &&
					rawMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
					rawMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
					st.NormByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
					st.NormByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
					outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 &&
					outTailEdgeBits(out, ragel.TrackDecoded)&tailEdgeExec == 0 &&
					lexView&(1<<lexSemiDot) == 0 &&
					w.isPublicHTTPOutput(index, out, ragel.TrackDecoded, st, acts, true, false) &&
					!outHasResourcePath(out, ragel.TrackDecoded, &st.NormByteMask, pasKey) {
					return
				}
			}
			if (meta.container != httpJSON || !maskHas(rawMask, '\\')) && maskHas(rawMask, '/') &&
				active&execHeader == 0 && lexRaw&(1<<lexUploadConfig) == 0 && lexView&(1<<lexUploadConfig) == 0 &&
				outHasScalarProduct(out, ragel.TrackRaw, true) {
				if !hasNorm {
					if st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte|32) == 'h' && w.isPublicHTTPOutput(index, out, ragel.TrackRaw, st, acts, false, false) {
						return
					}
					if meta.filename && outHasUploadFilename(out, ragel.TrackRaw, rawMask) {
						w.recordFieldProof(index, f.loc, HTTPBehaviorFileUpload, ragel.TrackRaw)
					} else if outHasResourcePath(out, ragel.TrackRaw, rawMask, false) {
						w.recordFieldProof(index, f.loc, HTTPBehaviorSystemPath, ragel.TrackRaw)
					}
					return
				}
				if f.loc == LocHeader && (f.name == "referer" || f.name == "origin") &&
					st.SingleLayerURL && st.NullBytes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
					w.embed.witness.ready && w.embed.witness.morphologyOnly &&
					rawMask[0]&(1<<'$') == 0 &&
					st.NormByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
					st.NormByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
					outHasScalarProduct(out, ragel.TrackDecoded, false) {
					if meta.filename && outHasUploadFilename(out, ragel.TrackRaw, rawMask) {
						w.recordFieldProof(index, f.loc, HTTPBehaviorFileUpload, ragel.TrackRaw)
					} else if outHasResourcePath(out, ragel.TrackRaw, rawMask, false) {
						w.recordFieldProof(index, f.loc, HTTPBehaviorSystemPath, ragel.TrackRaw)
					} else if meta.filename && outHasUploadFilename(out, ragel.TrackDecoded, &st.NormByteMask) {
						w.recordFieldProof(index, f.loc, HTTPBehaviorFileUpload, ragel.TrackDecoded)
					} else if outHasResourcePath(out, ragel.TrackDecoded, &st.NormByteMask, false) {
						w.recordFieldProof(index, f.loc, HTTPBehaviorSystemPath, ragel.TrackDecoded)
					}
					return
				}
			}
			beh, tr = w.completeArgument(index, *f, meta, out, st, acts, hasNorm)
		}
	}
	if beh == 0 || beh == HTTPBehaviorSQL && (w.isBenignStandaloneORMFieldOutput(out, acts, st, w.engine, *f, meta) || outPlainSearchOrProseSQL(out, tr)) {
		return
	}
	if (meta.markdown || eqFoldASCII(unsafeStrBytes(f.name), "markdown")) &&
		(beh == HTTPBehaviorEmbeddedSmuggling || beh == HTTPBehaviorHPP || beh == HTTPBehaviorAuthTamper) {
		return
	}
	w.recordFieldProof(index, f.loc, beh, tr)
}

func mayInspectObfuscatedParamOutput(width int, rawMask, viewMask *[4]uint64, f *httpParamRef, meta *httpFieldMeta, immediate bool) bool {
	if f.loc == LocCookie {
		return immediate && !meta.truncated && width > 0
	}
	if f.loc == LocHeader {
		return width > 0
	}
	if (f.loc == LocQuery || f.loc == LocBody) && width > 4096 {
		return true
	}
	if meta.truncated || width == 0 {
		return false
	}
	if (f.loc == LocQuery || f.loc == LocBody) && !immediate {
		if meta.component == httpNameOnly {
			return f.loc == LocBody
		}
		if meta.component != httpValueOnly || width < 12 {
			return false
		}
		if rawMask[0]&(1<<'"'|1<<'%') == 0 && rawMask[1]&(1<<('\\'-64)) == 0 &&
			viewMask[0]&(1<<'%') == 0 && !isPureBase64Mask(rawMask) {
			return false
		}
	}
	return true
}

func mayInspectObfuscatedParam(rawSlice []byte, rawMask, viewMask *[4]uint64, f *httpParamRef, meta *httpFieldMeta, immediate bool) bool {
	if f.loc == LocCookie {
		return immediate && !meta.truncated && len(rawSlice) > 0
	}
	if f.loc == LocHeader {
		return len(rawSlice) > 0
	}
	if (f.loc == LocQuery || f.loc == LocBody) && len(rawSlice) > 4096 {
		return true
	}
	if meta.truncated || len(rawSlice) == 0 {
		return false
	}
	if (f.loc == LocQuery || f.loc == LocBody) && !immediate {
		if meta.component == httpNameOnly {
			return f.loc == LocBody
		}
		if meta.component != httpValueOnly || len(rawSlice) < 12 {
			return false
		}
		if rawMask[0]&(1<<'"'|1<<'%') == 0 && rawMask[1]&(1<<('\\'-64)) == 0 &&
			viewMask[0]&(1<<'%') == 0 && !(isPureBase64Mask(rawMask) && mayDecodePrintableUTF8B64Lead(rawSlice)) {
			return false
		}
	}
	return true
}

func fieldResourcePathProofMasked(b []byte, fieldName string, m *[4]uint64) scalarProof {
	return (*referenceField)(nil).fieldResourcePath(b, fieldName, m)
}

func (r *referenceField) fieldResourcePath(b []byte, fieldName string, m *[4]uint64) scalarProof {
	p := r.resourcePath(b, m)
	if p.chain == "protocol_relative_rfi" && passiveResourceKey(fieldName) {
		return scalarProof{}
	}
	return p
}

func (w *HTTPRegionWorkspace) recordFieldProof(index int, loc ParamLocation, beh HTTPBehavior, tr ragel.TrackKind) {
	// A field hint can contribute an alert but cannot displace an
	// independently verified behavior or a localized structure.
	switch beh {
	case HTTPBehaviorServerScript, HTTPBehaviorSystemPath:
		if loc != LocQuery && loc != LocBody {
			break
		}
		fallthrough
	case HTTPBehaviorEmbeddedSmuggling, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP:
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

func (p scalarProof) behavior() HTTPBehavior {
	switch p.family {
	case ClassSSTI, ClassJNDI:
		return HTTPBehaviorTemplateProbe
	case ClassSQLi:
		return HTTPBehaviorSQL
	case ClassCMDi:
		return HTTPBehaviorCommand
	case ClassXSS:
		return HTTPBehaviorActiveMarkup
	case ClassAuthTamper:
		return HTTPBehaviorAuthTamper
	case ClassSSRF:
		return HTTPBehaviorSSRF
	case ClassOpenRedirect:
		return HTTPBehaviorOpenRedirect
	case ClassCRLF:
		return HTTPBehaviorHeaderBoundary
	case ClassNoSQLiLDAPi:
		return HTTPBehaviorQueryOperator
	case ClassPathTraversal:
		return HTTPBehaviorSystemPath
	case ClassCodeWebShell:
		return HTTPBehaviorServerScript
	case ClassFileUpload:
		return HTTPBehaviorFileUpload
	case ClassJSONParser:
		return HTTPBehaviorJSONParser
	case ClassHPP:
		return HTTPBehaviorHPP
	case ClassDeserialization:
		return HTTPBehaviorDeserialization
	case ClassXXE:
		return HTTPBehaviorExternalEntity
	case ClassHTTPSmuggling:
		return HTTPBehaviorEmbeddedSmuggling
	}
	return 0
}

func (w *HTTPRegionWorkspace) completeArgument(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, hasNorm bool) (HTTPBehavior, ragel.TrackKind) {
	width := out.Width()
	lexRaw := outLexBits(out, ragel.TrackRaw)
	ancRaw := outAnchorBits(acts, ragel.TrackRaw)
	isForm := f.loc == LocQuery || m.container == httpForm
	isJSON := m.container == httpJSON
	isPath := f.loc == LocPath
	activeTr := ragel.TrackRaw
	activeMask := &st.RawByteMask
	if hasNorm {
		activeTr = ragel.TrackDecoded
		activeMask = &st.NormByteMask
	}
	if m.component == httpPair {
		if !m.broken && !m.conflict && !m.overflow && !m.truncated && !m.noTrack && !m.identifier &&
			!m.filename && !m.literal && m.invalidEscapes == 0 && st.NullBytes == 0 && completeFormPairMeta(width, f, m, st) {
			if (st.RawTrim.FirstByte == '<' || st.RawTrim.FirstByte == '?') && lexRaw&(1<<lexServerScript) != 0 {
				return HTTPBehaviorActiveMarkup, ragel.TrackRaw
			}
			activeLen := width
			activeTrim := &st.RawTrim
			if activeTr == ragel.TrackDecoded {
				activeLen = st.NormLen
				activeTrim = &st.NormTrim
			}
			baseHits, baseOK := outScalarProofBits(out, activeTr)
			needPairScalar := !baseOK || activeLen > 24576 || baseHits&(1<<scBitXSS) != 0
			if !needPairScalar {
				hasPct := maskHas(activeMask, '%') &&
					((activeTr == ragel.TrackRaw && st.RawDecodeFlags&ragel.DecodeFlagPercentHex != 0) ||
						(activeTr == ragel.TrackDecoded && st.NormDecodeFlags&ragel.DecodeFlagPercentHex != 0))
				hasHex := maskHas(activeMask, '\\') && (maskLetter(activeMask, 'x') || maskLetter(activeMask, 'u'))
				hasFold := activeLen <= 2048 && (activeMask[0]&(1<<'\r'|1<<'\b') != 0 ||
					(activeMask[3] != 0 && activeMask[3]&^scalarFoldAllowedLeadMask3 == 0))
				hasB64 := activeLen >= 8 && activeLen <= 6144 &&
					((isPureBase64Mask(activeMask) && (!maskHas(activeMask, '=') || activeTrim.LastByte == '=')) ||
						(maskHas(activeMask, '"') && (maskHas(activeMask, '{') || (maskHas(activeMask, '%') && maskLetter(activeMask, 'd')))))
				needPairScalar = hasPct || hasHex || hasFold || hasB64 || activeLen >= 256
			}
			if needPairScalar {
				if b, tr := w.cachedColdScalarProof(index, out, activeTr, isForm, isJSON, false, activeMask, false); b == HTTPBehaviorActiveMarkup {
					return b, tr
				}
			}
		}
		if f.loc == LocBody && !w.context.form && !m.broken && !m.overflow && !m.truncated && !m.identifier &&
			!m.filename && !m.literal && st.NullBytes == 0 && !st.HasFences && isFullFieldScanMeta(width, f, m, st) {
			if lexRaw&(1<<lexServerScript) != 0 {
				return HTTPBehaviorServerScript, ragel.TrackRaw
			}
			if lexRaw&(1<<lexUploadConfig) != 0 {
				return HTTPBehaviorFileUpload, ragel.TrackRaw
			}
		}
		return 0, 0
	}
	if f.loc == LocBody && m.container == httpOpaque && m.semanticValue() && !m.fileContent && !m.filename &&
		!m.literal && st.NullBytes == 0 && m.invalidEscapes == 0 && isFullFieldScanMeta(width, f, m, st) {
		if lexRaw&(1<<lexCmdRecordDanger) != 0 {
			return HTTPBehaviorCommand, ragel.TrackRaw
		}
	}
	if f.loc == LocBody && (m.container == httpOpaque || m.container == httpMultipart && m.fileContent && !m.pagePart) &&
		m.semanticValue() && !m.filename && !m.literal && !m.benignSerialized &&
		st.NullBytes == 0 && !st.HasFences && (m.invalidEscapes == 0 || st.URLEncBytes == 0) && isFullFieldScanMeta(width, f, m, st) {
		if lexRaw&(1<<lexServerScript) != 0 {
			return HTTPBehaviorServerScript, ragel.TrackRaw
		}
		if st.URLEncBytes == 0 && lexRaw&(1<<lexUploadConfig) != 0 {
			return HTTPBehaviorFileUpload, ragel.TrackRaw
		}
		rawVS := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}
		cgRaw, cgOK := outColdGateBits(out, ragel.TrackRaw)
		if !cgOK || cgRaw&(1<<cgBitConfigDir) != 0 {
			if df, ok := httpConfigDirectiveSpec.EvalOn(out, rawVS); ok && df.MatchedPairBits != 0 {
				if excl, okE := out.RescanViews().MatchViewMask(rawVS, httpRuleDocExcludeMask); !okE || (excl[0]|excl[1]) == 0 {
					return HTTPBehaviorFileUpload, ragel.TrackRaw
				}
			}
		}
		if !cgOK || cgRaw&(1<<cgBitWebConfig|1<<cgBitUploadExcerpt) != 0 {
			if b := outEvalWebConfigOrUploadExcerpt(out, rawVS, &st.RawByteMask); b != 0 {
				return b, ragel.TrackRaw
			}
		}
		if m.container == httpOpaque {
			if m.plainText && !m.markdown && outHasResourcePath(out, ragel.TrackRaw, &st.RawByteMask, true) {
				return HTTPBehaviorSystemPath, ragel.TrackRaw
			}
			if !m.markdown && !m.fileContent && width <= 3*maxProofBytes {
				if maskHas(&st.RawByteMask, '{') {
					if b, tr := evalStructuredColdProofViewActs(out, acts, rawVS, ragel.TrackRaw, &st.RawByteMask, f, m, st, false, false, false); b != 0 {
						return b, tr
					}
				}
				if width >= 14 && width <= maxProofBytes && maskHas(&st.RawByteMask, '\n') && maskHas(&st.RawByteMask, '/') &&
					st.RawByteMask[0]&(1<<':'|1<<'='|1<<' ') != 0 {
					if rf, okR := httpReqRecordEvalSpec.EvalOn(out, rawVS, ragel.RequestLine); okR &&
						rf.Facts.First.Terminated && rf.TargetStartsRoot && !rf.Facts.InteriorCR && rf.ValidVersion {
						switch {
						case rf.HeaderCount > 0 && ((rf.HasChunkedTE && rf.HasContentLength) || (rf.HasDupCLConflict && w.frame.batch.stats.Incomplete) || rf.HasNegativeCL || (rf.HasChunkedTE && rf.Facts.Separated) || rf.HasSecondReqLine):
							return HTTPBehaviorEmbeddedSmuggling, ragel.TrackRaw
						case rf.HasDestScriptExt || rf.HasMultipartUpload:
							return HTTPBehaviorFileUpload, ragel.TrackRaw
						case rf.HasDepthInfinity || rf.HasSensitiveDest:
							return HTTPBehaviorSystemPath, ragel.TrackRaw
						}
					}
				}
			}
		}
	}
	if f.loc == LocBody && (m.container == httpOpaque || m.container == httpMultipart && m.fileContent && !m.pagePart) &&
		m.semanticValue() && !m.filename && !m.literal && !m.benignSerialized &&
		st.NullBytes != 0 && !st.HasFences && isFullFieldScanMeta(width, f, m, st) {
		rawVS := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}
		cgRaw, cgOK := outColdGateBits(out, ragel.TrackRaw)
		if !cgOK || cgRaw&(1<<cgBitArchive) != 0 {
			if af, ok := httpArchiveContainerSpec.EvalOn(out, rawVS); ok {
				if (af.IsTarUstar && (af.TarTypeFlag == '1' || af.TarTypeFlag == '2') && af.TarLinkNonEmpty) ||
					af.ZipOverlap || af.ZipCDHMismatch || af.ZipHasDotDotEntry ||
					(af.MaskBits[0] != 0 && (af.MaskBits[1] != 0 || af.MaskBits[2] != 0)) {
					return HTTPBehaviorFileUpload, ragel.TrackRaw
				}
			}
		}
		if !cgOK || cgRaw&(1<<cgBitWebConfig|1<<cgBitUploadExcerpt) != 0 {
			if b := outEvalWebConfigOrUploadExcerpt(out, rawVS, &st.RawByteMask); b != 0 {
				return b, ragel.TrackRaw
			}
		}
	}
	if width < 3 || width > maxProofBytes || !wholeScalarFieldMeta(width, f, m, st) {
		if width > maxProofBytes && width <= 24576 && m.semanticValue() && !m.filename && !m.fileContent &&
			!m.literal && !m.truncated && !m.overflow && m.invalidEscapes == 0 && !st.HasFences &&
			w.frame.batch.stats.Issues&HTTPJSONDepthLimit == 0 {
			if (isForm && width == len(f.value) && (maskHas(&st.RawByteMask, '%') || maskHas(&st.RawByteMask, ';'))) ||
				(isJSON && len(f.value) > 0 && len(f.value) <= width && (st.RawByteMask[1]&(1<<('{'-64)|1<<('['-64)|1<<('\\'-64)) != 0 || maskHas(&st.RawByteMask, ';'))) ||
				(m.container == httpMultipart && maskHas(&st.RawByteMask, ';')) {
				if beh, tr := evalPaddedTailColdProof(out, isForm, isJSON); beh != 0 {
					return beh, tr
				}
			}
		}
		return 0, 0
	}
	if m.invalidEscapes == 0 && !m.literal && st.NullBytes == 0 && !st.HasFences && w.budget.fold.original == nil &&
		maskHas(&st.RawByteMask, '{') &&
		acts.ChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
		(!hasNorm || acts.ChainWords(ragel.TrackDecoded) == [ragel.DirtyChainWords]uint64{}) &&
		!acts.Intersects(ragel.TrackRaw, &w.engine.primitiveFlags) &&
		(!hasNorm || !acts.Intersects(ragel.TrackDecoded, &w.engine.primitiveFlags)) &&
		isCleanZeroEscapeGraphQLSelectionFieldOutput(w, f, m, out, st, acts) {
		return 0, 0
	}
	textPart := f.loc == LocBody && (m.container == httpJSON || m.container == httpMultipart)
	if !m.literal && st.NullBytes == 0 && !st.HasFences {
		if m.invalidEscapes == 0 || textPart && st.URLEncBytes == 0 {
			if tr, role := templateOperationTrackFacts(acts, st, &w.engine.flags); role != "" {
				return HTTPBehaviorTemplateProbe, tr
			}
		}
		if textPart && (acts.Flag(ragel.TrackRaw, w.engine.flags.nativeBinding) ||
			(hasNorm && st.URLEncBytes == 0 && acts.Flag(ragel.TrackDecoded, w.engine.flags.nativeBinding))) {
			return HTTPBehaviorCommand, ragel.TrackRaw
		}
	}
	if m.invalidEscapes != 0 {
		if textPart && !m.literal && !st.HasFences {
			if (isJSON || st.URLEncBytes == 0) && st.NullBytes == 0 {
				if lexRaw&(1<<lexServerScript) != 0 {
					return HTTPBehaviorServerScript, ragel.TrackRaw
				}
				if st.URLEncBytes == 0 && lexRaw&(1<<lexUploadConfig) != 0 {
					return HTTPBehaviorFileUpload, ragel.TrackRaw
				}
				if lexRaw&(1<<lexObjTmplDanger) != 0 {
					return HTTPBehaviorDeserialization, ragel.TrackRaw
				}
			}
			if isJSON && !w.legacyJSONStrings && width <= 2*maxProofBytes && maskHas(&st.RawByteMask, '\\') {
				jvs := ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: 2 * maxProofBytes}
				if b := outEvalWebConfigOrUploadExcerpt(out, jvs, nil); b != 0 {
					return b, ragel.TrackDecoded
				}
				if b, tr := evalStructuredColdProofViewActs(out, acts, jvs, ragel.TrackDecoded, &st.RawByteMask, f, m, st, false, true, true); b != 0 {
					return b, tr
				}
				if b, tr := evalColdScalarProof(out, ragel.TrackRaw, false, true, false, &st.RawByteMask, st.NullBytes != 0); b != 0 {
					return b, tr
				}
			}
		}
		return 0, 0
	}
	if !m.literal && st.NullBytes == 0 && !st.HasFences {
		if tr, role := assemblyTrackFacts(acts, st, &w.engine.flags); role != "" && (tr == ragel.TrackRaw || commandView(f, m, st)) {
			return HTTPBehaviorCommand, tr
		}
		if tr, ok := headerTransitionTrackFacts(acts, st, &w.engine.flags); ok {
			return HTTPBehaviorHeaderBoundary, tr
		}
	}
	id := w.engine.regs.scalarLaunch
	if acts.Register(ragel.TrackRaw, id) != 0 {
		return HTTPBehaviorCommand, ragel.TrackRaw
	}
	if hasNorm && acts.Register(ragel.TrackDecoded, id) != 0 && commandView(f, m, st) {
		return HTTPBehaviorCommand, ragel.TrackDecoded
	}
	if st.NullBytes != 0 {
		if !m.literal {
			if isJSON && maskHas(&st.RawByteMask, '\\') && st.RawByteMask[0]&1 == 0 &&
				!maskHas(&st.RawByteMask, '\n') && !maskHas(&st.RawByteMask, '\r') && ancRaw&ancLeadingNulFilter != 0 {
				return HTTPBehaviorQueryOperator, ragel.TrackDecoded
			}
			if b, tr := evalStructuredColdProofActs(out, acts, activeTr, f, m, st, isForm, isJSON); b != 0 {
				return b, tr
			}
			if isJSON && hasNorm && activeTr != ragel.TrackRaw {
				if b, tr := evalStructuredColdProofViewActs(out, acts, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}, ragel.TrackRaw, &st.RawByteMask, f, m, st, isForm, isJSON, false); b != 0 {
					return b, tr
				}
			}
			if b, tr := evalColdScalarProof(out, activeTr, isForm, isJSON, isPath, activeMask, true); b != 0 {
				return b, tr
			}
		}
		return 0, 0
	}
	if !m.literal && acts.Flag(ragel.TrackRaw, w.engine.flags.interruptedClause) {
		if acts.Flag(ragel.TrackRaw, w.engine.flags.encodedPredicate) {
			return HTTPBehaviorSQL, ragel.TrackDecoded
		}
		return HTTPBehaviorSQL, ragel.TrackRaw
	}
	if !m.literal && hasNorm && acts.Flag(ragel.TrackDecoded, w.engine.flags.interruptedClause) {
		return HTTPBehaviorSQL, ragel.TrackDecoded
	}
	if !m.literal && f.loc == LocBody && w.budget.fold.original != nil && m.preFoldedSQL {
		return HTTPBehaviorSQL, ragel.TrackDecoded
	}
	// Fast O(1) clean exit mirroring dff2012 before running cold structured/scalar proofs.
	if !m.literal && !m.filename && st.NullBytes == 0 && !st.HasFences &&
		acts.ChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
		(!hasNorm || acts.ChainWords(ragel.TrackDecoded) == [ragel.DirtyChainWords]uint64{}) &&
		!acts.Intersects(ragel.TrackRaw, &w.engine.primitiveFlags) &&
		(!hasNorm || !acts.Intersects(ragel.TrackDecoded, &w.engine.primitiveFlags)) {
		isZeroOrMorphClean := out.Meta().ZeroDecisionEffects || w.cachedPostC99MorphCleanNoExecBoolOutput(index, out)
		isCookie := f.loc == LocCookie
		if !hasNorm && st.URLEncBytes == 0 && !st.QueryPlusDecoded && !(isForm && maskHas(&st.RawByteMask, '+')) && !maskHas(&st.RawByteMask, '%') {
			if isZeroOrMorphClean && st.HighBytes == 0 && (width < 256 || !interruptedFieldMask(&st.RawByteMask)) &&
				!(maskHas(&st.RawByteMask, '{') && maskHas(&st.RawByteMask, '}')) &&
				!(maskHas(&st.RawByteMask, '&') && maskHas(&st.RawByteMask, ' ')) &&
				!scalarCueMask(width, &st.RawTrim, &st.RawByteMask, st.Freq['.']) &&
				lexRaw&(1<<lexUploadConfig|1<<lexServerScript|1<<lexObjTmplDanger|1<<lexCmdRecordDanger|1<<lexHeaderSpoof|1<<lexQueryOp) == 0 {
				return 0, 0
			}
			if width >= 2 && ((st.RawTrim.FirstByte == '{' && st.RawTrim.LastByte == '}') || (st.RawTrim.FirstByte == '[' && st.RawTrim.LastByte == ']')) &&
				st.HighBytes == 0 && !fieldPrototypeOutput(out, ragel.TrackRaw, &st.RawByteMask) &&
				(width == 2 || outRecordForm(out, m, false, isCookie, recordObjectList)) {
				return 0, 0
			}
		} else if hasNorm && !maskHas(&st.NormByteMask, '%') && !maskHas(&st.NormByteMask, '\\') &&
			st.HighBytes == 0 && st.NormHighBytes == 0 &&
			(st.NormByteMask[0]&(1<<'\r'|1<<'\n'|1<<0x1b|1<<8|1<<'\f'|1<<'\v'|1<<'<'|1<<'>'|1<<'\''|1<<'"')) == 0 &&
			(st.NormByteMask[1]&(1<<(0x60&63)|1<<('{'-64)|1<<('}'-64)|1<<('\\'-64))) == 0 &&
			isZeroOrMorphClean &&
			(isCookie || ((f.loc == LocQuery || f.loc == LocBody) && st.SingleLayerURL && !isJSON && !maskHas(&st.RawByteMask, '\\') &&
				!(maskHas(&st.NormByteMask, '&') && maskHas(&st.NormByteMask, ' ')) &&
				!isPureBase64Mask(&st.NormByteMask) && !isPureBase64Mask(&st.RawByteMask) &&
				!scalarCueMask(st.NormLen, &st.NormTrim, &st.NormByteMask, 0))) &&
			outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 &&
			outTailEdgeBits(out, ragel.TrackDecoded)&tailEdgeExec == 0 &&
			outLexBits(out, ragel.TrackDecoded)&(1<<lexSemiDot|1<<lexUploadConfig|1<<lexServerScript|1<<lexCmdRecordDanger|1<<lexHeaderSpoof) == 0 &&
			!fieldPrototypeOutput(out, ragel.TrackDecoded, &st.NormByteMask) &&
			!outHasResourcePath(out, ragel.TrackDecoded, &st.NormByteMask, passiveResourceKey(f.name)) {
			return 0, 0
		}
	}
	// Unified cold scalar & structured grammar proof across raw/decoded/peeled views
	// for all non-clean carriers (including non-clean headers such as User-Agent).
	beh, tr := evalStructuredColdProofActs(out, acts, activeTr, f, m, st, isForm, isJSON)
	if beh == 0 && hasNorm && activeTr != ragel.TrackRaw {
		const rawStructExtra0 = (1 << '\b') | (1 << '\v') | (1 << '\f') | (1 << '\n') | (1 << '\r') | (1 << '<') | (1 << '(') | (1 << '=') | (1 << ':') | (1 << '.') | (1 << '\'') | (1 << '"') | (1 << ' ') | (1 << '\t')
		const rawStructExtra1 = (1 << ('{' - 64)) | (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << ('`' - 64))
		rm, nm := &st.RawByteMask, &st.NormByteMask
		if (rm[0]&^nm[0])&rawStructExtra0 != 0 || (rm[1]&^nm[1])&rawStructExtra1 != 0 || (rm[2]&^nm[2]) != 0 || (rm[3]&^nm[3]) != 0 ||
			(isJSON && maskHas(rm, '\\')) || m.filename || (maskHas(rm, '%') && (maskHas(rm, '.') || st.NormHighBytes > 0)) {
			beh, tr = evalStructuredColdProofViewActs(out, acts, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}, ragel.TrackRaw, &st.RawByteMask, f, m, st, isForm, isJSON, false)
		}
	}
	mayScalarProof := beh == 0 && (isPath || st.URLEncBytes > 0 || st.QueryPlusDecoded || (isForm && maskHas(&st.RawByteMask, '+')) || maskHas(&st.RawByteMask, '%') ||
		st.Backslashes > 0 || st.HighBytes > 0 || (hasNorm && st.NormHighBytes > 0) ||
		(maskHas(activeMask, '&') && maskHas(activeMask, ' ')) ||
		scalarCueMask(width, &st.RawTrim, &st.RawByteMask, st.Freq['.']) ||
		(hasNorm && scalarCueMask(st.NormLen, &st.NormTrim, &st.NormByteMask, 0)) ||
		lexRaw&(1<<lexUploadConfig|1<<lexServerScript|1<<lexObjTmplDanger|1<<lexCmdRecordDanger|1<<lexHeaderSpoof|1<<lexQueryOp) != 0 ||
		(hasNorm && outLexBits(out, ragel.TrackDecoded)&(1<<lexUploadConfig|1<<lexServerScript|1<<lexObjTmplDanger|1<<lexCmdRecordDanger|1<<lexHeaderSpoof|1<<lexQueryOp) != 0))
	if mayScalarProof {
		beh, tr = w.cachedColdScalarProof(index, out, activeTr, isForm, isJSON, isPath, activeMask, false)
	}
	if beh == 0 && mayScalarProof && hasNorm && activeTr != ragel.TrackRaw &&
		(st.URLEncBytes > 0 || st.Backslashes > 0 || st.HighBytes > 0 || maskHas(&st.RawByteMask, '%')) {
		skipRawScalar := false
		rm, nm := &st.RawByteMask, &st.NormByteMask
		if width <= 24576 && st.NullBytes == 0 && !isPath && !maskHas(rm, '"') &&
			rm[0]&(1<<'\r'|1<<'\b') == 0 {
			if rawHits, rawOK := outScalarProofBits(out, ragel.TrackRaw); rawOK && rawHits == 0 {
				padded := width >= 256
				if padded {
					if env, okE := out.Facts().Envelope(ragel.TrackRaw); okE {
						padded = env.LeadIdent64
					}
				}
				if !padded {
					needRawPct := maskHas(rm, '%') && st.RawDecodeFlags&ragel.DecodeFlagPercentHex != 0
					hasHexDigit := rm[0]&(0x3ff<<'0') != 0 || rm[1]&((uint64(0x3f)<<('A'-64))|(uint64(0x3f)<<('a'-64))) != 0
					needRawHex := maskHas(rm, '\\') && (maskLetter(rm, 'x') || maskLetter(rm, 'u')) && hasHexDigit
					needRawFold := width <= 2048 && rm[3] != 0 && rm[3]&^scalarFoldAllowedLeadMask3 == 0
					if !needRawPct && !needRawHex && !needRawFold && !isPureBase64Mask(rm) {
						skipRawScalar = true
					} else if st.SingleLayerURL && st.URLEncBytes > 0 && st.URLEncBytes == 3*int(st.Freq['%']) &&
						st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) &&
						st.Backslashes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
						st.HTMLEntCount == 0 && st.HexUniEsc == 0 && st.CommentHits == 0 && st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 &&
						!maskHas(nm, '%') && !isJSON &&
						(!isForm || st.QueryPlusDecoded || !maskHas(rm, '+')) &&
						st.NormLen > 0 && st.NormLen <= 24576 &&
						nm[0]&(1<<'\r'|1<<'\b') == 0 && !maskHas(nm, '"') {
						if decHits, decOK := outScalarProofBits(out, ragel.TrackDecoded); decOK && decHits == 0 {
							normCanB64 := st.NormLen >= 8 && st.NormLen <= 6144 && isPureBase64Mask(nm) && nm[1] != 0
							if normCanB64 {
								hasStd := maskHas(nm, '+') || maskHas(nm, '/')
								hasURL := maskHas(nm, '-') || maskHas(nm, '_')
								if (hasStd && hasURL) ||
									(maskHas(nm, '=') && st.NormTrim.LastByte != '=') ||
									(st.NormLen&3 == 1 && !maskHas(nm, '=')) {
									normCanB64 = false
								} else if st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte != '%' && (!isForm || st.RawTrim.FirstByte != '+') {
									c0 := st.RawTrim.FirstByte
									if c0 == 'A' || c0 == 'B' || (c0 >= 'E' && c0 <= 'H') {
										normCanB64 = false
									}
								}
							}
							if !normCanB64 {
								skipRawScalar = true
							}
						}
					}
				}
			}
		}
		if !skipRawScalar {
			beh, tr = w.cachedColdScalarProof(index, out, ragel.TrackRaw, isForm, isJSON, isPath, rm, false)
		}
	}
	if beh == 0 && isForm && st.URLEncBytes > 0 && lexRaw&(1<<lexPct25) != 0 && width <= 128 {
		sp := ragel.SplitTailSpec{
			MaxBytes:       128,
			MinPrefixLen:   1,
			WordClassifier: httpCmdOpWords,
			Percent:        viewPctFormUTF8,
			DecodeForm:     true,
		}
		if sf, ok := sp.EvalOn(out, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 128}); ok &&
			sf.HasShellSep && !sf.HasLeadingNewline && !sf.HasNUL && sf.TailWordExact && sf.TailWordBits != 0 {
			beh, tr = HTTPBehaviorCommand, ragel.TrackDecoded
		}
	}
	if beh == 0 && !m.literal && (f.loc == LocQuery || f.loc == LocBody) &&
		(maskHas(activeMask, ':') || maskHas(activeMask, '/') || maskHas(activeMask, '\\')) &&
		outHasResourcePath(out, activeTr, activeMask, passiveResourceKey(f.name)) {
		beh, tr = HTTPBehaviorSystemPath, activeTr
	}
	if beh == 0 && !m.literal && m.filename && outHasUploadFilename(out, activeTr, activeMask) {
		beh, tr = HTTPBehaviorFileUpload, activeTr
	}
	if beh == HTTPBehaviorCommand && tr == ragel.TrackDecoded && !commandView(f, m, st) && !isForm {
		return 0, 0
	}
	if beh == HTTPBehaviorJSONParser && w.frame.batch.stats.Issues&HTTPJSONDepthLimit != 0 {
		return 0, 0
	}
	return beh, tr
}

// A normalized command may only take its argument boundaries from the
// enclosing transport. In particular, a literal plus in a cookie is
// not a form space, and percent escapes inside JSON are string content.
func commandView(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if st.NestedLayers > 1 || st.NullBytes != 0 {
		return false
	}
	if f.loc == LocQuery || f.loc == LocBody && m.container == httpForm {
		return true
	}
	return !st.QueryPlusDecoded && (st.URLEncBytes == 0 || f.loc == LocCookie)
}

func pairedBrowserFragment(b []byte) bool {
	return len(b) >= 8 && len(b) <= maxProofBytes && (b[0] == '<' || b[0] == '?') && browserScalar(b) != ""
}

func escapedJSONProof(raw []byte) scalarProof {
	return (*fieldProjections)(nil).escapedJSONProof(raw)
}

func (views *fieldProjections) escapedJSONProof(raw []byte) scalarProof {
	if len(raw) < 4 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	var buf [maxProofBytes]byte
	b, ok := views.json(raw, buf[:0], false)
	if !ok || len(b) >= len(raw) {
		return scalarProof{}
	}
	bMask := computeBytePresenceMask(b)
	return escapedJSONProofDecoded(raw, b, &bMask)
}

func escapedJSONProofDecoded(raw, b []byte, bMask *[4]uint64) scalarProof {
	if len(b) >= len(raw) {
		return scalarProof{}
	}
	if maskHas(bMask, 0) {
		if np := binaryNulDeserProof(b); np.family != "" {
			return np
		}
	}
	if role := assembledProgram(trimScalar(b)); role != "" {
		return scalarProof{ClassCMDi, role}
	}
	if (bMask[0]&(1<<'\n'|1<<'\r') != 0 || bMask[2]|bMask[3] != 0) && headerTransition(b) {
		return scalarProof{ClassCRLF, "scalar_header_transition"}
	}
	if cp := encodedCRLFWithJSON(raw, b, true, nil, bMask, b); cp.family != "" {
		return cp
	}
	if role, _ := scalarTemplate(b); role != "" {
		return scalarProof{ClassSSTI, role}
	}
	if completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "inline_process"}
	}
	if p := proveScalarMasked(b, bMask); p.family != "" {
		return p
	}
	if bMask[2]|bMask[3] != 0 || maskHas(bMask, '\r') {
		if p := foldedScalarProof(b); p.family != "" {
			return p
		}
	}
	// JSON strings can carry literal hex escapes. Interpret at most
	// one such layer and only for a complete positive grammar.
	hiddenKeyword := false
	if maskHas(bMask, '\\') {
		p := trimScalar(b)
		startsWithEscape := len(p) > 0 && p[0] == '\\'
		n := foldUnicodeHexEscapes(p, p)
		// Only an altered first token can establish an obscured
		// statement. Escapes confined to a column name do not.
		hiddenKeyword = startsWithEscape && n < len(p) && isASCIIAlphaByte(p[0])
		b = p[:n]
		if n < len(p) {
			if np := binaryNulDeserProof(b); np.family != "" {
				return np
			}
			if cm, okCm := inspectDeserializationAndClassical(b, "", false); okCm && cm.isThreat && cm.family != "" {
				return scalarProof{cm.family, cm.chain}
			} else if startsWithEscape && cm.serialized != 0 {
				return scalarProof{ClassDeserialization, "escaped_serialized_object"}
			}
			if op := objectTemplateScalarProof(b); op.family != "" {
				return op
			}
		}
		if n < len(p) && findByte(b, 0) < 0 {
			if role, _ := scalarTemplate(b); role != "" {
				return scalarProof{ClassSSTI, role}
			}
			if completeLaunchBytes(b) {
				return scalarProof{ClassCMDi, "inline_process"}
			}
			if v := proveScalar(b); v.family != "" {
				return v
			}
			if v := foldedScalarProof(b); v.family != "" {
				return v
			}
			switch matchPeeledHighCertaintyExploit(b) {
			case HTTPBehaviorActiveMarkup:
				return scalarProof{ClassXSS, "encoded_markup"}
			case HTTPBehaviorSQL:
				return scalarProof{ClassSQLi, "encoded_statement"}
			case HTTPBehaviorCommand:
				return scalarProof{ClassCMDi, "encoded_command"}
			}
		}
	}
	if transportedSQL(b, hiddenKeyword) {
		return scalarProof{ClassSQLi, "sql_fragment"}
	}
	return scalarProof{}
}

func isExtractedProtocolLeafField(name string) bool {
	return len(name) > 4 && ((name[0] == 'x' && name[1] == 'm' && name[2] == 'l' && name[3] == '@') ||
		(name[0] == 'g' && name[1] == 'q' && name[2] == 'l' && name[3] == '@') ||
		(name[0] == 'h' && name[1] == 'p' && name[2] == 'p' && name[3] == '@') ||
		(len(name) > 6 && name[:6] == "proto@"))
}

func (w *HTTPRegionWorkspace) fieldBehaviorOutput(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x, tr ragel.TrackKind, mask *[4]uint64, width int, firstByte byte, loc ParamLocation, fieldName string, meta *httpFieldMeta) HTTPBehavior {
	in := behaviorTrack{flags: &e.flags, regs: &e.regs, ids: &e.ids, stats: st, coords: out.Facts().Coordinates(),
		lane: trackRelations{acts, tr, width}, mask: mask, loc: loc,
		extracted: loc == LocBody && isExtractedProtocolLeafField(fieldName), requestPath: loc == LocPath && fieldName == "_uri_path",
		angle: width > 0 && firstByte == '<'}
	var answers relationAnswers
	for {
		kind, q := in.decide(meta, v, answers)
		if q == 0 {
			return kind
		}
		var yes bool
		switch q {
		case questionElement:
			if !st.HasFences {
				if end := int(acts.Register(ragel.TrackRaw, e.regs.scriptEnd)); end > 0 && end <= width {
					yes = (ragel.SpanRelationQuery{
						Kind:     ragel.SpanRelScriptTail,
						Offset:   end,
						MaxWidth: defaultTargetSegmentBytes,
					}).EvalOn(out, tr).Matched
				}
			}
		case questionComment:
			yes = width <= maxNumericView && mask[0]&(1<<'*') != 0 && firstByte == '/' && outCommentSQLPath(out, tr)
		case questionPacked:
			yes = acts.Chain(tr, e.ids.packerObfusc).Unfenced > 0 && firstByte == '<' &&
				acts.Chain(tr, e.ids.xssScriptOpen).Unfenced > 0 &&
				outTailEdgeBits(out, tr)&tailEdgeScriptClose != 0
		case questionComparison:
			if mask[0]&(1<<'\''|1<<'"') != 0 && mask[0]&(1<<'=') != 0 {
				yes = (acts.Chain(tr, e.ids.sqlQuoteTaut).Unfenced > 0 && (ragel.SpanRelationQuery{
					Kind:   ragel.SpanRelDigitEqBound,
					ChainA: e.ids.sqlQuoteTaut,
				}).EvalOn(out, tr).Matched) ||
					(acts.Chain(tr, e.ids.sqlBareTaut).Unfenced > 0 && (ragel.SpanRelationQuery{
						Kind:   ragel.SpanRelDigitEqBound,
						ChainA: e.ids.sqlBareTaut,
					}).EvalOn(out, tr).Matched)
			}
		case questionSQL:
			yes = w.confirmSQLRelationOutput(out, acts, st, e, tr, loc, fieldName, meta)
		default:
			panic("invalid relation question")
		}
		answers.done |= q
		if yes {
			answers.positive |= q
		}
	}
}

func (w *HTTPRegionWorkspace) confirmSQLRelationOutput(out ragel.RegionOutput, acts ragel.ActionFacts, st *ragel.StreamStats, e *payloadRulesEngine, tr ragel.TrackKind, loc ParamLocation, fieldName string, meta *httpFieldMeta) bool {
	container := meta.container
	f, id := &e.flags, &e.ids
	customHeader := loc == LocHeader && !reservedHTTPKey(unsafeStrBytes(fieldName))
	isBenignStandaloneORM := func() bool {
		hasDec := st.HasDecoded && !meta.truncated && st.NormLen > 0
		hasStandalone := acts.Flag(tr, f.standaloneSQL) || (hasDec && acts.Flag(ragel.TrackDecoded, f.standaloneSQL)) ||
			outAnchorBits(acts, tr)&ancWrappedSQLPfx != 0 || (hasDec && outAnchorBits(acts, ragel.TrackDecoded)&ancWrappedSQLPfx != 0)
		if !(loc == LocBody || loc == LocQuery || loc == LocCookie || customHeader) || !hasStandalone ||
			acts.Flag(tr, f.hardSQLUnionNull) || acts.Flag(tr, f.doubleDash) || acts.Chain(tr, id.sqlTimeBlind).Unfenced != 0 {
			return false
		}
		if tr == ragel.TrackRaw && st.HasDecoded && (st.HTMLEntCount == 0 || st.URLEncBytes > 0) && !meta.truncated && st.NormLen > 0 &&
			(container != httpJSON || st.URLEncBytes > 0) {
			return outIsBenignSQLDoc(out, ragel.TrackDecoded, false)
		}
		trMask := &st.RawByteMask
		if tr == ragel.TrackDecoded {
			trMask = &st.NormByteMask
		}
		return outIsBenignSQLDoc(out, tr, container == httpJSON && maskHas(trMask, '\\'))
	}
	return !isBenignStandaloneORM() && !outPlainSearchOrProseSQL(out, tr)
}
